"""``http`` transport: the connection side of ``api.fetch`` (standard library only).

Params: ``base_url``; ``auth = none | bearer | basic | api_key_header | oauth_client``
(``user`` for basic; ``header_name`` for api_key_header, default ``X-API-Key``;
``token_url``, ``client_id`` and ``scope`` for oauth_client); ``headers`` (a JSON object
without secrets); ``verify_tls`` (default true; false also needs ``allow_insecure_tls``
on the run); ``rate_limit_per_s``; ``timeout`` (30 s); ``password_env``. The secret (bearer
token, password, API key or client secret) is in the keyring or ``password_env`` and is
only ever sent in a header, never in a URL, result or file.
"""

from __future__ import annotations

import base64
import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from debox.contracts import ErrorCategory, Target
from debox.modules.database import diagnostics as d
from debox.modules.database.diagnostics import Diagnosis
from debox.modules.database.reports import FAILED, PASSED, ConnectionReport, Stage
from debox.runtime import HandlerError

from ..adapter import TransportAdapter

AUTHS = ("none", "bearer", "basic", "api_key_header", "oauth_client")
FORBIDDEN_HEADERS = {"authorization", "proxy-authorization", "cookie"}
RETRIES = 5
MAX_WAIT = 60.0
_sleep = time.sleep  # patched in tests


@dataclass
class HttpSettings:
    base_url: str
    auth: str = "none"
    user: str | None = None
    header_name: str = "X-API-Key"
    token_url: str | None = None
    client_id: str | None = None
    scope: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    verify_tls: bool = True
    rate_limit_per_s: float | None = None
    timeout: float = 30.0
    profile: str | None = None
    secret: str | None = field(default=None, repr=False)

    def target(self) -> dict[str, Any]:
        parts = urllib.parse.urlsplit(self.base_url)
        return {
            "platform": "http",
            "base_url": f"{parts.scheme}://{parts.netloc}{parts.path}",
            "auth": self.auth,
            **({"profile": self.profile} if self.profile else {}),
        }

    def result_target(self) -> Target:
        return Target(
            platform="http",
            profile=self.profile,
            catalog=urllib.parse.urlsplit(self.base_url).netloc,
        )


class HttpClient:
    """One run's session: auth headers, TLS, rate limit and retries."""

    def __init__(self, settings: HttpSettings) -> None:
        self.s = settings
        self.context = ssl.create_default_context()
        if not settings.verify_tls:
            self.context.check_hostname = False
            self.context.verify_mode = ssl.CERT_NONE
        self._last = 0.0
        self._token: str | None = None
        self.origin = _origin(settings.base_url)

    def close(self) -> None:
        pass

    def _auth(self) -> dict[str, str]:
        s = self.s
        if s.auth == "none":
            return {}
        if not s.secret:
            raise HandlerError(
                ErrorCategory.INVALID_INPUT,
                "MISSING_SECRET",
                f"auth {s.auth} needs its secret in the keyring or password_env",
            )
        if s.auth == "bearer":
            return {"Authorization": f"Bearer {s.secret}"}
        if s.auth == "basic":
            pair = base64.b64encode(f"{s.user}:{s.secret}".encode()).decode()
            return {"Authorization": f"Basic {pair}"}
        if s.auth == "api_key_header":
            return {s.header_name: s.secret}
        if self._token is None:
            form = {
                "grant_type": "client_credentials",
                "client_id": s.client_id,
                "client_secret": s.secret,
                **({"scope": s.scope} if s.scope else {}),
            }
            status, _, body = self.send(
                "POST",
                s.token_url,
                urllib.parse.urlencode(form).encode(),
                {"Content-Type": "application/x-www-form-urlencoded"},
                auth=False,
            )
            self._token = json.loads(body)["access_token"]
        return {"Authorization": f"Bearer {self._token}"}

    def send(
        self,
        method: str,
        url: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        *,
        auth: bool = True,
    ):
        """``(status, headers, body)``, retrying 429 and 5xx with backoff and Retry-After."""
        if auth and _origin(url) != self.origin:
            raise HandlerError(
                ErrorCategory.INVALID_INPUT,
                "OFF_SITE_URL",
                "A request left the profile's base_url host; not followed.",
            )
        merged = {
            "Accept": "application/json",
            "User-Agent": "debox",
            **self.s.headers,
            **(headers or {}),
            **(self._auth() if auth else {}),
        }
        for attempt in range(RETRIES):
            if self.s.rate_limit_per_s:
                wait = self._last + 1 / self.s.rate_limit_per_s - time.monotonic()
                if wait > 0:
                    _sleep(wait)
            self._last = time.monotonic()
            request = urllib.request.Request(url, data=body, headers=merged, method=method)
            try:
                with urllib.request.urlopen(
                    request,
                    timeout=self.s.timeout,  # noqa: S310
                    context=self.context,
                ) as response:
                    return response.status, response.headers, response.read()
            except urllib.error.HTTPError as exc:
                if (exc.code == 429 or exc.code >= 500) and attempt < RETRIES - 1:
                    _sleep(_retry_after(exc.headers.get("Retry-After"), attempt))
                    continue
                raise
        raise AssertionError("unreachable")


def _retry_after(value: str | None, attempt: int) -> float:
    if value:
        try:
            return min(float(value), MAX_WAIT)
        except ValueError:
            from email.utils import parsedate_to_datetime

            try:
                return min(max(parsedate_to_datetime(value).timestamp() - time.time(), 0), MAX_WAIT)
            except (TypeError, ValueError):
                pass
    return min(2.0**attempt, MAX_WAIT)


def _origin(url: str | None) -> tuple[str, str]:
    parts = urllib.parse.urlsplit(url or "")
    return parts.scheme.lower(), parts.netloc.lower()


class _Probe:
    def run(self, settings: HttpSettings) -> ConnectionReport:
        start = time.perf_counter()
        try:
            HttpClient(settings).send("GET", settings.base_url)
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                return ConnectionReport([Stage("request", FAILED, error=diagnose(exc))])
        except Exception as exc:  # noqa: BLE001 - classified
            return ConnectionReport([Stage("request", FAILED, error=diagnose(exc))])
        return ConnectionReport([Stage("request", PASSED, (time.perf_counter() - start) * 1000)])


def diagnose(exc: BaseException, settings: Any = None) -> Diagnosis:
    if isinstance(exc, HandlerError):
        return Diagnosis(exc.code, d.CONFIGURATION, exc.message, None)
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code in (401, 403):
            return Diagnosis("ACCESS_DENIED", d.PERMISSION, f"HTTP {exc.code}", None)
        if exc.code == 404:
            return Diagnosis("NOT_FOUND", d.CONFIGURATION, "HTTP 404", None)
        if exc.code == 429:
            return Diagnosis("RATE_LIMITED", d.EXECUTION, "HTTP 429 after retries", None)
        return Diagnosis("HTTP_ERROR", d.EXECUTION, f"HTTP {exc.code}", None)
    if isinstance(exc, ssl.SSLError) or isinstance(getattr(exc, "reason", None), ssl.SSLError):
        return Diagnosis(
            "TLS_FAILED",
            d.NETWORK,
            "TLS verification failed",
            "fix the certificate chain; verify_tls=false is a last resort",
        )
    if isinstance(exc, urllib.error.URLError | OSError | TimeoutError):
        return Diagnosis("TRANSPORT_FAILED", d.NETWORK, type(exc).__name__, None)
    return Diagnosis(None, d.EXECUTION, type(exc).__name__, None)


class HttpTransport(TransportAdapter):
    platform = "http"
    connection_params = frozenset(
        {
            "base_url",
            "auth",
            "user",
            "header_name",
            "token_url",
            "client_id",
            "scope",
            "headers",
            "verify_tls",
            "rate_limit_per_s",
            "timeout",
            "password_env",
            "profile",
        }
    )

    def __init__(self) -> None:
        self.connection_probe = _Probe()

    def check_driver(self) -> None:
        pass

    def resolve_settings(self, params, *, secret=None, prompt=True) -> HttpSettings:
        def bad(message):
            return HandlerError(ErrorCategory.INVALID_INPUT, "INVALID_SETTINGS", message)

        base = params.get("base_url")
        if (
            not isinstance(base, str)
            or _origin(base)[0] not in ("http", "https")
            or not _origin(base)[1]
        ):
            raise bad("http needs base_url (http:// or https://)")
        if urllib.parse.urlsplit(base).username or urllib.parse.urlsplit(base).query:
            raise bad("base_url must not hold credentials or a query; use auth and the keyring")
        auth = params.get("auth", "none")
        if auth not in AUTHS:
            raise bad(f"auth must be one of {', '.join(AUTHS)}")
        if auth == "basic" and not params.get("user"):
            raise bad("auth basic needs user")
        if auth == "oauth_client" and not (params.get("token_url") and params.get("client_id")):
            raise bad("auth oauth_client needs token_url and client_id")
        headers = params.get("headers", {})
        if isinstance(headers, str):
            try:
                headers = json.loads(headers)
            except json.JSONDecodeError as exc:
                raise bad("headers must be a JSON object") from exc
        if not isinstance(headers, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in headers.items()
        ):
            raise bad("headers must map names to text")
        if FORBIDDEN_HEADERS & {k.lower() for k in headers}:
            raise bad("secrets do not go in headers: use auth and the keyring")
        verify = params.get("verify_tls", True)
        verify = verify if isinstance(verify, bool) else str(verify).lower() != "false"
        try:
            rate = params.get("rate_limit_per_s")
            rate = float(rate) if rate is not None else None
            timeout = float(params.get("timeout", 30))
        except (TypeError, ValueError) as exc:
            raise bad("rate_limit_per_s and timeout must be numbers") from exc
        if secret is None and params.get("password_env"):
            secret = os.environ.get(params["password_env"])
        return HttpSettings(
            base.rstrip("/"),
            auth,
            params.get("user"),
            params.get("header_name", "X-API-Key"),
            params.get("token_url"),
            params.get("client_id"),
            params.get("scope"),
            headers,
            verify,
            rate,
            timeout,
            params.get("profile"),
            secret,
        )

    def connect(self, settings: HttpSettings) -> HttpClient:
        return HttpClient(settings)

    def diagnose(self, exc, settings=None) -> Diagnosis:
        return diagnose(exc, settings)
