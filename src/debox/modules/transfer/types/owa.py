"""``owa`` transport: mail attachments from Exchange. **Read-only.**

``backend = graph`` (Exchange Online, Microsoft Graph over HTTPS, standard library only)
or ``ews`` (on-premises Exchange, ``exchangelib``, the ``mail`` extra; Microsoft retired
EWS in Exchange Online from October 2026).

Params: ``mailbox``; Graph: ``tenant_id``, ``client_id``, ``auth = oauth_client |
oauth_device``, optionally ``authority`` and ``graph_url`` (national clouds); EWS:
``server``, ``user``, ``auth = ntlm``. Filters: ``since`` / ``until`` (received time),
``from`` (sender address), ``subject`` (contains, case-insensitive),
``has_attachments`` (default true), ``with_body`` and ``max_messages`` (default 500).
``location`` is the folder (default ``inbox``); ``pattern`` is a glob on attachment names.

The profile secret is the client secret (``oauth_client``), the refresh token
(``oauth_device``; a rotated token is written back to the keyring, never to a file) or
the password (``ntlm``). Device sign-in runs on a terminal when there is no token yet.
Graph asks only for ``Mail.Read``; nothing is ever marked read, moved or deleted.

Each matching message becomes entries named ``<received date>/<message id hash>/...``:
its file attachments, ``message.json`` (subject, sender, received time, ids) and, with
``with_body``, ``body.html``. Fetch into ``--scope mail/<profile>``.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory, Target
from debox.modules.database import diagnostics as d
from debox.modules.database.diagnostics import Diagnosis
from debox.modules.database.reports import FAILED, PASSED, ConnectionReport, Stage
from debox.runtime import HandlerError

from ..adapter import RemoteEntry, TransportAdapter

AUTHORITY = "https://login.microsoftonline.com"
GRAPH = "https://graph.microsoft.com/v1.0"
DEVICE_SCOPE = "offline_access https://graph.microsoft.com/Mail.Read"
BACKENDS = {"graph": ("oauth_client", "oauth_device"), "ews": ("ntlm",)}


@dataclass
class OwaSettings:
    backend: str
    mailbox: str
    auth: str
    tenant_id: str | None = None
    client_id: str | None = None
    server: str | None = None
    user: str | None = None
    authority: str = AUTHORITY
    graph_url: str = GRAPH
    filters: dict[str, Any] = field(default_factory=dict)
    with_body: bool = False
    max_messages: int = 500
    timeout: float = 30.0
    profile: str | None = None
    prompt: bool = True
    secret: str | None = field(default=None, repr=False)
    save_secret: Any = field(default=None, repr=False)

    def target(self) -> dict[str, Any]:
        return {
            "platform": "owa",
            "backend": self.backend,
            "mailbox": self.mailbox,
            **({"profile": self.profile} if self.profile else {}),
        }

    def result_target(self) -> Target:
        return Target(
            platform="owa",
            profile=self.profile,
            catalog=self.mailbox,
            user=self.user or self.client_id,
        )


# -- Graph --------------------------------------------------------------------------


class GraphMailbox:
    def __init__(self, settings: OwaSettings) -> None:
        self.s = settings
        self.token = self._token()

    def close(self) -> None:
        pass

    def _post(self, url: str, form: dict[str, str]) -> dict:
        request = urllib.request.Request(
            url,
            urllib.parse.urlencode(form).encode(),
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        with urllib.request.urlopen(request, timeout=self.s.timeout) as response:  # noqa: S310
            return json.loads(response.read())

    def _token(self) -> str:
        s = self.s
        url = f"{s.authority.rstrip('/')}/{s.tenant_id}/oauth2/v2.0"
        if s.auth == "oauth_client":
            if not s.secret:
                raise _bad(
                    "MISSING_SECRET",
                    "oauth_client needs the client secret in the "
                    "keyring (vault bind) or password_env",
                )
            return self._post(
                f"{url}/token",
                {
                    "grant_type": "client_credentials",
                    "client_id": s.client_id,
                    "client_secret": s.secret,
                    "scope": "https://graph.microsoft.com/.default",
                },
            )["access_token"]
        if not s.secret:
            s.secret = self._device_login(url)
        try:
            reply = self._post(
                f"{url}/token",
                {
                    "grant_type": "refresh_token",
                    "client_id": s.client_id,
                    "refresh_token": s.secret,
                    "scope": DEVICE_SCOPE,
                },
            )
        except urllib.error.HTTPError as exc:
            if exc.code in (400, 401):
                raise HandlerError(
                    ErrorCategory.PERMISSION,
                    "SIGN_IN_EXPIRED",
                    "The saved sign-in is no longer valid; run `debox transfer "
                    "test --profile <profile>` on a terminal to sign in again.",
                ) from exc
            raise
        rotated = reply.get("refresh_token")
        if rotated and rotated != s.secret and s.save_secret is not None:
            s.save_secret(rotated)  # keyring only
        return reply["access_token"]

    def _device_login(self, url: str) -> str:
        if not (self.s.prompt and sys.stderr.isatty()):
            raise HandlerError(
                ErrorCategory.PERMISSION,
                "SIGN_IN_REQUIRED",
                "No saved sign-in; run `debox transfer test --profile <profile>` "
                "on a terminal to sign in with a device code.",
            )
        start = self._post(
            f"{url}/devicecode", {"client_id": self.s.client_id, "scope": DEVICE_SCOPE}
        )
        print(start["message"], file=sys.stderr)
        deadline = time.monotonic() + int(start.get("expires_in", 900))
        while time.monotonic() < deadline:
            time.sleep(int(start.get("interval", 5)))
            try:
                reply = self._post(
                    f"{url}/token",
                    {
                        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                        "client_id": self.s.client_id,
                        "device_code": start["device_code"],
                    },
                )
            except urllib.error.HTTPError as exc:
                if json.loads(exc.read() or b"{}").get("error") == "authorization_pending":
                    continue
                raise
            if self.s.save_secret is not None:
                self.s.save_secret(reply["refresh_token"])
            return reply["refresh_token"]
        raise HandlerError(ErrorCategory.PERMISSION, "SIGN_IN_TIMED_OUT", "Device sign-in expired.")

    def get(self, url: str, raw: bool = False) -> Any:
        if not url.startswith("http"):
            url = self.s.graph_url.rstrip("/") + url
        request = urllib.request.Request(
            url, headers={"Authorization": f"Bearer {self.token}", "Accept": "application/json"}
        )
        with urllib.request.urlopen(request, timeout=self.s.timeout) as response:  # noqa: S310
            body = response.read()
        return body if raw else json.loads(body)

    def messages(self, folder: str) -> list[dict]:
        f = self.s.filters
        clauses = []
        if f.get("has_attachments", True):
            clauses.append("hasAttachments eq true")
        for key, op in (("since", "ge"), ("until", "lt")):
            if f.get(key):
                clauses.append(f"receivedDateTime {op} {f[key]}")
        query = {
            "$select": "id,internetMessageId,subject,from,receivedDateTime,hasAttachments",
            "$top": "50",
            "$orderby": "receivedDateTime desc",
        }
        if clauses:
            query["$filter"] = " and ".join(clauses)
        url = (
            f"/users/{_segment(self.s.mailbox)}/mailFolders/{_segment(folder)}/messages?"
            + urllib.parse.urlencode(query)
        )
        out: list[dict] = []
        while url and len(out) < self.s.max_messages:
            page = self.get(url)
            for m in page.get("value", []):
                out.append(
                    {
                        "id": m["id"],
                        "internet_id": m.get("internetMessageId"),
                        "subject": m.get("subject") or "",
                        "from": ((m.get("from") or {}).get("emailAddress") or {}).get(
                            "address", ""
                        ),
                        "received": m["receivedDateTime"],
                    }
                )
            url = page.get("@odata.nextLink")
        return out[: self.s.max_messages]

    def attachments(self, message: dict) -> list[dict]:
        base = f"/users/{_segment(self.s.mailbox)}/messages/{_segment(message['id'])}"
        page = self.get(f"{base}/attachments?$select=id,name,size")
        return [
            {"id": a["id"], "name": a.get("name") or "attachment", "size": a.get("size")}
            for a in page.get("value", [])
            if a.get("@odata.type", "#microsoft.graph.fileAttachment")
            == "#microsoft.graph.fileAttachment"
        ]

    def content(self, message_id: str, attachment_id: str) -> bytes:
        return self.get(
            f"/users/{_segment(self.s.mailbox)}/messages/{_segment(message_id)}"
            f"/attachments/{_segment(attachment_id)}/$value",
            raw=True,
        )

    def body(self, message_id: str) -> bytes:
        m = self.get(
            f"/users/{_segment(self.s.mailbox)}/messages/{_segment(message_id)}?$select=body"
        )
        return (m.get("body") or {}).get("content", "").encode("utf-8")


# -- EWS ------------------------------------------------------------------------------


def ews_account(settings: OwaSettings):
    """An ``exchangelib.Account`` (patched in tests)."""
    try:
        import exchangelib
    except ImportError as exc:
        raise HandlerError(
            ErrorCategory.UNSUPPORTED,
            "DRIVER_MISSING",
            "exchangelib is not installed: uv sync --extra mail",
        ) from exc
    if not settings.secret:
        raise _bad("MISSING_SECRET", "ews needs the password in the keyring or password_env")
    credentials = exchangelib.Credentials(settings.user, settings.secret)
    config = exchangelib.Configuration(
        server=settings.server, credentials=credentials, auth_type=exchangelib.NTLM
    )
    return exchangelib.Account(
        settings.mailbox, config=config, autodiscover=False, access_type=exchangelib.DELEGATE
    )


class EwsMailbox:
    def __init__(self, settings: OwaSettings) -> None:
        self.s = settings
        self.account = ews_account(settings)
        self._items: dict[str, Any] = {}

    def close(self) -> None:
        protocol = getattr(self.account, "protocol", None)
        if protocol is not None and hasattr(protocol, "close"):
            protocol.close()

    def messages(self, folder: str) -> list[dict]:
        f = self.s.filters
        target = (
            self.account.inbox
            if folder.lower() == "inbox"
            else self.account.root / "Top of Information Store" / folder
        )
        query = target.all()
        if f.get("has_attachments", True):
            query = query.filter(has_attachments=True)
        if f.get("since"):
            query = query.filter(datetime_received__gte=_aware(f["since"]))
        if f.get("until"):
            query = query.filter(datetime_received__lt=_aware(f["until"]))
        out = []
        for item in query.order_by("-datetime_received")[: self.s.max_messages]:
            self._items[item.id] = item
            sender = getattr(getattr(item, "sender", None), "email_address", "") or ""
            out.append(
                {
                    "id": item.id,
                    "internet_id": getattr(item, "message_id", None),
                    "subject": item.subject or "",
                    "from": sender,
                    "received": item.datetime_received.isoformat(),
                }
            )
        return out

    def attachments(self, message: dict) -> list[dict]:
        item = self._items[message["id"]]
        return [
            {"id": a.attachment_id.id, "name": a.name or "attachment", "size": a.size}
            for a in item.attachments
            if hasattr(a, "content")
        ]

    def content(self, message_id: str, attachment_id: str) -> bytes:
        for a in self._items[message_id].attachments:
            if a.attachment_id.id == attachment_id:
                return a.content
        raise FileNotFoundError(attachment_id)

    def body(self, message_id: str) -> bytes:
        return str(self._items[message_id].body or "").encode("utf-8")


# -- transport ------------------------------------------------------------------------


class _Mail:
    def list(self, session, location, pattern):
        s = session.s
        out: list[RemoteEntry] = []
        sender, subject = s.filters.get("from"), s.filters.get("subject")
        for m in session.messages(location or "inbox"):
            if sender and m["from"].lower() != sender.lower():
                continue
            if subject and subject.lower() not in m["subject"].lower():
                continue
            files = [
                a
                for a in session.attachments(m)
                if not pattern or fnmatch.fnmatch(a["name"].lower(), pattern.lower())
            ]
            if pattern and not files:
                continue
            folder = f"{m['received'][:10]}/{hashlib.sha256(m['id'].encode()).hexdigest()[:12]}"
            meta = json.dumps(
                {**m, "attachments": [a["name"] for a in files]}, ensure_ascii=False, indent=2
            ).encode()
            out.append(
                RemoteEntry(f"meta:{m['id']}", f"{folder}/message.json", len(meta), m["received"])
            )
            session.meta = {**getattr(session, "meta", {}), m["id"]: meta}
            if s.with_body:
                out.append(
                    RemoteEntry(f"body:{m['id']}", f"{folder}/body.html", None, m["received"])
                )
            names: set[str] = set()
            for a in files:
                name = _safe(a["name"])
                while name in names:
                    name = "_" + name
                names.add(name)
                out.append(
                    RemoteEntry(
                        f"att:{m['id']}\n{a['id']}", f"{folder}/{name}", a["size"], m["received"]
                    )
                )
        return out

    def fetch(self, session, entry: RemoteEntry, dest: Path, *, resume: bool):
        kind, _, ref = entry.id.partition(":")
        if kind == "meta":
            data = session.meta[ref]
        elif kind == "body":
            data = session.body(ref)
        else:
            message_id, _, attachment_id = ref.partition("\n")
            data = session.content(message_id, attachment_id)
        dest.write_bytes(data)  # attachments come whole; resume restarts them


class _Probe:
    def run(self, settings: OwaSettings) -> ConnectionReport:
        start = time.perf_counter()
        try:
            session = open_mailbox(settings)
        except Exception as exc:  # noqa: BLE001 - classified
            return ConnectionReport([Stage("login", FAILED, error=diagnose(exc))])
        stages = [Stage("login", PASSED, (time.perf_counter() - start) * 1000)]
        try:
            start = time.perf_counter()
            settings.max_messages = 1
            session.messages("inbox")
            stages.append(Stage("read_inbox", PASSED, (time.perf_counter() - start) * 1000))
        except Exception as exc:  # noqa: BLE001
            stages.append(Stage("read_inbox", FAILED, error=diagnose(exc)))
        finally:
            session.close()
        return ConnectionReport(stages)


def open_mailbox(settings: OwaSettings):
    return GraphMailbox(settings) if settings.backend == "graph" else EwsMailbox(settings)


def diagnose(exc: BaseException, settings: Any = None) -> Diagnosis:
    if isinstance(exc, HandlerError):
        category = (
            d.PERMISSION
            if exc.category is ErrorCategory.PERMISSION
            else (d.UNSUPPORTED if exc.category is ErrorCategory.UNSUPPORTED else d.CONFIGURATION)
        )
        return Diagnosis(exc.code, category, exc.message, None)
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code in (401, 403):
            return Diagnosis(
                "ACCESS_DENIED",
                d.PERMISSION,
                f"HTTP {exc.code}",
                "check the app's Mail.Read permission and mailbox access",
            )
        if exc.code == 404:
            return Diagnosis("NOT_FOUND", d.CONFIGURATION, "no such mailbox or folder", None)
        return Diagnosis("HTTP_ERROR", d.EXECUTION, f"HTTP {exc.code}", None)
    if isinstance(exc, urllib.error.URLError | OSError | TimeoutError):
        return Diagnosis("TRANSPORT_FAILED", d.NETWORK, type(exc).__name__, None)
    name = type(exc).__name__
    if "Unauthorized" in name or "Authentication" in name:
        return Diagnosis("AUTH_FAILED", d.AUTHENTICATION, name, None)
    if "DoesNotExist" in name or "NotFound" in name:
        return Diagnosis("NOT_FOUND", d.CONFIGURATION, name, None)
    return Diagnosis(None, d.EXECUTION, name, None)


class OwaTransport(TransportAdapter):
    platform = "owa"
    connection_params = frozenset(
        {
            "backend",
            "mailbox",
            "tenant_id",
            "client_id",
            "auth",
            "server",
            "user",
            "authority",
            "graph_url",
            "since",
            "until",
            "from",
            "subject",
            "has_attachments",
            "with_body",
            "max_messages",
            "timeout",
            "password_env",
            "profile",
        }
    )

    def __init__(self) -> None:
        self.connection_probe = _Probe()
        self.lister = _Mail()
        self.fetcher = self.lister

    def check_driver(self) -> None:
        pass  # Graph needs nothing; ews checks exchangelib when it connects

    def resolve_settings(self, params, *, secret=None, prompt=True) -> OwaSettings:
        backend = params.get("backend", "graph")
        if backend not in BACKENDS:
            raise _bad("INVALID_SETTINGS", "backend must be graph or ews")
        auth = params.get("auth", BACKENDS[backend][0])
        if auth not in BACKENDS[backend]:
            raise _bad(
                "INVALID_SETTINGS", f"{backend} supports auth {' | '.join(BACKENDS[backend])}"
            )
        needed = {
            "graph": ("mailbox", "tenant_id", "client_id"),
            "ews": ("mailbox", "server", "user"),
        }[backend]
        missing = [k for k in needed if not isinstance(params.get(k), str) or not params[k]]
        if missing:
            raise _bad("INVALID_SETTINGS", f"owa {backend} needs {', '.join(missing)}")
        if secret is None and params.get("password_env"):
            secret = os.environ.get(params["password_env"])
        filters = {
            k: params[k]
            for k in ("since", "until", "from", "subject", "has_attachments")
            if k in params
        }
        for key in ("since", "until"):
            if key in filters:
                filters[key] = _iso(filters[key])
        if isinstance(filters.get("has_attachments"), str):
            filters["has_attachments"] = filters["has_attachments"].lower() != "false"
        try:
            limit, timeout = int(params.get("max_messages", 500)), float(params.get("timeout", 30))
        except (TypeError, ValueError) as exc:
            raise _bad("INVALID_SETTINGS", "max_messages and timeout must be numbers") from exc
        with_body = params.get("with_body", False)
        return OwaSettings(
            backend,
            params["mailbox"],
            auth,
            params.get("tenant_id"),
            params.get("client_id"),
            params.get("server"),
            params.get("user"),
            params.get("authority", AUTHORITY),
            params.get("graph_url", GRAPH),
            filters,
            with_body is True or str(with_body).lower() == "true",
            limit,
            timeout,
            params.get("profile"),
            prompt,
            secret,
        )

    def connect(self, settings: OwaSettings):
        return open_mailbox(settings)

    def diagnose(self, exc, settings=None) -> Diagnosis:
        return diagnose(exc, settings)


def _iso(value: Any) -> str:
    from datetime import UTC, timedelta

    from debox.storage.scope import parse_age

    try:
        when = datetime.now(UTC) - timedelta(seconds=parse_age(str(value)))
    except HandlerError:
        try:
            when = datetime.fromisoformat(str(value))
        except ValueError as exc:
            raise _bad(
                "INVALID_SETTINGS", "since and until must be ages (7d) or ISO dates"
            ) from exc
    when = when.replace(tzinfo=UTC) if when.tzinfo is None else when.astimezone(UTC)
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")  # also safe inside the OData filter


def _aware(value: str):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _segment(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def _safe(name: str) -> str:
    cleaned = "".join("_" if c in '<>:"/\\|?*' or ord(c) < 32 else c for c in name).strip(" .")
    return cleaned[:150] or "attachment"


def _bad(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
