"""OAuth token.

Gets an access token from an OAuth 2 / OpenID Connect server with the client credentials,
password or device flow, and shows what came back: the token type, expiry in local time, the
granted scopes, and the claims inside the token when it is a JWT (audience, roles, issuer). The
token itself is never printed unless you ask with --show-token. Use it to prove a service
account works before wiring it into a pipeline, or to see why an API answers 403 (wrong
audience or a missing scope). The endpoint can come from the issuer's discovery document.

Run it with::

    uv run oauthtoken.py
    uv run oauthtoken.py --flow device --show-token
"""

from __future__ import annotations

# --- kit util: begin (generated from toolkit/template/kit_util.py; do not edit) ---
# Shared by every toolkit utility. Edit toolkit/template/kit_util.py, then run
# `uv run python toolkit/template/sync_common.py` to copy it into each script.
import argparse
import contextlib
import importlib
import json
import math
import os
import re
import sys
import threading
import time
import tomllib
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlsplit

EXIT_OK, EXIT_FAILED, EXIT_INPUT, EXIT_REFUSED, EXIT_DRIVER = 0, 1, 2, 3, 4
EXIT_INTERRUPTED = 130
REPORT_SCHEMA = "kit-utility-report"
REPORT_SCHEMA_VERSION = 1
SCRIPT_DIR = Path(__file__).resolve().parent
SCRIPT_NAME = Path(__file__).stem
DEFAULT_ENV = SCRIPT_DIR / ".env"
MIN_SCRUB_LENGTH = 3  # shorter "secrets" would blank out ordinary letters

_ENV_LINE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
_PLACEHOLDER = re.compile(r"^<[^<>]+>$")
_TRUE = ("1", "true", "yes", "on")
_FALSE = ("0", "false", "no", "off")
_SECRET_NAME = re.compile(r"(password|passwd|pwd|secret|token|apikey|accountkey|accesskey|sig)$")
_PAIR = re.compile(r"""(?:^|[;\s&])([A-Za-z][\w.\- ]*?)\s*=\s*('[^']*'|"[^"]*"|[^;\s&]+)""")

# (regex searched in "<ExceptionType>: <message>", code, exit code, message, hint)
Rule = tuple[str, str, int, str, str]


class UtilError(Exception):
    """A failure with a code, an exit code and a hint. Never contains a secret."""

    def __init__(self, code: str, exit_code: int, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code
        self.message = message
        self.hint = hint


def bad_input(code: str, message: str, hint: str = "") -> UtilError:
    """Invalid settings or input: exit 2."""
    return UtilError(code, EXIT_INPUT, message, hint)


def _unquote(raw: str) -> str:
    raw = raw.strip()
    if raw.startswith("#"):
        return ""  # KEY= # comment
    if raw[:1] in ("'", '"'):
        end = raw.find(raw[0], 1)
        if end > 0 and (raw[end + 1 :].strip() == "" or raw[end + 1 :].lstrip().startswith("#")):
            return raw[1:end]
    return re.split(r"\s+#", raw, maxsplit=1)[0].strip()


def load_env(path: Path, environ: MutableMapping[str, str], *, required: bool = False) -> None:
    """Read KEY=VALUE lines into ``environ``; real environment variables win."""
    if not path.is_file():
        if required:
            raise bad_input("ENV_NOT_FOUND", f"Settings file {path.name} does not exist.")
        return
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _ENV_LINE.match(stripped)
        if match:
            values[match.group(1)] = _unquote(match.group(2))
    for key, value in values.items():
        if key not in environ:
            environ[key] = value


def local_path(value: str | None) -> Path | None:
    """Relative paths in .env are relative to this script's folder."""
    if not value:
        return None
    path = Path(value).expanduser()
    return path if path.is_absolute() else SCRIPT_DIR / path


def embedded_secrets(value: str) -> list[str]:
    """Credentials inside a URL (user:password@, ?token=) or a key=value string."""
    found: list[str] = []
    if "://" in value:
        for part in value.split(","):
            with contextlib.suppress(ValueError):
                parts = urlsplit(part.strip())
                if parts.password:
                    found += [parts.password, unquote(parts.password)]
                for name, val in parse_qsl(parts.query):
                    if _SECRET_NAME.search(re.sub(r"[^a-z]", "", name.lower())):
                        found.append(val)
    if "=" in value:
        for name, raw in _PAIR.findall(value):
            if _SECRET_NAME.search(re.sub(r"[^a-z]", "", name.lower())):
                found.append(raw.strip("'\""))
    return [s for s in found if s and len(s) >= MIN_SCRUB_LENGTH]


def scrub(text: str, secrets: Sequence[str]) -> str:
    for secret in sorted(secrets, key=len, reverse=True):
        if secret and len(secret) >= MIN_SCRUB_LENGTH:
            text = text.replace(secret, "***")
            if quote(secret, safe="") != secret:
                text = text.replace(quote(secret, safe=""), "***")
    return text


def scrub_value(value: Any, secrets: Sequence[str]) -> Any:
    """``scrub`` through strings, lists, tuples and dicts."""
    if not secrets:
        return value
    if isinstance(value, str):
        return scrub(value, secrets)
    if isinstance(value, (list, tuple)):
        return type(value)(scrub_value(v, secrets) for v in value)
    if isinstance(value, dict):
        return {scrub_value(k, secrets): scrub_value(v, secrets) for k, v in value.items()}
    return value


class Env:
    """Typed access to settings. Every error exits 2 and names the key, never its value."""

    def __init__(self, environ: Mapping[str, str], secrets: list[str] | None = None) -> None:
        self._environ = environ
        self.secrets: list[str] = secrets if secrets is not None else []

    def _raw(self, key: str) -> str:
        value = (self._environ.get(key) or "").strip()
        if _PLACEHOLDER.match(value):
            raise bad_input(
                "PLACEHOLDER_SETTING", f"{key} still has its placeholder value.", "Edit .env."
            )
        for secret in embedded_secrets(value) if value else ():
            if secret not in self.secrets:
                self.secrets.append(secret)
        return value

    def get(self, key: str, default: str | None = None) -> str | None:
        return self._raw(key) or default

    def text(self, key: str, default: str = "") -> str:
        return self._raw(key) or default

    def secret(self, key: str) -> str | None:
        """The value, unstripped, and scrubbed from every message from now on."""
        value = self._environ.get(key) or ""
        if _PLACEHOLDER.match(value.strip()):
            raise bad_input("PLACEHOLDER_SETTING", f"{key} still has its placeholder value.")
        if value and value not in self.secrets:
            self.secrets.append(value)
        return value or None

    def require(self, *keys: str) -> None:
        missing = [key for key in keys if not self._raw(key)]
        if missing:
            raise bad_input(
                "MISSING_SETTING", f"Missing settings: {', '.join(missing)}.", "Edit .env."
            )

    def integer(self, key: str, default: int, low: int = 0, high: int = 2**31) -> int:
        raw = self._raw(key)
        if not raw:
            return default
        if not re.fullmatch(r"-?[0-9]+", raw) or not low <= int(raw) <= high:
            raise bad_input("BAD_SETTING", f"{key} must be a whole number from {low} to {high}.")
        return int(raw)

    def seconds(self, key: str, default: float) -> float:
        raw = self._raw(key)
        if not raw:
            return default
        try:
            value = float(raw)
        except ValueError:
            value = 0.0
        if not math.isfinite(value) or value <= 0:
            raise bad_input("BAD_SETTING", f"{key} must be a number of seconds above 0.")
        return value

    def boolean(self, key: str, default: bool) -> bool:
        raw = self._raw(key).lower()
        if not raw:
            return default
        if raw in _TRUE:
            return True
        if raw in _FALSE:
            return False
        raise bad_input("BAD_SETTING", f"{key} must be 1 or 0 (or true/false, yes/no, on/off).")

    def choice(self, key: str, choices: Sequence[str], default: str) -> str:
        value = (self._raw(key) or default).lower()
        if value not in choices:
            raise bad_input("BAD_SETTING", f"{key} must be one of: {', '.join(choices)}.")
        return value

    def items(self, key: str, default: Sequence[str] = ()) -> list[str]:
        """A comma-separated list; empty items are dropped."""
        raw = self._raw(key)
        if not raw:
            return list(default)
        return [part.strip() for part in raw.split(",") if part.strip()]

    def ports(self, key: str, default: Sequence[int] = ()) -> list[int]:
        """``80, 8080-8082`` -> [80, 8080, 8081, 8082]."""
        raw = self._raw(key)
        return parse_ports(raw, key) if raw else list(default)

    def path(self, key: str, *, must_exist: bool = False) -> Path | None:
        value = local_path(self._raw(key) or None)
        if value is not None and must_exist and not value.exists():
            raise bad_input("FILE_NOT_FOUND", f"{key} points to a path that does not exist.")
        return value


def parse_ports(raw: str, name: str = "ports") -> list[int]:
    ports: list[int] = []
    for part in (p.strip() for p in raw.split(",")):
        if not part:
            continue
        match = re.fullmatch(r"(\d+)(?:\s*-\s*(\d+))?", part)
        if not match:
            raise bad_input("BAD_SETTING", f"{name}: cannot read {part!r} as a port or range.")
        low = int(match.group(1))
        high = int(match.group(2) or low)
        if not 0 < low <= high < 65536 or high - low > 1000:
            raise bad_input(
                "BAD_SETTING", f"{name}: {part} is not a port range from 1 to 65535 (max 1000)."
            )
        ports += [p for p in range(low, high + 1) if p not in ports]
    return ports


def need(module: str) -> Any:
    """Import a dependency, never this script (a script named like its module would import
    itself, because Python puts the script's folder first on sys.path)."""
    saved = sys.path[:]
    sys.path[:] = [p for p in sys.path if Path(p or ".").resolve() != SCRIPT_DIR]
    try:
        return importlib.import_module(module)
    except ModuleNotFoundError as exc:
        what = exc.name or module
        raise UtilError(
            "DRIVER_MISSING",
            EXIT_DRIVER,
            f"The {what} package is not installed.",
            f"Run with `uv run {SCRIPT_NAME}.py`, `run.sh` or `run.cmd`, not plain python.",
        ) from None
    except ImportError as exc:  # a native library did not load
        first = (str(exc).splitlines() or [type(exc).__name__])[0]
        raise UtilError(
            "DRIVER_LOAD_FAILED",
            EXIT_DRIVER,
            f"{module} could not load: {first}",
            "On Windows install the Microsoft Visual C++ Redistributable (x64).",
        ) from None
    finally:
        sys.path[:] = saved


@dataclass
class Report:
    """What a utility found. ``say`` prints at once (scrubbed); ``result`` goes to --json."""

    json_mode: bool = False
    quiet: bool = False
    shape: str = "oneshot"
    result: dict[str, Any] = field(default_factory=dict)
    lines: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: UtilError | None = None
    secrets: list[str] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add_secret(self, value: str | None) -> None:
        if value and value not in self.secrets:
            self.secrets.append(value)

    def say(self, text: str = "") -> None:
        text = scrub(text, self.secrets)
        with self._lock:
            self.lines.append(text)
            if not self.json_mode and not self.quiet:
                print(text, flush=True)

    def warn(self, text: str) -> None:
        self.warnings.append(scrub(text, self.secrets))

    def event(self, kind: str, text: str, **fields: Any) -> None:
        """A server event: one human line, or one JSON line with --json."""
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            if self.json_mode:
                data = {"time": stamp, "event": kind, **fields}
                print(json.dumps(scrub_value(data, self.secrets), default=str), flush=True)
            elif not self.quiet:
                print(scrub(f"{stamp} {kind:<8} {text}", self.secrets), flush=True)


def build_info() -> dict[str, Any]:
    """What `kit fetch` stamped into pyproject.toml ([tool.kit.build]); empty when not fetched."""
    with contextlib.suppress(Exception):
        data = tomllib.loads((SCRIPT_DIR / "pyproject.toml").read_text(encoding="utf-8"))
        return dict(data["tool"]["kit"].get("build", {}))
    return {}


def _dependencies() -> list[str]:
    with contextlib.suppress(Exception):
        data = tomllib.loads((SCRIPT_DIR / "pyproject.toml").read_text(encoding="utf-8"))
        return [
            re.split(r"[\s\[<>=!~;]", dep, maxsplit=1)[0]
            for dep in data.get("project", {}).get("dependencies", [])
        ]
    return []


def self_test(report: Report, check: Callable[[Report], None] | None) -> None:
    """--self-test: every dependency is installed, every module the script needs imports,
    and the utility's own offline check passes. No settings, no network."""
    from importlib import metadata  # noqa: PLC0415 - only here

    report.say(f"python {sys.version.split()[0]} at {sys.executable}")
    for dist in _dependencies():
        try:
            report.say(f"{dist} {metadata.version(dist)}")
        except metadata.PackageNotFoundError:
            raise UtilError(
                "DRIVER_MISSING", EXIT_DRIVER, f"The {dist} package is not installed."
            ) from None
    source = Path(__file__).read_text(encoding="utf-8")
    for module in dict.fromkeys(re.findall(r"""need\(\s*["']([\w.]+)["']\s*\)""", source)):
        need(module)
        report.say(f"import {module}: ok")
    if check is not None:
        check(report)
    report.result["self_test"] = "ok"


def serve(report: Report, duration: float | None, stop: threading.Event | None = None) -> str:
    """Block until Ctrl-C, ``duration`` seconds or ``stop``. Returns why it stopped."""
    stop = stop or threading.Event()
    deadline = time.monotonic() + duration if duration else None
    try:
        while not stop.is_set():
            left = 0.5 if deadline is None else min(0.5, deadline - time.monotonic())
            if left <= 0:
                return "duration"
            stop.wait(left)
        return "stopped"
    except KeyboardInterrupt:
        return "interrupted"


@dataclass
class Ctx:
    env: Env
    args: argparse.Namespace
    report: Report
    environ: MutableMapping[str, str]
    stack: contextlib.ExitStack


def classify_error(exc: BaseException, rules: Sequence[Rule], secrets: Sequence[str]) -> UtilError:
    if isinstance(exc, UtilError):
        return exc
    text = scrub(f"{type(exc).__name__}: {exc}".strip(), secrets)
    first = text.splitlines()[0] if text else type(exc).__name__
    for pattern, code, exit_code, message, hint in rules:
        if re.search(pattern, text, re.IGNORECASE):
            return UtilError(code, exit_code, f"{message} ({first})", hint)
    return UtilError("UNEXPECTED", EXIT_FAILED, type(exc).__name__)


def print_json(report: Report, exit_code: int, duration_ms: int) -> None:
    error = report.error
    data = {
        "schema": REPORT_SCHEMA,
        "schema_version": REPORT_SCHEMA_VERSION,
        "tool": SCRIPT_NAME,
        "build": build_info(),
        "kind": "utility",
        "shape": report.shape,
        "ok": error is None,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "result": report.result,
        "warnings": report.warnings,
        "error": (
            {"code": error.code, "message": error.message, "hint": error.hint} if error else None
        ),
    }
    indent = None if report.shape == "server" else 2
    print(json.dumps(scrub_value(data, report.secrets), indent=indent, default=str))


def parse_command_line(parser: argparse.ArgumentParser, argv: list[str] | None) -> Any:
    """Let options sit between positionals ("hex -d 41"); REMAINDER needs the plain parser."""
    if any(action.nargs == argparse.REMAINDER for action in parser._actions):
        return parser.parse_args(argv)
    return parser.parse_intermixed_args(argv)


def utf8_streams() -> None:
    """Redirected output on Windows uses the ANSI code page, which cannot hold Vietnamese and
    most other text; switch stdout and stderr to UTF-8, which holds anything."""
    for stream in (sys.stdout, sys.stderr):
        encoding = (getattr(stream, "encoding", "") or "").lower().replace("-", "")
        if encoding != "utf8" and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")


def run(
    description: str,
    work: Callable[[Ctx], None],
    *,
    argv: Sequence[str] | None,
    environ: MutableMapping[str, str] | None,
    shape: str,
    add_arguments: Callable[[argparse.ArgumentParser], None] | None = None,
    self_check: Callable[[Report], None] | None = None,
    rules: Sequence[Rule] = (),
) -> int:
    """Parse flags, load .env, run ``work`` and print the report. Returns the exit code."""
    utf8_streams()
    parser = argparse.ArgumentParser(prog=f"{SCRIPT_NAME}.py", description=description)
    parser.add_argument("--json", action="store_true", help="print JSON on stdout")
    parser.add_argument("--quiet", action="store_true", help="print only the outcome")
    parser.add_argument("--env", type=Path, help="settings file (default: .env next to the script)")
    parser.add_argument(
        "--self-test", action="store_true", help="check the dependencies load (offline)"
    )
    parser.add_argument("--version", action="store_true", help="print the build and exit")
    if shape == "server":
        parser.add_argument(
            "--duration", type=float, metavar="SECONDS", help="stop after this many seconds"
        )
    if add_arguments:
        add_arguments(parser)
    try:
        args = parse_command_line(parser, argv)
    except SystemExit as exc:
        return int(exc.code or 0) and EXIT_INPUT
    if args.version:
        build = build_info()
        stamp = " ".join(f"{k}={v}" for k, v in build.items()) or "not fetched with kit"
        print(f"{SCRIPT_NAME} ({stamp})")
        return EXIT_OK
    merged: MutableMapping[str, str] = dict(os.environ if environ is None else environ)
    report = Report(json_mode=args.json, quiet=args.quiet, shape=shape)
    env = Env(merged, report.secrets)
    stack = contextlib.ExitStack()
    started = time.monotonic()
    try:
        if args.self_test:
            self_test(report, self_check)
        else:
            load_env(args.env or DEFAULT_ENV, merged, required=args.env is not None)
            work(Ctx(env=env, args=args, report=report, environ=merged, stack=stack))
    except UtilError as exc:
        report.error = exc
    except KeyboardInterrupt:
        report.error = UtilError("INTERRUPTED", EXIT_INTERRUPTED, "Interrupted.")
    except Exception as exc:  # noqa: BLE001 - classified, never a traceback with secrets
        report.error = classify_error(exc, rules, report.secrets)
    finally:
        with contextlib.suppress(Exception, KeyboardInterrupt):
            stack.close()
    report.warnings = [scrub(w, report.secrets) for w in report.warnings]
    if report.error:
        report.error.message = scrub(report.error.message, report.secrets)
        report.error.hint = scrub(report.error.hint, report.secrets)
    exit_code = report.error.exit_code if report.error else EXIT_OK
    if args.json:
        print_json(report, exit_code, int((time.monotonic() - started) * 1000))
    elif args.quiet and report.error is None:
        print(f"ok: {SCRIPT_NAME}")
    for warning in report.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    if report.error:
        print(f"error: {report.error.code}: {report.error.message}", file=sys.stderr)
        if report.error.hint:
            print(f"hint: {report.error.hint}", file=sys.stderr)
    return exit_code


# --- kit util: end ---

import base64  # noqa: E402
import datetime as dt  # noqa: E402
import ssl  # noqa: E402
import urllib.error  # noqa: E402
import urllib.parse  # noqa: E402
import urllib.request  # noqa: E402

FLOWS = ("client_credentials", "password", "device")
DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
SHOWN_CLAIMS = (
    "iss", "sub", "aud", "azp", "appid", "client_id", "scp", "scope", "roles", "groups",
    "tid", "exp", "nbf", "iat",
)  # fmt: skip
REFUSING = ("invalid_client", "invalid_grant", "unauthorized_client", "access_denied")

EXAMPLES = (
    ("uv run oauthtoken.py", "client credentials from .env"),
    ("uv run oauthtoken.py --scope api://orders/.default", "another scope"),
    ("uv run oauthtoken.py --flow device", "sign in as a person in a browser"),
    ("uv run oauthtoken.py --show-token > token.txt", "the token for a quick curl"),
)

ERRORS = (
    ("MISSING_SETTING", 2, "A required setting is empty.", "Fill in the .env next to the script."),
    ("BAD_SETTING", 2, "A setting cannot be read.", "Check the flow, URLs and auth style."),
    (
        "DISCOVERY_FAILED",
        1,
        "The issuer's discovery document could not be read.",
        "Check OAUTHTOKEN_ISSUER, or set OAUTHTOKEN_TOKEN_URL directly.",
    ),
    (
        "REFUSED",
        3,
        "The server refused the client or the user (invalid_client, invalid_grant, 401).",
        "Check the client id and secret (and that the secret has not expired), or the user.",
    ),
    ("TOKEN_FAILED", 1, "The server did not issue a token.", "The OAuth error says why."),
    ("CONNECT_FAILED", 1, "The token endpoint could not be reached.", "Check URL, proxy, CA."),
    ("EXPIRED", 1, "The device code expired before sign-in finished.", "Run again, sign in."),
)


def first_line(text: str) -> str:
    return (text.splitlines() or [""])[0][:200]


def sleep(seconds: float) -> None:
    time.sleep(seconds)


def ssl_context(env: Env) -> ssl.SSLContext:
    ca = env.path("OAUTHTOKEN_CA", must_exist=True)
    context = ssl.create_default_context(cafile=str(ca) if ca else None)
    if not env.boolean("OAUTHTOKEN_VERIFY", True):
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


@dataclass
class Http:
    context: ssl.SSLContext
    timeout: float

    def call(
        self, url: str, form: dict[str, str] | None = None, headers: dict[str, str] | None = None
    ) -> tuple[int, Any]:
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        request = urllib.request.Request(url, data=data, headers={"Accept": "application/json"})
        for name, value in (headers or {}).items():
            request.add_header(name, value)
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=self.context))
        try:
            with opener.open(request, timeout=self.timeout) as response:
                status, body = response.status, response.read()
        except urllib.error.HTTPError as exc:
            status, body = exc.code, exc.read()
            exc.close()
        except (OSError, ValueError) as exc:
            reason = first_line(str(getattr(exc, "reason", exc))) or type(exc).__name__
            raise UtilError(
                "CONNECT_FAILED",
                EXIT_FAILED,
                f"{urlsplit(url).netloc}: {reason}",
                "Check the URL, the proxy (HTTPS_PROXY) and the CA.",
            ) from None
        try:
            return status, json.loads(body or b"{}")
        except ValueError:
            return status, {"error": "not_json", "error_description": f"HTTP {status}, not JSON"}


def discover(http: Http, issuer: str) -> dict[str, Any]:
    url = issuer.rstrip("/") + "/.well-known/openid-configuration"
    status, doc = http.call(url)
    if status != 200 or "token_endpoint" not in doc:
        raise UtilError(
            "DISCOVERY_FAILED",
            EXIT_FAILED,
            f"{url} answered HTTP {status} without a token_endpoint.",
            "Check OAUTHTOKEN_ISSUER, or set OAUTHTOKEN_TOKEN_URL directly.",
        )
    return doc


def decode_jwt(token: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """Header and claims of a JWT, unverified; None for an opaque token."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        decoded = [json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4))) for p in parts[:2]]
    except ValueError:
        return None
    if not all(isinstance(d, dict) for d in decoded):
        return None
    return decoded[0], decoded[1]


def local_time(stamp: float) -> str:
    return dt.datetime.fromtimestamp(stamp).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


def client_auth(cfg: dict[str, Any], form: dict[str, str]) -> dict[str, str]:
    """Add the client's credentials to the form or to an Authorization header."""
    form["client_id"] = cfg["client_id"]
    secret = cfg["client_secret"]
    if not secret:
        return {}
    if cfg["auth"] == "post":
        form["client_secret"] = secret
        return {}
    pair = f"{urllib.parse.quote(cfg['client_id'], safe='')}:{urllib.parse.quote(secret, safe='')}"
    return {"Authorization": "Basic " + base64.b64encode(pair.encode()).decode()}


def oauth_error(status: int, body: dict[str, Any]) -> UtilError:
    code = str(body.get("error") or f"HTTP {status}")
    text = first_line(str(body.get("error_description") or ""))
    message = f"{code}: {text}" if text else code
    if code in REFUSING or status == 401:
        return UtilError(
            "REFUSED",
            EXIT_REFUSED,
            message,
            "Check the client id and secret (and that the secret has not expired), or the user.",
        )
    return UtilError("TOKEN_FAILED", EXIT_FAILED, message, "The OAuth error says why.")


def settings(env: Env, args: argparse.Namespace, report: Report) -> dict[str, Any]:
    flow = args.flow or env.choice("OAUTHTOKEN_FLOW", FLOWS, "client_credentials")
    cfg: dict[str, Any] = {
        "flow": flow,
        "issuer": env.text("OAUTHTOKEN_ISSUER"),
        "token_url": env.text("OAUTHTOKEN_TOKEN_URL"),
        "device_url": env.text("OAUTHTOKEN_DEVICE_URL"),
        "client_id": env.text("OAUTHTOKEN_CLIENT_ID"),
        "client_secret": env.secret("OAUTHTOKEN_CLIENT_SECRET") or "",
        "auth": env.choice("OAUTHTOKEN_AUTH", ("basic", "post"), "basic"),
        "scope": args.scope if args.scope is not None else env.text("OAUTHTOKEN_SCOPE"),
        "audience": env.text("OAUTHTOKEN_AUDIENCE"),
        "resource": env.text("OAUTHTOKEN_RESOURCE"),
        "user": env.text("OAUTHTOKEN_USER"),
        "password": env.secret("OAUTHTOKEN_PASSWORD") or "",
    }
    report.add_secret(cfg["client_secret"])
    report.add_secret(cfg["password"])
    if not cfg["client_id"]:
        raise bad_input("MISSING_SETTING", "OAUTHTOKEN_CLIENT_ID is empty.")
    if not cfg["issuer"] and not cfg["token_url"]:
        raise bad_input("MISSING_SETTING", "Set OAUTHTOKEN_ISSUER or OAUTHTOKEN_TOKEN_URL.")
    if flow == "client_credentials" and not cfg["client_secret"]:
        raise bad_input("MISSING_SETTING", "Client credentials need OAUTHTOKEN_CLIENT_SECRET.")
    if flow == "password" and not (cfg["user"] and cfg["password"]):
        raise bad_input("MISSING_SETTING", "The password flow needs OAUTHTOKEN_USER and _PASSWORD.")
    return cfg


def extras(cfg: dict[str, Any]) -> dict[str, str]:
    return {k: cfg[k] for k in ("scope", "audience", "resource") if cfg[k]}


def device_flow(http: Http, cfg: dict[str, Any], report: Report) -> tuple[int, dict[str, Any]]:
    if not cfg["device_url"]:
        raise bad_input(
            "MISSING_SETTING",
            "The device flow needs OAUTHTOKEN_DEVICE_URL or an issuer that publishes one.",
        )
    form: dict[str, str] = {}
    headers = client_auth(cfg, form)
    status, body = http.call(cfg["device_url"], form | extras(cfg), headers)
    if status != 200 or "device_code" not in body:
        raise oauth_error(status, body)
    report.add_secret(body["device_code"])
    where = body.get("verification_uri_complete") or body.get("verification_uri")
    report.say(f"Open {where} and enter the code {body.get('user_code', '')}")
    interval = float(body.get("interval", 5))
    deadline = time.monotonic() + float(body.get("expires_in", 900))
    while time.monotonic() < deadline:
        sleep(interval)
        poll = {"grant_type": DEVICE_GRANT, "device_code": body["device_code"]}
        status, answer = http.call(cfg["token_url"], form | poll, headers)
        error = answer.get("error")
        if error == "authorization_pending":
            continue
        if error == "slow_down":
            interval += 5
            continue
        if error == "expired_token":
            break
        return status, answer
    raise UtilError("EXPIRED", EXIT_FAILED, "The device code expired before sign-in finished.")


def request_token(http: Http, cfg: dict[str, Any], report: Report) -> dict[str, Any]:
    if cfg["flow"] == "device":
        status, body = device_flow(http, cfg, report)
    else:
        form = {"grant_type": cfg["flow"]}
        if cfg["flow"] == "password":
            form |= {"username": cfg["user"], "password": cfg["password"]}
        headers = client_auth(cfg, form)
        status, body = http.call(cfg["token_url"], form | extras(cfg), headers)
    if status != 200 or "access_token" not in body:
        raise oauth_error(status, body)
    return body


def show_claims(label: str, token: str, report: Report) -> dict[str, Any] | None:
    decoded = decode_jwt(token)
    if decoded is None:
        report.say(f"{label}: opaque (not a JWT), {len(token)} characters")
        return None
    header, claims = decoded
    report.say(f"{label}: JWT, alg {header.get('alg')}, kid {header.get('kid', '-')}")
    for key in SHOWN_CLAIMS:
        if key in claims:
            value = claims[key]
            if key in ("exp", "nbf", "iat") and isinstance(value, int | float):
                value = f"{value} ({local_time(value)})"
            report.say(f"  {key:<9} {value}")
    return {"header": header, "claims": claims}


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    cfg = settings(env, args, report)
    http = Http(ssl_context(env), env.seconds("OAUTHTOKEN_TIMEOUT", 15.0))
    if cfg["issuer"]:
        doc = discover(http, cfg["issuer"])
        cfg["token_url"] = cfg["token_url"] or doc["token_endpoint"]
        cfg["device_url"] = cfg["device_url"] or doc.get("device_authorization_endpoint", "")
    report.say(f"token endpoint: {cfg['token_url']} ({cfg['flow']})")
    started = time.monotonic()
    body = request_token(http, cfg, report)
    took = int((time.monotonic() - started) * 1000)
    token = str(body["access_token"])
    for name in ("refresh_token", "id_token"):
        report.add_secret(body.get(name))
    if not args.show_token:
        report.add_secret(token)
    result: dict[str, Any] = {
        "flow": cfg["flow"],
        "token_url": cfg["token_url"],
        "token_type": body.get("token_type"),
        "expires_in": body.get("expires_in"),
        "scope": body.get("scope"),
        "refresh_token": "refresh_token" in body,
        "id_token": "id_token" in body,
        "ms": took,
    }
    report.say(f"got a {body.get('token_type', 'token')} in {took} ms")
    if isinstance(body.get("expires_in"), int | float):
        expires = time.time() + float(body["expires_in"])
        result["expires_at"] = local_time(expires)
        report.say(f"expires in {int(body['expires_in'])} s, at {result['expires_at']}")
    if body.get("scope"):
        report.say(f"scope: {body['scope']}")
    result["access_token_jwt"] = show_claims("access token", token, report)
    if body.get("id_token"):
        result["id_token_jwt"] = show_claims("id token", str(body["id_token"]), report)
    if args.show_token:
        result["access_token"] = token
        report.say("")
        report.say(token)
    report.result.update(result)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--flow", choices=FLOWS, help="grant to use (OAUTHTOKEN_FLOW)")
    parser.add_argument("--scope", help="scopes, space-separated (OAUTHTOKEN_SCOPE)")
    parser.add_argument("--show-token", action="store_true", help="print the access token too")


def check_offline(report: Report) -> None:
    body = base64.urlsafe_b64encode(b'{"sub":"x"}').decode().rstrip("=")
    assert decode_jwt(f"e30.{body}.sig") == ({}, {"sub": "x"})
    report.say("JWT decoding: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "OAuth token: get a token and show its claims and expiry.",
        work,
        argv=argv,
        environ=environ,
        shape="check",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
