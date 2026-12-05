"""Spark connection check (REST: standalone master, history server or Livy).

Calls the REST endpoint of a Spark standalone master, a Spark history server or an Apache
Livy server (TLS; basic, bearer or Kerberos login), and reports cluster capacity, recent
applications or Livy sessions. With SPARK_SESSION_TEST=1 on Livy, starts a small session,
runs ``1 + 1`` and deletes the session again. For Spark Connect (sc://) use the sparkconnect
tool. Self-contained: needs only this file, ``.env`` and ``pyproject.toml``. Run it with::

    uv run spark.py            # reach the endpoint and read its state
    uv run spark.py --all      # plus details
    uv run spark.py --json     # machine-readable output

Exit codes: 0 ok, 1 network or other failure, 2 invalid settings, 3 login or permission
problem, 4 driver problem.
"""

from __future__ import annotations

# --- kit common: begin (generated from toolkit/template/kit_common.py; do not edit) ---
# Shared by every toolkit script. Edit toolkit/template/kit_common.py, then run
# `uv run python toolkit/template/sync_common.py` to copy it into each script.
import argparse
import contextlib
import importlib
import json
import os
import re
import socket
import sys
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote

EXIT_OK, EXIT_FAILED, EXIT_SETTINGS, EXIT_AUTH, EXIT_DRIVER = 0, 1, 2, 3, 4
NETWORK_HINT = (
    "Check the host and port, and whether a firewall, proxy or VPN blocks the connection."
)
TLS_HINT = "Point the CA setting at the CA bundle that signed the server certificate."
SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_ENV = SCRIPT_DIR / ".env"
MIN_SCRUB_LENGTH = 3  # shorter "secrets" would blank out ordinary letters

_ENV_LINE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
_PLACEHOLDER = re.compile(r"^<[^<>]+>$")
_TRUE = ("1", "true", "yes", "on")

# (regex searched in "<ExceptionType>: <message>", code, exit code, message, hint)
Rule = tuple[str, str, int, str, str]


class CheckError(Exception):
    """A failure with a code, an exit code and a hint. Never contains a secret."""

    def __init__(self, code: str, exit_code: int, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code
        self.message = message
        self.hint = hint


def _unquote(raw: str) -> str:
    raw = raw.strip()
    if raw[:1] in ("'", '"'):
        end = raw.find(raw[0], 1)
        if end > 0 and (raw[end + 1 :].strip() == "" or raw[end + 1 :].lstrip().startswith("#")):
            return raw[1:end]
    return re.split(r"\s+#", raw, maxsplit=1)[0].strip()


def load_env(path: Path, environ: MutableMapping[str, str]) -> None:
    """Read KEY=VALUE lines into ``environ``.

    Real environment variables win. Within the file a later line for the same key replaces an
    earlier one, so uncommenting a line at the end of .env takes effect. Values may be quoted;
    a quoted value may be followed by a comment: KEY="a #b" # note gives `a #b`.
    """
    if not path.is_file():
        return
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _ENV_LINE.match(stripped)
        if match:
            values[match.group(1)] = _unquote(match.group(2))
    for key, value in values.items():
        if key not in environ:
            environ[key] = value


def bad_setting(code: str, message: str, hint: str = "Edit .env.") -> CheckError:
    return CheckError(code, EXIT_SETTINGS, message, hint)


def local_path(value: str | None) -> str | None:
    """Relative paths in .env are relative to this script's folder, not the current one."""
    if not value:
        return value
    path = Path(value).expanduser()
    return str(path if path.is_absolute() else SCRIPT_DIR / path)


class Env:
    """Typed access to settings. Every error exits 2 and names the key, never its value."""

    def __init__(self, environ: Mapping[str, str]) -> None:
        self._environ = environ
        self.secrets: list[str] = []

    def _raw(self, key: str) -> str:
        value = (self._environ.get(key) or "").strip()
        if _PLACEHOLDER.match(value):
            raise bad_setting("PLACEHOLDER_SETTING", f"{key} still has its placeholder value.")
        return value

    def get(self, key: str, default: str | None = None) -> str | None:
        return self._raw(key) or default

    def secret(self, key: str) -> str | None:
        """Like get, but not stripped, and the value is scrubbed from every message."""
        value = self._environ.get(key) or ""
        if _PLACEHOLDER.match(value.strip()):
            raise bad_setting("PLACEHOLDER_SETTING", f"{key} still has its placeholder value.")
        if value:
            self.secrets.append(value)
        return value or None

    def require(self, *keys: str) -> None:
        missing = [key for key in keys if not self._raw(key)]
        if missing:
            raise bad_setting("MISSING_SETTING", f"Missing settings: {', '.join(missing)}.")

    def integer(self, key: str, default: int, low: int = 0, high: int = 2**31) -> int:
        raw = self._raw(key)
        if not raw:
            return default
        if not raw.lstrip("-").isdigit() or not low <= int(raw) <= high:
            raise bad_setting("BAD_SETTING", f"{key} must be a whole number from {low} to {high}.")
        return int(raw)

    def port(self, key: str, default: int) -> int:
        return self.integer(key, default, 1, 65535)

    def seconds(self, key: str, default: float) -> float:
        raw = self._raw(key)
        if not raw:
            return default
        try:
            value = float(raw)
        except ValueError:
            value = 0.0
        if value <= 0:
            raise bad_setting("BAD_SETTING", f"{key} must be a number of seconds above 0.")
        return value

    def flag(self, key: str) -> bool:
        return self._raw(key).lower() in _TRUE

    def choice(self, key: str, choices: Sequence[str], default: str) -> str:
        value = (self._raw(key) or default).lower()
        if value not in choices:
            raise bad_setting("BAD_SETTING", f"{key} must be one of: {', '.join(choices)}.")
        return value

    def path(self, key: str, *, must_exist: bool = True) -> str | None:
        value = local_path(self._raw(key) or None)
        if value and must_exist and not Path(value).exists():
            raise bad_setting("FILE_NOT_FOUND", f"{key} points to a file that does not exist.")
        return value


def parse_endpoints(raw: str, default_port: int) -> list[tuple[str, int]]:
    """``h1:p1,h2,[::1]:p3`` -> [(h1, p1), (h2, default), (::1, p3)]."""
    endpoints = []
    for part in (p.strip() for p in raw.split(",")):
        if not part:
            continue
        match = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?|([^:\s]+)(?::(\d+))?", part)
        if not match:
            raise bad_setting("BAD_HOST", f"Cannot read host {part!r}.")
        host = match.group(1) or match.group(3)
        port_text = match.group(2) or match.group(4)
        port = int(port_text) if port_text else default_port
        if not 0 < port < 65536:
            raise bad_setting("BAD_PORT", f"Port {port} is out of range.")
        endpoints.append((host, port))
    if not endpoints:
        raise bad_setting("MISSING_SETTING", "No host given.")
    return endpoints


def check_tcp(endpoints: Sequence[tuple[str, int]], timeout: float, report: Report) -> None:
    """Open and close a TCP connection to each endpoint, so network problems show first.

    Passes when at least one endpoint answers; the others become warnings.
    """
    failures = []
    reachable = []
    for host, port in endpoints:
        try:
            socket.create_connection((host, port), timeout=timeout).close()
            reachable.append(f"{host}:{port}")
        except TimeoutError:
            failures.append((f"{host}:{port}", "no answer", "TCP_TIMEOUT"))
        except socket.gaierror:
            failures.append((f"{host}:{port}", "host name not found", "DNS_FAILED"))
        except OSError as exc:
            failures.append((f"{host}:{port}", type(exc).__name__, "TCP_FAILED"))
    if not reachable:
        detail = "; ".join(f"{where}: {why}" for where, why, _ in failures)
        raise CheckError(failures[0][2], EXIT_FAILED, f"Cannot reach {detail}.", NETWORK_HINT)
    for where, why, _ in failures:
        report.warnings.append(f"{where} is not reachable ({why}).")
    report.step("network", ", ".join(reachable) + " reachable")


def scrub(text: str, secrets: Sequence[str]) -> str:
    for secret in sorted(secrets, key=len, reverse=True):
        if secret and len(secret) >= MIN_SCRUB_LENGTH:
            text = text.replace(secret, "***")
            if quote(secret, safe="") != secret:
                text = text.replace(quote(secret, safe=""), "***")
    return text


COMMON_RULES: tuple[Rule, ...] = (
    (
        r"CERTIFICATE_VERIFY_FAILED|certificate verify failed|self[- ]signed certificate",
        "TLS_CERT",
        EXIT_SETTINGS,
        "The server's TLS certificate is not trusted.",
        TLS_HINT,
    ),
    (
        r"WRONG_VERSION_NUMBER|wrong version number|UNSUPPORTED_PROTOCOL|unsupported protocol",
        "TLS_MISMATCH",
        EXIT_SETTINGS,
        "TLS is on at one end and off at the other.",
        "Check the TLS setting and the port: the server may expect plain text, or the reverse.",
    ),
    (
        r"hostname mismatch|doesn't match|does not match .*certificate",
        "TLS_HOSTNAME",
        EXIT_SETTINGS,
        "The certificate is for another host name.",
        "Connect with the name the certificate was issued for.",
    ),
    (
        r"gaierror|Name or service not known|nodename nor servname|getaddrinfo failed|"
        r"No address associated|Temporary failure in name resolution|could not translate host",
        "DNS_FAILED",
        EXIT_FAILED,
        "The host name could not be resolved.",
        "Check the host name, or use an IP address.",
    ),
    (
        r"ConnectionRefused|Connection refused|actively refused",
        "TCP_REFUSED",
        EXIT_FAILED,
        "The connection was refused.",
        NETWORK_HINT,
    ),
    (
        r"TimeoutError|timed out|Timeout",
        "TIMEOUT",
        EXIT_FAILED,
        "The connection timed out.",
        NETWORK_HINT,
    ),
    (
        r"ConnectionResetError|Connection reset|EOF occurred|unexpected eof|closed the connection",
        "CONNECTION_CLOSED",
        EXIT_FAILED,
        "The server closed the connection.",
        "A TLS mismatch or a firewall can do this. Check the TLS setting and the port.",
    ),
)


def classify_error(exc: BaseException, rules: Sequence[Rule], secrets: Sequence[str]) -> CheckError:
    """Turn a driver or network exception into a CheckError with a hint."""
    if isinstance(exc, CheckError):
        return exc
    text = scrub(f"{type(exc).__name__}: {exc}".strip(), secrets)
    first = text.splitlines()[0] if text else type(exc).__name__
    for pattern, code, exit_code, message, hint in (*rules, *COMMON_RULES):
        if re.search(pattern, text, re.IGNORECASE):
            return CheckError(code, exit_code, f"{message} Driver says: {first}", hint)
    return CheckError("UNEXPECTED", EXIT_FAILED, first)


def require_driver(import_name: str, script: str) -> Any:
    """Import a driver, never this script: a tool named like its driver (redis.py) would
    otherwise import itself, because Python puts the script's folder first on sys.path."""
    saved = sys.path[:]
    sys.path[:] = [p for p in sys.path if Path(p or ".").resolve() != SCRIPT_DIR]
    try:
        return importlib.import_module(import_name)
    except ImportError:
        raise CheckError(
            "DRIVER_MISSING",
            EXIT_DRIVER,
            f"The {import_name} package is not installed.",
            f"Run with `uv run {script}`, not `python {script}`.",
        ) from None
    finally:
        sys.path[:] = saved


@dataclass
class Item:
    name: str
    value: Any
    status: Literal["ok", "not visible", "error"] = "ok"


@dataclass
class Report:
    steps: list[dict[str, str]] = field(default_factory=list)
    info: list[Item] = field(default_factory=list)
    permissions: list[Item] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: CheckError | None = None

    def step(self, name: str, detail: str = "", status: str = "ok") -> None:
        self.steps.append({"name": name, "status": status, "detail": detail})


def probe(
    items: list[Item],
    name: str,
    fn: Callable[[], Any],
    *,
    denied: Sequence[str] = (),
    rules: Sequence[Rule] = (),
    secrets: Sequence[str] = (),
) -> None:
    """Run one info or permission probe. Denied means "not visible"; nothing here is fatal."""
    try:
        items.append(Item(name, fn()))
    except Exception as exc:  # noqa: BLE001 - each probe stands alone
        text = f"{type(exc).__name__}: {exc}"
        if any(re.search(p, text, re.IGNORECASE) for p in denied):
            items.append(Item(name, None, "not visible"))
        else:
            items.append(Item(name, classify_error(exc, rules, secrets).message, "error"))


def rows_value(rows: Sequence[Sequence[Any]]) -> Any:
    if len(rows) == 1 and len(rows[0]) == 1:
        return rows[0][0]
    if rows and all(len(r) == 1 for r in rows):
        return [r[0] for r in rows]
    return [list(r) for r in rows]


def sql_value(conn: Any, sql: str, params: Sequence[Any] | None = None) -> Any:
    """Run one query on a DB-API connection: a single value, a list, or a list of rows."""
    cursor = conn.cursor()
    try:
        if params is None:
            cursor.execute(sql)
        else:
            cursor.execute(sql, params)
        return rows_value([tuple(r) for r in cursor.fetchall()])
    finally:
        with contextlib.suppress(Exception):
            cursor.close()


def _format_value(value: Any) -> str:
    if isinstance(value, dict):
        value = [f"{k}: {v}" for k, v in value.items()]
    if isinstance(value, (list, tuple)):
        if not value:
            return "(none)"
        return "\n      " + "\n      ".join(
            ", ".join(map(str, v)) if isinstance(v, (list, tuple)) else str(v) for v in value
        )
    return str(value)


def print_human(report: Report) -> None:
    for step in report.steps:
        detail = f": {step['detail']}" if step["detail"] else ""
        print(f"[{step['status']}] {step['name']}{detail}")
    for title, items in (("Info", report.info), ("Permissions", report.permissions)):
        if not items:
            continue
        print(f"\n{title}")
        for item in items:
            if item.status == "error":
                shown = f"error: {item.value}"
            elif item.status == "not visible":
                shown = "not visible"
            else:
                shown = _format_value(item.value)
            print(f"  {item.name}: {shown}")
    for warning in report.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    if report.error:
        print(f"error: {report.error.code}: {report.error.message}", file=sys.stderr)
        if report.error.hint:
            print(f"hint: {report.error.hint}", file=sys.stderr)


def print_json(report: Report, exit_code: int) -> None:
    error = report.error
    data = {
        "ok": error is None,
        "exit_code": exit_code,
        "steps": report.steps,
        "info": [asdict(i) for i in report.info],
        "permissions": [asdict(i) for i in report.permissions],
        "warnings": report.warnings,
        "error": (
            {"code": error.code, "message": error.message, "hint": error.hint} if error else None
        ),
    }
    print(json.dumps(data, indent=2, default=str))
    if error:
        print(f"error: {error.code}: {error.message}", file=sys.stderr)


@dataclass
class Ctx:
    env: Env
    report: Report
    args: argparse.Namespace
    stack: contextlib.ExitStack
    show_info: bool
    show_perms: bool
    driver: Any = None

    def probe(self, items: list[Item], name: str, fn: Callable[[], Any], **kw: Any) -> None:
        kw.setdefault("secrets", self.env.secrets)
        probe(items, name, fn, **kw)


def run(
    description: str,
    check: Callable[[Ctx], None],
    *,
    argv: list[str] | None,
    environ: MutableMapping[str, str] | None,
    rules: Sequence[Rule] = (),
    driver: Any = None,
    extra_args: Callable[[argparse.ArgumentParser], None] | None = None,
) -> int:
    """Parse flags, load .env, run ``check`` and print the report. Returns the exit code."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--info", action="store_true", help="print identity and server info")
    parser.add_argument("--perms", action="store_true", help="print what the account may do")
    parser.add_argument("--all", action="store_true", help="same as --info --perms")
    parser.add_argument("--json", action="store_true", help="print JSON on stdout")
    parser.add_argument("--env", type=Path, help="settings file (default: .env next to the script)")
    if extra_args:
        extra_args(parser)
    args = parser.parse_args(argv)
    environ = os.environ if environ is None else environ
    load_env(args.env or DEFAULT_ENV, environ)
    env = Env(environ)
    report = Report()
    stack = contextlib.ExitStack()
    ctx = Ctx(
        env=env,
        report=report,
        args=args,
        stack=stack,
        show_info=args.info or args.all or (environ.get("SHOW_INFO") or "").lower() in _TRUE,
        show_perms=args.perms
        or args.all
        or (environ.get("SHOW_PERMISSIONS") or "").lower() in _TRUE,
        driver=driver,
    )
    try:
        check(ctx)
    except CheckError as exc:
        report.error = exc
    except Exception as exc:  # noqa: BLE001 - classified, never a traceback with secrets
        report.error = classify_error(exc, rules, env.secrets)
    finally:
        # ExitStack runs every callback even if one fails; a failed close never hides
        # the result.
        with contextlib.suppress(Exception):
            stack.close()
    report.warnings = [scrub(w, env.secrets) for w in report.warnings]
    exit_code = report.error.exit_code if report.error else EXIT_OK
    if args.json:
        print_json(report, exit_code)
    else:
        print_human(report)
    return exit_code


# --- kit common: end ---

import time  # noqa: E402
import warnings  # noqa: E402
from urllib.parse import urlsplit  # noqa: E402

RULES: tuple[Rule, ...] = (
    (
        r"\bHTTP 401\b",
        "AUTH_FAILED",
        EXIT_AUTH,
        "The server refused the login (HTTP 401).",
        "Check SPARK_AUTH and its settings (SPARK_USER / SPARK_PASSWORD, SPARK_TOKEN, or a "
        "Kerberos ticket from kinit).",
    ),
    (
        r"\bHTTP 403\b",
        "ACCESS_DENIED",
        EXIT_AUTH,
        "The server knows the login but refuses access (HTTP 403).",
        "Ask for view access (spark.acls / Livy access control / the gateway in front).",
    ),
    (
        r"\bHTTP 404\b",
        "NOT_FOUND",
        EXIT_SETTINGS,
        "This URL is not the expected Spark endpoint (HTTP 404).",
        "Check SPARK_URL and SPARK_MODE (master: port 8080, history: 18080, livy: 8998).",
    ),
    (
        r"SSLError|CERTIFICATE_VERIFY_FAILED",
        "TLS_FAILED",
        EXIT_SETTINGS,
        "The TLS connection failed.",
        "Check https:// against the port, and SPARK_CA.",
    ),
)
MODES = ("master", "history", "livy")
AUTH_MODES = ("none", "basic", "bearer", "kerberos")
DEFAULT_PORTS = {"master": 8080, "history": 18080, "livy": 8998}
LIST_LIMIT = 10


def read_settings(env: Env) -> dict[str, Any]:
    env.require("SPARK_URL")
    mode = env.choice("SPARK_MODE", MODES, "master")
    url = (env.get("SPARK_URL") or "").rstrip("/")
    parts = urlsplit(url if "://" in url else f"http://{url}")
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise bad_setting("BAD_SETTING", "SPARK_URL must look like https://host:port.")
    if parts.username or parts.password:
        raise bad_setting("BAD_SETTING", "Put credentials in SPARK_USER / SPARK_PASSWORD.")
    base = f"{parts.scheme}://{parts.netloc}{parts.path}".rstrip("/")
    token = env.secret("SPARK_TOKEN")
    auth = env.choice("SPARK_AUTH", AUTH_MODES, "bearer" if token else "none")
    env.require(
        *{"basic": ("SPARK_USER", "SPARK_PASSWORD"), "bearer": ("SPARK_TOKEN",)}.get(auth, ())
    )
    session_test = env.flag("SPARK_SESSION_TEST")
    if session_test and mode != "livy":
        raise bad_setting("BAD_SETTING", "SPARK_SESSION_TEST works with SPARK_MODE=livy only.")
    return {
        "mode": mode,
        "base": base,
        "https": parts.scheme == "https",
        "endpoint": (parts.hostname, parts.port or DEFAULT_PORTS[mode]),
        "auth": auth,
        "user": env.get("SPARK_USER"),
        "password": env.secret("SPARK_PASSWORD"),
        "token": token,
        "proxy_user": env.get("SPARK_PROXY_USER"),
        "ca": env.path("SPARK_CA"),
        "verify": (env.get("SPARK_VERIFY") or "1").lower() not in ("0", "false", "no", "off"),
        "session_test": session_test,
        "session_kind": env.choice("SPARK_SESSION_KIND", ("pyspark", "spark", "sql"), "pyspark"),
        "timeout": env.seconds("SPARK_TIMEOUT", 15.0),
        "session_timeout": env.seconds("SPARK_SESSION_TIMEOUT", 300.0),
    }


class Http:
    def __init__(self, driver: Any, settings: dict[str, Any]) -> None:
        self.settings = settings
        self.session = driver.Session()
        self.session.headers["User-Agent"] = "debox-kit"
        # Livy rejects state-changing calls without this header when CSRF protection is on.
        self.session.headers["X-Requested-By"] = "debox-kit"
        if settings["auth"] == "basic":
            self.session.auth = (settings["user"], settings["password"])
        elif settings["auth"] == "bearer":
            self.session.headers["Authorization"] = f"Bearer {settings['token']}"
        elif settings["auth"] == "kerberos":
            gssapi = _gssapi("spark.py")
            self.session.auth = gssapi.HTTPSPNEGOAuth(mutual_authentication=gssapi.OPTIONAL)

    def call(self, method: str, path: str, **kwargs: Any) -> Any:
        response = self.session.request(
            method,
            self.settings["base"] + path,
            timeout=self.settings["timeout"],
            verify=self.settings["ca"] or self.settings["verify"],
            **kwargs,
        )
        if response.status_code >= 400:
            raise RuntimeError(f"HTTP {response.status_code} on {path}")
        try:
            return response.json()
        except ValueError:
            raise CheckError(
                "NOT_JSON",
                EXIT_SETTINGS,
                f"{path} did not answer with JSON.",
                "Check SPARK_URL and SPARK_MODE; a login page or proxy may be in the way.",
            ) from None

    def close(self) -> None:
        self.session.close()


def check_master(ctx: Ctx, http: Http) -> None:
    state = http.call("GET", "/json/")
    status = state.get("status", "?")
    workers = state.get("workers") or []
    alive = [w for w in workers if w.get("state") == "ALIVE"]
    if status != "ALIVE":
        raise CheckError(
            "MASTER_NOT_ALIVE",
            EXIT_FAILED,
            f"The master reports {status}.",
            "A standby master in an HA pair reports STANDBY; point SPARK_URL at the active one.",
        )
    ctx.report.step(
        "master",
        f"ALIVE, {len(alive)} of {len(workers)} workers alive, "
        f"{state.get('coresused', 0)}/{state.get('cores', 0)} cores used",
    )
    if not alive:
        ctx.report.warnings.append("No worker is alive: applications will wait for resources.")
    if ctx.show_info:
        ctx.report.info.append(Item("url", state.get("url")))
        memory = f"{state.get('memoryused', 0)} / {state.get('memory', 0)} MB used"
        ctx.report.info.append(Item("memory", memory))
        apps = [f"{a.get('name')} ({a.get('state')})" for a in state.get("activeapps") or []]
        ctx.report.info.append(Item("active_apps", apps[:LIST_LIMIT] or "(none)"))
        ctx.report.info.append(
            Item("workers", [f"{w.get('host')} {w.get('state')}" for w in workers][:LIST_LIMIT])
        )


def check_history(ctx: Ctx, http: Http) -> None:
    version = http.call("GET", "/api/v1/version").get("spark", "?")
    apps = http.call("GET", f"/api/v1/applications?limit={LIST_LIMIT}")
    ctx.report.step("history", f"Spark {version}, {len(apps)} recent applications listed")
    if ctx.show_info:
        lines = []
        for app in apps:
            attempt = (app.get("attempts") or [{}])[-1]
            done = "completed" if attempt.get("completed") else "running"
            lines.append(f"{app.get('name')} ({done}, {attempt.get('sparkUser', '?')})")
        ctx.report.info.append(Item("applications", lines or "(none)"))


def check_livy(ctx: Ctx, http: Http, settings: dict[str, Any]) -> None:
    sessions = http.call("GET", "/sessions")
    batches = http.call("GET", "/batches")
    if ctx.show_info:
        ctx.probe(
            ctx.report.info, "livy_version", lambda: http.call("GET", "/version").get("version")
        )
    ctx.report.step(
        "livy",
        f"{sessions.get('total', len(sessions.get('sessions', [])))} sessions, "
        f"{batches.get('total', len(batches.get('sessions', [])))} batches visible",
    )
    if ctx.show_info:
        lines = [
            f"#{s.get('id')} {s.get('kind', '')} {s.get('state')} ({s.get('owner') or '?'})"
            for s in sessions.get("sessions", [])
        ]
        ctx.report.info.append(Item("sessions", lines[:LIST_LIMIT] or "(none)"))
    if settings["session_test"]:
        ctx.report.step("session test", livy_session(http, settings))


def livy_session(http: Http, settings: dict[str, Any]) -> str:
    body: dict[str, Any] = {"kind": settings["session_kind"], "name": "debox-kit"}
    if settings["proxy_user"]:
        body["proxyUser"] = settings["proxy_user"]
    session = http.call("POST", "/sessions", json=body)
    sid = session["id"]
    started = time.monotonic()
    try:
        state = _wait(http, f"/sessions/{sid}", ("idle",), settings["session_timeout"])
        code = {"pyspark": "1 + 1", "spark": "1 + 1", "sql": "SELECT 1 + 1"}[
            settings["session_kind"]
        ]
        statement = http.call("POST", f"/sessions/{sid}/statements", json={"code": code})
        result = _wait(
            http,
            f"/sessions/{sid}/statements/{statement['id']}",
            ("available",),
            settings["session_timeout"],
        )
        output = result.get("output") or {}
        if output.get("status") != "ok":
            raise RuntimeError(f"statement failed: {output.get('ename')}: {output.get('evalue')}")
    finally:
        with contextlib.suppress(Exception):
            http.call("DELETE", f"/sessions/{sid}")
    seconds = time.monotonic() - started
    kind = state.get("kind", settings["session_kind"])
    return f"session #{sid} ({kind}) ran 1 + 1 in {seconds:.0f}s, deleted"


def _wait(http: Http, path: str, done: tuple[str, ...], timeout: float) -> dict:
    deadline = time.monotonic() + timeout
    while True:
        state = http.call("GET", path)
        if state.get("state") in done:
            return state
        if state.get("state") in ("error", "dead", "killed", "shutting_down", "cancelled"):
            log = " ".join((state.get("log") or [])[-3:])[:300]
            raise CheckError(
                "SESSION_FAILED",
                EXIT_FAILED,
                f"The Livy session ended in state {state.get('state')}. {log}".strip(),
                "Check the YARN / Kubernetes queue and the session log on the Livy server.",
            )
        if time.monotonic() > deadline:
            raise CheckError(
                "SESSION_TIMEOUT",
                EXIT_FAILED,
                f"Still {state.get('state')} after {timeout:.0f}s.",
                "The cluster may have no free resources; raise SPARK_SESSION_TIMEOUT or check "
                "the queue.",
            )
        time.sleep(2)


def check(ctx: Ctx) -> None:
    settings = read_settings(ctx.env)
    ctx.report.step(
        "settings", f"{settings['mode']} at {settings['base']} (auth: {settings['auth']})"
    )
    if not settings["https"] and settings["auth"] in ("basic", "bearer"):
        ctx.report.warnings.append("http:// sends the credentials unencrypted.")
    if not settings["verify"]:
        ctx.report.warnings.append("TLS certificate verification is off (SPARK_VERIFY=0).")
        warnings.filterwarnings("ignore", message="Unverified HTTPS request")
    check_tcp([settings["endpoint"]], settings["timeout"], ctx.report)
    driver = ctx.driver or require_driver("requests", "spark.py")
    http = Http(driver, settings)
    ctx.stack.callback(http.close)
    if settings["mode"] == "master":
        check_master(ctx, http)
    elif settings["mode"] == "history":
        check_history(ctx, http)
    else:
        check_livy(ctx, http, settings)


def _gssapi(script: str) -> Any:
    """Kerberos support is optional: requests-gssapi needs the system Kerberos library."""
    try:
        return require_driver("requests_gssapi", script)
    except CheckError:
        raise CheckError(
            "DRIVER_MISSING",
            EXIT_DRIVER,
            "Kerberos needs the requests-gssapi package, which is not installed.",
            f"Run `uv run --with requests-gssapi {script}` on a machine with Kerberos "
            "(MIT krb5 or Heimdal; on Windows it uses SSPI).",
        ) from None


def main(
    argv: list[str] | None = None,
    *,
    driver: Any = None,
    environ: MutableMapping[str, str] | None = None,
) -> int:
    return run(
        "Spark connection check (REST).",
        check,
        argv=argv,
        environ=environ,
        rules=RULES,
        driver=driver,
    )


if __name__ == "__main__":
    sys.exit(main())
