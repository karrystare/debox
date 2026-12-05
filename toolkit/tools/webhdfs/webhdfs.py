"""HDFS (WebHDFS / HttpFS / Knox) connection check.

Talks to the NameNode's WebHDFS REST API (or an HttpFS server, or an Apache Knox gateway),
finds the home folder, reads a folder's status, lists it and, on request, prints the
folder entries and whether the user may read, write and enter it; with
``WEBHDFS_WRITE_TEST=1`` it also creates and deletes a small file (which also proves the
DataNodes are reachable). With several NameNode URLs it picks the active one.
Self-contained: needs only this file, ``.env`` and ``pyproject.toml``. Run it with::

    uv run webhdfs.py            # login check and folder listing
    uv run webhdfs.py --all      # plus entries and access rights
    uv run webhdfs.py --json     # machine-readable output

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
from urllib.parse import quote as url_quote  # noqa: E402
from urllib.parse import urlsplit  # noqa: E402

RULES: tuple[Rule, ...] = (
    (
        r"SSLError|CERTIFICATE_VERIFY_FAILED|WRONG_VERSION_NUMBER|wrong version number",
        "TLS_FAILED",
        EXIT_SETTINGS,
        "The TLS connection failed.",
        "Check http:// or https:// in WEBHDFS_URL (9870 http, 9871 https), and WEBHDFS_CA.",
    ),
    (
        r"NewConnectionError|Max retries exceeded|Connection refused|ConnectTimeout",
        "CANNOT_CONNECT",
        EXIT_FAILED,
        "Could not connect to the server.",
        NETWORK_HINT,
    ),
)
AUTH_MODES = ("simple", "basic", "kerberos")
LIST_LIMIT = 50
REMOTE_ERRORS = {
    "FileNotFoundException": (
        "NO_PATH",
        EXIT_SETTINGS,
        "The path does not exist.",
        "Check WEBHDFS_PATH.",
    ),
    "AccessControlException": (
        "ACCESS_DENIED",
        EXIT_AUTH,
        "HDFS refused access to the path.",
        "Check the path's owner and permissions (or Ranger / ACL policies).",
    ),
    "SecurityException": (
        "AUTH_FAILED",
        EXIT_AUTH,
        "The cluster refused the login.",
        "Check WEBHDFS_AUTH.",
    ),
    "StandbyException": (
        "STANDBY",
        EXIT_FAILED,
        "This NameNode is the standby.",
        "List both NameNodes in WEBHDFS_URL (comma-separated).",
    ),
}


class WebHdfs:
    def __init__(self, driver: Any, settings: dict[str, Any], base: str) -> None:
        self.session = driver.Session()
        self.session.headers["User-Agent"] = "debox-kit"
        if settings["auth"] == "basic":
            self.session.auth = (settings["user"], settings["password"] or "")
        elif settings["auth"] == "kerberos":
            gssapi = require_driver("requests_gssapi", "webhdfs.py")
            self.session.auth = gssapi.HTTPSPNEGOAuth(mutual_authentication=gssapi.OPTIONAL)
        self.settings = settings
        self.base = base
        self.verify = settings["verify"]  # per request: session verify loses to env bundles
        self.timeout = settings["timeout"]

    def call(self, method: str, path: str, op: str, **params: Any) -> Any:
        query = {"op": op, **params}
        if self.settings["auth"] == "simple":
            query["user.name"] = self.settings["user"]
        url = self.base + url_quote(path if path.startswith("/") else "/" + path)
        response = self.session.request(
            method,
            url,
            params=query,
            timeout=self.timeout,
            verify=self.verify,
            allow_redirects=False,
        )
        if response.status_code in (200, 201, 307):
            return response.json() if response.content else {}
        raise remote_error(response)

    def close(self) -> None:
        self.session.close()


def remote_error(response: Any) -> CheckError:
    try:
        remote = response.json().get("RemoteException", {})
    except ValueError:
        remote = {}
    name = remote.get("exception", "")
    lines = (remote.get("message") or "").strip().splitlines()
    detail = lines[0][:200] if lines else ""  # Java stack traces follow the first line
    if name in REMOTE_ERRORS:
        code, exit_code, message, hint = REMOTE_ERRORS[name]
        return CheckError(code, exit_code, f"{message} ({detail})" if detail else message, hint)
    if response.status_code == 401:
        return CheckError(
            "AUTH_FAILED",
            EXIT_AUTH,
            "The server refused the login (HTTP 401).",
            "Set WEBHDFS_AUTH=kerberos for a Kerberos cluster, or basic with the Knox password.",
        )
    if response.status_code == 403:
        return CheckError(
            "ACCESS_DENIED", EXIT_AUTH, "Access denied (HTTP 403).", "Ask for access."
        )
    if response.status_code == 404:
        return CheckError(
            "NOT_WEBHDFS",
            EXIT_SETTINGS,
            "The server answered 404: WebHDFS is not at this URL.",
            "Check WEBHDFS_URL (NameNode port 9870, HttpFS 14000, or the Knox gateway path).",
        )
    what = f"{name}: {detail}" if name else f"HTTP {response.status_code}"
    return CheckError("REMOTE_ERROR", EXIT_FAILED, f"WebHDFS answered {what}.")


def base_url(url: str) -> str:
    url = url.rstrip("/")
    return url if url.endswith("/webhdfs/v1") else url + "/webhdfs/v1"


def read_settings(env: Env) -> dict[str, Any]:
    env.require("WEBHDFS_URL")
    urls = [u.strip() for u in (env.get("WEBHDFS_URL") or "").split(",") if u.strip()]
    endpoints = []
    for url in urls:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise bad_setting("BAD_SETTING", "WEBHDFS_URL must look like http://namenode:9870.")
        endpoints.append((parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)))
    auth = env.choice("WEBHDFS_AUTH", AUTH_MODES, "simple")
    user = env.get("WEBHDFS_USER")
    if auth in ("simple", "basic") and not user:
        raise bad_setting("MISSING_SETTING", f"WEBHDFS_AUTH={auth} needs WEBHDFS_USER.")
    verify: Any = env.path("WEBHDFS_CA") or True
    if (env.get("WEBHDFS_VERIFY") or "1").lower() in ("0", "false", "no", "off"):
        verify = False
    return {
        "urls": urls,
        "endpoints": endpoints,
        "auth": auth,
        "user": user,
        "password": env.secret("WEBHDFS_PASSWORD"),
        "path": env.get("WEBHDFS_PATH"),
        "verify": verify,
        "write_test": env.flag("WEBHDFS_WRITE_TEST"),
        "timeout": env.seconds("WEBHDFS_TIMEOUT", 10.0),
    }


def connect(driver: Any, settings: dict[str, Any], report: Report) -> tuple[WebHdfs, str]:
    """The first NameNode that answers GETHOMEDIRECTORY and is not standby."""
    last: CheckError | None = None
    for url in settings["urls"]:
        client = WebHdfs(driver, settings, base_url(url))
        try:
            home = client.call("GET", "/", "GETHOMEDIRECTORY")["Path"]
            return client, home
        except CheckError as exc:
            client.close()
            if exc.code != "STANDBY" or url == settings["urls"][-1]:
                raise
            report.warnings.append(f"{url} is the standby NameNode.")
            last = exc
    raise last or CheckError("NO_NAMENODE", EXIT_FAILED, "No NameNode answered.")


def check(ctx: Ctx) -> None:
    settings = read_settings(ctx.env)
    who = settings["user"] or "(Kerberos ticket)"
    ctx.report.step("settings", f"{who} @ {', '.join(settings['urls'])} ({settings['auth']})")
    if settings["verify"] is False:
        ctx.report.warnings.append("TLS certificate verification is off (WEBHDFS_VERIFY=0).")
        warnings.filterwarnings("ignore", message="Unverified HTTPS request")
    check_tcp(settings["endpoints"], settings["timeout"], ctx.report)
    driver = ctx.driver or require_driver("requests", "webhdfs.py")
    client, home = connect(driver, settings, ctx.report)
    ctx.stack.callback(client.close)
    ctx.report.step("login", f"home {home}")
    path = settings["path"] or home
    status = client.call("GET", path, "GETFILESTATUS")["FileStatus"]
    ctx.report.step(
        "status",
        f"{path}: {status.get('type', '?').lower()} "
        f"{status.get('owner')}:{status.get('group')} {status.get('permission')}",
    )
    entries: list[str] = []
    if status.get("type") == "DIRECTORY":
        listing = client.call("GET", path, "LISTSTATUS")["FileStatuses"]["FileStatus"]
        entries = [e["pathSuffix"] + ("/" if e.get("type") == "DIRECTORY" else "") for e in listing]
        ctx.report.step("list", f"{path}: {len(entries)} entries")
    if ctx.show_info:
        ctx.report.info.append(Item("home", home))
        ctx.report.info.append(Item("path", path))
        ctx.report.info.append(Item("replication", status.get("replication")))
        ctx.probe(
            ctx.report.info,
            "content_summary",
            lambda: _summary(client, path),
        )
    if ctx.show_perms:
        more = [f"(+{len(entries) - LIST_LIMIT} more)"] if len(entries) > LIST_LIMIT else []
        ctx.report.permissions.append(
            Item("entries", sorted(entries)[:LIST_LIMIT] + more or "(empty)")
        )
        for action in ("r--", "-w-", "--x"):
            ctx.probe(
                ctx.report.permissions,
                f"access {action}",
                lambda action=action: _access(client, path, action),
            )
    if settings["write_test"]:
        ctx.report.step("write test", write_test(driver, client, path, settings))
    elif ctx.show_perms:
        ctx.report.permissions.append(Item("write_test", "skipped (set WEBHDFS_WRITE_TEST=1)"))


def _summary(client: WebHdfs, path: str) -> str:
    summary = client.call("GET", path, "GETCONTENTSUMMARY")["ContentSummary"]
    return (
        f"{summary.get('directoryCount')} folders, {summary.get('fileCount')} files, "
        f"{summary.get('length')} bytes"
    )


def _access(client: WebHdfs, path: str, action: str) -> str:
    try:
        client.call("GET", path, "CHECKACCESS", fsaction=action)
        return "allowed"
    except CheckError as exc:
        if exc.code == "ACCESS_DENIED":
            return "denied"
        raise


def write_test(driver: Any, client: WebHdfs, folder: str, settings: dict[str, Any]) -> str:
    path = folder.rstrip("/") + f"/.debox-kit-{int(time.time())}.tmp"
    # Two steps: the NameNode names a DataNode, then the data goes there.
    answer = client.call("PUT", path, "CREATE", overwrite="true", noredirect="true")
    location = answer.get("Location")
    if not location:
        raise CheckError("REMOTE_ERROR", EXIT_FAILED, "CREATE did not name a DataNode.")
    try:
        response = client.session.put(
            location,
            data=b"debox kit write test\n",
            timeout=settings["timeout"],
            verify=settings["verify"],
        )
    except Exception as exc:  # noqa: BLE001 - reported with the DataNode host
        raise CheckError(
            "DATANODE_UNREACHABLE",
            EXIT_FAILED,
            f"The NameNode works but the DataNode at {urlsplit(location).netloc} is not "
            f"reachable ({type(exc).__name__}).",
            "Reads and writes of file data go to the DataNodes directly; open their ports "
            "or use an HttpFS or Knox gateway URL instead.",
        ) from exc
    if response.status_code not in (200, 201):
        raise remote_error(response)
    client.call("DELETE", path, "DELETE")
    return f"created and deleted {path}"


def main(
    argv: list[str] | None = None,
    *,
    driver: Any = None,
    environ: MutableMapping[str, str] | None = None,
) -> int:
    return run(
        "HDFS (WebHDFS) connection check.",
        check,
        argv=argv,
        environ=environ,
        rules=RULES,
        driver=driver,
    )


if __name__ == "__main__":
    sys.exit(main())
