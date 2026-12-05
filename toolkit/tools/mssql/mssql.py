"""SQL Server connection check.

Logs in, runs ``select 1`` and, on request, prints login info, roles and permissions. Works
with Azure SQL Database, Managed Instance, Synapse and Fabric warehouses too. SQL logins and
Windows (NTLM) logins as DOMAIN\\user. Self-contained: needs only this file, ``.env`` and
``pyproject.toml``. Run it with::

    uv run mssql.py            # login check
    uv run mssql.py --all      # plus login info, roles and permissions
    uv run mssql.py --json     # machine-readable output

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

USER_HINT = "Check MSSQL_USER and MSSQL_PASSWORD; Windows logins are DOMAIN\\user."

RULES: tuple[Rule, ...] = (
    (
        r"\b40615\b|Client with IP address .* is not allowed",
        "AZURE_FIREWALL",
        EXIT_AUTH,
        "The Azure SQL firewall does not allow this client IP.",
        "Ask for a server firewall rule for this machine's public IP.",
    ),
    (
        r"\b18488\b|password .* must be changed",
        "PASSWORD_EXPIRED",
        EXIT_AUTH,
        "The password must be changed before this login can be used.",
        "Ask the DBA to reset it.",
    ),
    (
        r"\b18486\b|account is currently locked",
        "ACCOUNT_LOCKED",
        EXIT_AUTH,
        "The login is locked out.",
        "Ask the DBA to unlock it.",
    ),
    (
        r"\b18452\b|untrusted domain",
        "UNTRUSTED_DOMAIN",
        EXIT_AUTH,
        "The Windows login is from a domain the server does not trust.",
        "Use a SQL login, or DOMAIN\\user from a trusted domain.",
    ),
    (
        r"\b4060\b|Cannot open database",
        "NO_DATABASE",
        EXIT_SETTINGS,
        "The database does not exist or the login cannot open it.",
        "Check MSSQL_DATABASE, or leave it empty to use the login's default database.",
    ),
    (
        r"\b18456\b|Login failed for user",
        "AUTH_FAILED",
        EXIT_AUTH,
        "Login failed: wrong user name or password, or the login is disabled.",
        USER_HINT,
    ),
    (
        r"requires encryption|encryption is required|SSL routines|TLS",
        "ENCRYPTION",
        EXIT_SETTINGS,
        "The client and server disagree on encryption.",
        "Set MSSQL_ENCRYPT=require (Azure SQL needs it), or request.",
    ),
    (
        r"Unknown host|Unable to resolve",
        "DNS_FAILED",
        EXIT_FAILED,
        "The host name could not be resolved.",
        "Check MSSQL_HOST.",
    ),
    (
        r"\b20009\b|Unable to connect|Adaptive Server is unavailable|Connection refused",
        "CANNOT_CONNECT",
        EXIT_FAILED,
        "Could not connect to the server.",
        NETWORK_HINT + " For a named instance, SQL Browser (UDP 1434) must answer, or set "
        "MSSQL_PORT to the instance's port.",
    ),
    (
        r"\b20002\b|Adaptive Server connection failed",
        "LOGIN_HANDSHAKE",
        EXIT_FAILED,
        "The server closed the connection during login.",
        "Check MSSQL_ENCRYPT and MSSQL_TDS_VERSION (7.4 for 2012+, 7.3 for 2008).",
    ),
)
DENIED = (
    r"\b229\b",
    r"\b297\b",
    r"\b300\b",
    r"permission was denied",
    r"VIEW SERVER STATE",
    r"Invalid object name",
)
ENCRYPT_CHOICES = ("off", "request", "require")
TDS_VERSIONS = ("7.0", "7.1", "7.2", "7.3", "7.4")

INFO_QUERIES: tuple[tuple[str, str], ...] = (
    ("login", "select suser_sname()"),
    ("database_user", "select user_name()"),
    ("database", "select db_name()"),
    ("server_name", "select @@servername"),
    ("edition", "select cast(serverproperty('Edition') as nvarchar(200))"),
    ("product_version", "select cast(serverproperty('ProductVersion') as nvarchar(50))"),
    ("engine_edition", "select cast(serverproperty('EngineEdition') as int)"),
    ("collation", "select cast(serverproperty('Collation') as nvarchar(200))"),
    ("availability_groups", "select cast(serverproperty('IsHadrEnabled') as int)"),
    (
        "connection (encrypt, auth, protocol)",
        "select encrypt_option, auth_scheme, net_transport from sys.dm_exec_connections "
        "where session_id = @@spid",
    ),
)

PERMISSION_QUERIES: tuple[tuple[str, str], ...] = (
    (
        "server_roles",
        "select name from sys.server_principals where type = 'R' "
        "and is_srvrolemember(name) = 1 order by name",
    ),
    (
        "database_roles",
        "select name from sys.database_principals where type = 'R' "
        "and is_rolemember(name) = 1 order by name",
    ),
    (
        "server_permissions",
        "select permission_name from fn_my_permissions(null, 'SERVER') order by 1",
    ),
    (
        "database_permissions",
        "select permission_name from fn_my_permissions(null, 'DATABASE') order by 1",
    ),
    ("accessible_databases", "select name from sys.databases where has_dbaccess(name) = 1"),
)


def read_settings(env: Env) -> dict[str, Any]:
    env.require("MSSQL_HOST", "MSSQL_USER")
    host, instance = env.get("MSSQL_HOST") or "", env.get("MSSQL_INSTANCE")
    port = env.port("MSSQL_PORT", 0 if instance else 1433)
    timeout = env.seconds("MSSQL_TIMEOUT", 10.0)
    params: dict[str, Any] = {
        "server": f"{host}\\{instance}" if instance and not port else host,
        "user": env.get("MSSQL_USER"),
        "password": env.secret("MSSQL_PASSWORD") or "",
        "login_timeout": max(1, round(timeout)),
        "appname": "debox-kit",
        "tds_version": env.choice("MSSQL_TDS_VERSION", TDS_VERSIONS, "7.4"),
        "encryption": env.choice("MSSQL_ENCRYPT", ENCRYPT_CHOICES, "request"),
        "autocommit": True,
    }
    if port:
        params["port"] = str(port)
    database = env.get("MSSQL_DATABASE")
    if database:
        params["database"] = database
    if env.flag("MSSQL_READ_ONLY"):
        params["read_only"] = True
    params["_host"], params["_port"], params["_timeout"] = host, port, timeout
    return params


def _freetds_config(ctx: Ctx, encryption: str) -> None:
    """Set encryption through a throwaway freetds.conf too: some pymssql builds ignore the
    ``encryption`` argument, and a check that asked for TLS must not silently go without."""
    import tempfile  # noqa: PLC0415 - only needed here

    folder = Path(ctx.stack.enter_context(tempfile.TemporaryDirectory(prefix="kit-mssql-")))
    conf = folder / "freetds.conf"
    conf.write_text(f"[global]\n\tencryption = {encryption}\n", encoding="utf-8")
    previous = os.environ.get("FREETDSCONF")
    os.environ["FREETDSCONF"] = str(conf)

    def restore() -> None:
        if previous is None:
            os.environ.pop("FREETDSCONF", None)
        else:
            os.environ["FREETDSCONF"] = previous

    ctx.stack.callback(restore)


def _readable(exc: BaseException) -> BaseException:
    """pymssql packs (number, b"message\\n...") into args; keep the number and first line."""
    args = getattr(exc, "args", ())
    if len(args) == 1 and isinstance(args[0], tuple):
        args = args[0]
    if len(args) == 2 and isinstance(args[1], bytes):
        first = args[1].decode("utf-8", "replace").split("DB-Lib error", 1)[0].strip()
        first = first or args[1].decode("utf-8", "replace").strip().splitlines()[-1]
        return type(type(exc).__name__, (Exception,), {})(f"{args[0]}: {first}")
    return exc


def check(ctx: Ctx) -> None:
    params = read_settings(ctx.env)
    host, port, timeout = params.pop("_host"), params.pop("_port"), params.pop("_timeout")
    where = f"{host}:{port}" if port else params["server"]
    ctx.report.step("settings", f"{params['user']} @ {where}, encryption {params['encryption']}")
    if port:  # a named instance without a port is found through SQL Browser over UDP
        check_tcp([(host, port)], timeout, ctx.report)
    driver = ctx.driver or require_driver("pymssql", "mssql.py")
    _freetds_config(ctx, params["encryption"])
    try:
        conn = driver.connect(**params)
    except Exception as exc:  # noqa: BLE001 - classified below
        error = classify_error(_readable(exc), RULES, ctx.env.secrets)
        if error.code == "AUTH_FAILED" and "database" in params:
            error.hint += " SQL Server reports a database it cannot open the same way: check "
            error.hint += "MSSQL_DATABASE too."
        raise error from None
    ctx.stack.callback(conn.close)
    ctx.report.step("login", f"pymssql {getattr(driver, '__version__', '?')}")
    ctx.report.step("select 1", str(sql_value(conn, "select 1")))
    version = str(sql_value(conn, "select @@version")).splitlines()[0]
    ctx.report.step("server_version", version)
    if ctx.show_info:
        for name, sql in INFO_QUERIES:
            ctx.probe(
                ctx.report.info,
                name,
                lambda sql=sql: sql_value(conn, sql),
                denied=DENIED,
                rules=RULES,
            )
    if ctx.show_perms:
        for name, sql in PERMISSION_QUERIES:
            ctx.probe(
                ctx.report.permissions,
                name,
                lambda sql=sql: sql_value(conn, sql),
                denied=DENIED,
                rules=RULES,
            )


def main(
    argv: list[str] | None = None,
    *,
    driver: Any = None,
    environ: MutableMapping[str, str] | None = None,
) -> int:
    return run(
        "SQL Server connection check.",
        check,
        argv=argv,
        environ=environ,
        rules=RULES,
        driver=driver,
    )


if __name__ == "__main__":
    sys.exit(main())
