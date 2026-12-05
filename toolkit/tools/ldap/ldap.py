"""LDAP and Active Directory connection check.

Connects over LDAP, LDAP with StartTLS or LDAPS, binds (simple, NTLM or anonymous), asks
the server who it thinks you are and reads its root entry. On request it prints the server
facts and naming contexts, and your own entry's groups. Works with Active Directory,
OpenLDAP, 389 Directory Server, FreeIPA and other LDAP v3 servers. Read-only.
Self-contained: needs only this file, ``.env`` and ``pyproject.toml``. Run it with::

    uv run ldap.py            # bind check
    uv run ldap.py --all      # plus server facts and your groups
    uv run ldap.py --json     # machine-readable output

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

import ssl  # noqa: E402
from urllib.parse import urlsplit  # noqa: E402

# Active Directory explains a failed bind with a "data <code>" sub-status.
RULES: tuple[Rule, ...] = (
    (
        r"data 775",
        "ACCOUNT_LOCKED",
        EXIT_AUTH,
        "The account is locked out.",
        "Wait for the lockout to end or ask an admin to unlock it.",
    ),
    (
        r"data 532|data 773",
        "PASSWORD_EXPIRED",
        EXIT_AUTH,
        "The password has expired or must be changed at next logon.",
        "Change the password (for example by signing in to Windows) and try again.",
    ),
    (
        r"data 533|data 701",
        "ACCOUNT_DISABLED",
        EXIT_AUTH,
        "The account is disabled or expired.",
        "Ask an admin to enable it.",
    ),
    (
        r"data 530|data 531",
        "LOGON_RESTRICTED",
        EXIT_AUTH,
        "The account may not log on at this time or from this computer.",
        "Ask an admin about the account's logon hours and allowed workstations.",
    ),
    (
        r"invalidCredentials|data 52e|LDAPInvalidCredentialsResult",
        "AUTH_FAILED",
        EXIT_AUTH,
        "Wrong user name or password.",
        "Check LDAP_USER (a DN, user@domain, or DOMAIN\\user for NTLM) and LDAP_PASSWORD.",
    ),
    (
        r"strongerAuthRequired|confidentialityRequired|LDAPStrongerAuthRequired",
        "TLS_REQUIRED",
        EXIT_SETTINGS,
        "The server requires an encrypted or signed connection for this bind.",
        "Use ldaps:// (port 636) or LDAP_TLS=starttls.",
    ),
    (
        r"noSuchObject|LDAPNoSuchObjectResult",
        "NO_BASE_DN",
        EXIT_SETTINGS,
        "The base DN does not exist.",
        "Check LDAP_BASE_DN (or leave it empty to use the server's default).",
    ),
    (
        r"insufficientAccessRights|LDAPInsufficientAccessRightsResult",
        "ACCESS_DENIED",
        EXIT_AUTH,
        "The account may not read this.",
        "Ask for read access, or check LDAP_BASE_DN.",
    ),
    (
        r"LDAPStartTLSError|start_tls|StartTLS",
        "STARTTLS_FAILED",
        EXIT_SETTINGS,
        "StartTLS failed.",
        "Check LDAP_CA, or whether the server offers StartTLS (else use ldaps://).",
    ),
    (
        r"SSLError|CERTIFICATE_VERIFY_FAILED|certificate verify failed|WRONG_VERSION_NUMBER|"
        r"UNEXPECTED_EOF|ssl wrapping error",
        "TLS_FAILED",
        EXIT_SETTINGS,
        "The TLS connection failed.",
        "Check ldaps:// against the port (636) and LDAP_CA; a server that demands client "
        "certificates also ends the handshake like this.",
    ),
    (
        r"LDAPSocketOpenError|LDAPSocketReceiveError|LDAPSessionTerminatedByServerError|"
        r"invalid server address|socket",
        "CANNOT_CONNECT",
        EXIT_FAILED,
        "Could not talk to the LDAP server.",
        NETWORK_HINT,
    ),
)
DENIED = (r"insufficientAccessRights", r"noSuchObject")
BIND_MODES = ("simple", "ntlm", "anonymous")
GROUP_LIMIT = 50


def read_settings(env: Env) -> dict[str, Any]:
    env.require("LDAP_URL")
    urls = [u.strip() for u in (env.get("LDAP_URL") or "").split(",") if u.strip()]
    servers = []
    for url in urls:
        parts = urlsplit(url)
        if parts.scheme not in ("ldap", "ldaps") or not parts.hostname:
            raise bad_setting("BAD_SETTING", "LDAP_URL must look like ldaps://dc1.example.com.")
        secure = parts.scheme == "ldaps"
        servers.append((parts.hostname, parts.port or (636 if secure else 389), secure))
    user = env.get("LDAP_USER")
    password = env.secret("LDAP_PASSWORD")
    bind = env.choice("LDAP_BIND", BIND_MODES, "simple" if user else "anonymous")
    if bind != "anonymous" and not (user and password):
        raise bad_setting("MISSING_SETTING", f"LDAP_BIND={bind} needs LDAP_USER and LDAP_PASSWORD.")
    if bind == "ntlm" and "\\" not in (user or ""):
        raise bad_setting("BAD_SETTING", "LDAP_BIND=ntlm needs LDAP_USER as DOMAIN\\user.")
    starttls = env.choice("LDAP_TLS", ("none", "starttls"), "none") == "starttls"
    if starttls and any(secure for _, _, secure in servers):
        raise bad_setting("BAD_SETTING", "LDAP_TLS=starttls is for ldap:// URLs, not ldaps://.")
    verify = (env.get("LDAP_VERIFY") or "1").lower() not in ("0", "false", "no", "off")
    return {
        "urls": urls,
        "servers": servers,
        "bind": bind,
        "user": user,
        "password": password,
        "starttls": starttls,
        "base": env.get("LDAP_BASE_DN"),
        "ca": env.path("LDAP_CA"),
        "verify": verify,
        "timeout": env.seconds("LDAP_TIMEOUT", 10.0),
    }


def connect(driver: Any, settings: dict[str, Any]) -> Any:
    tls = driver.Tls(
        validate=ssl.CERT_REQUIRED if settings["verify"] else ssl.CERT_NONE,
        ca_certs_file=settings["ca"],
    )
    servers = [
        driver.Server(
            host,
            port=port,
            use_ssl=secure,
            tls=tls,
            get_info=driver.ALL,
            connect_timeout=int(settings["timeout"]),
        )
        for host, port, secure in settings["servers"]
    ]
    pool: Any = servers[0]
    if len(servers) > 1:
        pool = driver.ServerPool(servers, driver.FIRST, active=1, exhaust=True)
    kwargs: dict[str, Any] = {
        "receive_timeout": int(settings["timeout"]),
        "raise_exceptions": True,
        "read_only": True,
    }
    if settings["bind"] == "ntlm":
        kwargs |= {"user": settings["user"], "password": settings["password"]}
        kwargs["authentication"] = driver.NTLM
    elif settings["bind"] == "simple":
        kwargs |= {"user": settings["user"], "password": settings["password"]}
        kwargs["authentication"] = driver.SIMPLE
    else:
        kwargs["authentication"] = driver.ANONYMOUS
    conn = driver.Connection(pool, **kwargs)
    conn.open()
    if settings["starttls"]:
        conn.start_tls()
    conn.bind()
    return conn


def _first(values: Any) -> Any:
    if isinstance(values, (list, tuple)):
        return values[0] if values else None
    return values


def check(ctx: Ctx) -> None:
    settings = read_settings(ctx.env)
    who = settings["user"] or "anonymous"
    ctx.report.step("settings", f"{who} @ {', '.join(settings['urls'])} ({settings['bind']})")
    if not settings["verify"]:
        ctx.report.warnings.append("TLS certificate verification is off (LDAP_VERIFY=0).")
    plain = not settings["starttls"] and not all(secure for _, _, secure in settings["servers"])
    if plain and settings["bind"] == "simple":
        ctx.report.warnings.append(
            "Simple bind over plain ldap:// sends the password unencrypted; prefer ldaps:// or "
            "LDAP_TLS=starttls."
        )
    check_tcp([(h, p) for h, p, _ in settings["servers"]], settings["timeout"], ctx.report)
    driver = ctx.driver or _load_driver()
    conn = connect(driver, settings)
    ctx.stack.callback(conn.unbind)
    ctx.report.step("bind", f"{settings['bind']}, ldap3 {getattr(driver, '__version__', '?')}")
    identity = conn.extend.standard.who_am_i() or "(anonymous)"
    ctx.report.step("who am i", str(identity))
    info = conn.server.info
    other = getattr(info, "other", {}) or {}
    contexts = list(getattr(info, "naming_contexts", None) or [])
    base = settings["base"] or _first(other.get("defaultNamingContext"))
    base = base or (contexts[0] if contexts else None)
    if settings["base"]:
        conn.search(
            settings["base"], "(objectClass=*)", search_scope=driver.BASE, attributes=["1.1"]
        )
        ctx.report.step("base DN", settings["base"])
    if ctx.show_info:
        ctx.report.info.append(Item("server", conn.server.host))
        vendor = " ".join(
            str(v)
            for v in (
                _first(getattr(info, "vendor_name", None)),
                _first(getattr(info, "vendor_version", None)),
            )
            if v
        )
        ctx.report.info.append(Item("vendor", vendor or None))
        ctx.report.info.append(Item("naming_contexts", contexts))
        ctx.report.info.append(Item("base_dn", base))
        if other.get("dnsHostName"):
            ctx.report.info.append(Item("dns_host_name", _first(other.get("dnsHostName"))))
            level = _first(other.get("domainFunctionality"))
            ctx.report.info.append(Item("domain_functionality", level))
        transport = "starttls" if settings["starttls"] else "none" if plain else "ldaps"
        ctx.report.info.append(Item("tls", transport))
    if ctx.show_perms:
        ctx.probe(
            ctx.report.permissions,
            "groups",
            lambda: own_groups(driver, conn, identity, base, settings),
            denied=DENIED,
            rules=RULES,
        )


def own_groups(driver: Any, conn: Any, identity: str, base: str | None, settings: dict) -> Any:
    """memberOf of the bound account, found by its DN, or by sAMAccountName / uid."""
    who = str(identity)
    if who.startswith("dn:"):
        try:
            conn.search(
                who[3:], "(objectClass=*)", search_scope=driver.BASE, attributes=["memberOf"]
            )
        except Exception as exc:
            if "noSuchObject" in f"{type(exc).__name__} {exc}":
                return "(no own entry: a configuration account such as the root DN)"
            raise
    elif who.startswith("u:") and base:
        name = who[2:].split("\\")[-1]
        escaped = driver.escape(name)
        conn.search(
            base,
            f"(|(sAMAccountName={escaped})(uid={escaped})(userPrincipalName={escaped}))",
            attributes=["memberOf"],
            size_limit=1,
        )
    else:
        return "(anonymous: no own entry)"
    if not conn.entries:
        return "(own entry not found)"
    entry = conn.entries[0]
    groups = [str(g) for g in entry.entry_attributes_as_dict.get("memberOf", [])]
    if not groups and base:
        # Servers without the memberOf overlay: look for groups that list the entry.
        dn = driver.escape(str(entry.entry_dn))
        uid = driver.escape(str(entry.entry_dn).split(",", 1)[0].split("=", 1)[-1])
        conn.search(
            base,
            f"(|(member={dn})(uniqueMember={dn})(memberUid={uid}))",
            attributes=["1.1"],
            size_limit=GROUP_LIMIT + 1,
        )
        groups = [str(e.entry_dn) for e in conn.entries]
    if not groups:
        return "(none)"
    names = sorted(g.split(",", 1)[0].removeprefix("CN=").removeprefix("cn=") for g in groups)
    more = [f"(+{len(names) - GROUP_LIMIT} more)"] if len(names) > GROUP_LIMIT else []
    return names[:GROUP_LIMIT] + more


def _load_driver() -> Any:
    import importlib

    ldap3 = require_driver("ldap3", "ldap.py")
    ldap3.escape = importlib.import_module("ldap3.utils.conv").escape_filter_chars
    return ldap3


def main(
    argv: list[str] | None = None,
    *,
    driver: Any = None,
    environ: MutableMapping[str, str] | None = None,
) -> int:
    return run(
        "LDAP and Active Directory connection check.",
        check,
        argv=argv,
        environ=environ,
        rules=RULES,
        driver=driver,
    )


if __name__ == "__main__":
    sys.exit(main())
