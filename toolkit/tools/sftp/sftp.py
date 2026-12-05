"""SFTP connection check.

Opens an SSH connection, checks the server's host key, logs in with a password or a key
file, opens SFTP and lists a folder. On request it prints the server banner, the
negotiated algorithms, the home folder and what the user may do there; with
``SFTP_WRITE_TEST=1`` it also writes and deletes a small file. Self-contained: needs only
this file, ``.env`` and ``pyproject.toml``. Run it with::

    uv run sftp.py            # login check and folder listing
    uv run sftp.py --all      # plus server facts and access rights
    uv run sftp.py --json     # machine-readable output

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

import base64  # noqa: E402
import hashlib  # noqa: E402
import posixpath  # noqa: E402
import stat as stat_module  # noqa: E402
import time  # noqa: E402

RULES: tuple[Rule, ...] = (
    (
        r"Error reading SSH protocol banner|Incompatible ssh|SSH protocol banner",
        "NOT_SSH",
        EXIT_SETTINGS,
        "The server did not answer as an SSH server.",
        "Check SFTP_PORT (22 is usual; FTP and FTPS need the ftp tool).",
    ),
    (
        r"private key file is encrypted|PasswordRequiredException|password-protected, but",
        "KEY_PASSPHRASE",
        EXIT_SETTINGS,
        "The key file is encrypted.",
        "Set SFTP_KEY_PASSPHRASE.",
    ),
    (
        r"not a valid .*private key|cannot load key|Invalid key|q must be exactly|[Bb]ad decrypt|"
        r"incorrect password|Corrupt data|Are you sure this is a private key|"
        r"encountered .* key, expected",
        "BAD_KEY",
        EXIT_SETTINGS,
        "The key file could not be read, or the passphrase is wrong.",
        "Check SFTP_KEY (OpenSSH or PEM private key) and SFTP_KEY_PASSPHRASE.",
    ),
    (
        r"Authentication failed|AuthenticationException|Bad authentication type",
        "AUTH_FAILED",
        EXIT_AUTH,
        "The server refused the login.",
        "Check SFTP_USER and SFTP_PASSWORD or SFTP_KEY.",
    ),
    (
        r"No such file|Errno 2\]",
        "NO_PATH",
        EXIT_SETTINGS,
        "The folder does not exist.",
        "Check SFTP_PATH.",
    ),
    (
        r"Permission denied|Errno 13\]|PermissionError",
        "ACCESS_DENIED",
        EXIT_AUTH,
        "The user may not read the folder (or write to it, for the write test).",
        "Check SFTP_PATH, or ask for access.",
    ),
    (
        r"subsystem request failed|Channel closed|EOF during negotiation",
        "NO_SFTP",
        EXIT_AUTH,
        "The login worked, but the server does not allow SFTP for this user.",
        "The account may be shell-only, SCP-only or chrooted without SFTP; ask the admin.",
    ),
)
HOST_KEY_POLICIES = ("strict", "accept-new", "ignore")
LIST_LIMIT = 50


def read_settings(env: Env) -> dict[str, Any]:
    env.require("SFTP_HOST", "SFTP_USER")
    password = env.secret("SFTP_PASSWORD")
    key = env.path("SFTP_KEY")
    if not password and not key:
        raise bad_setting("MISSING_SETTING", "Set SFTP_PASSWORD or SFTP_KEY.")
    known_hosts = env.path("SFTP_KNOWN_HOSTS", must_exist=False) or str(
        Path.home() / ".ssh" / "known_hosts"
    )
    fingerprint = env.get("SFTP_FINGERPRINT")
    if fingerprint and not fingerprint.startswith("SHA256:"):
        raise bad_setting(
            "BAD_SETTING", "SFTP_FINGERPRINT must look like SHA256:... (ssh-keygen -lf)."
        )
    return {
        "host": env.get("SFTP_HOST"),
        "port": env.port("SFTP_PORT", 22),
        "user": env.get("SFTP_USER"),
        "password": password,
        "key": key,
        "passphrase": env.secret("SFTP_KEY_PASSPHRASE"),
        "policy": env.choice("SFTP_HOST_KEY_POLICY", HOST_KEY_POLICIES, "strict"),
        "known_hosts": known_hosts,
        "fingerprint": fingerprint,
        "path": env.get("SFTP_PATH") or ".",
        "write_test": env.flag("SFTP_WRITE_TEST"),
        "timeout": env.seconds("SFTP_TIMEOUT", 10.0),
    }


def fingerprint_of(key: Any) -> str:
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def verify_host_key(driver: Any, settings: dict[str, Any], key: Any, report: Report) -> str:
    """Check the server key against SFTP_FINGERPRINT or known_hosts; returns how."""
    found = fingerprint_of(key)
    if settings["fingerprint"]:
        if found != settings["fingerprint"]:
            raise CheckError(
                "HOST_KEY_MISMATCH",
                EXIT_SETTINGS,
                f"The server key {found} is not SFTP_FINGERPRINT.",
                "Someone may be intercepting the connection, or the server was rebuilt; "
                "confirm the fingerprint with the server admin.",
            )
        return "matches SFTP_FINGERPRINT"
    if settings["policy"] == "ignore":
        report.warnings.append(f"Host key not checked (SFTP_HOST_KEY_POLICY=ignore): {found}.")
        return "not checked"
    name = (
        settings["host"] if settings["port"] == 22 else f"[{settings['host']}]:{settings['port']}"
    )
    known = driver.HostKeys()
    if Path(settings["known_hosts"]).is_file():
        known.load(settings["known_hosts"])
    entry = known.lookup(name) or {}
    if key.get_name() in entry:
        if entry[key.get_name()].asbytes() == key.asbytes():
            return "matches known_hosts"
        raise CheckError(
            "HOST_KEY_CHANGED",
            EXIT_SETTINGS,
            f"The server key {found} differs from the one in known_hosts.",
            "Someone may be intercepting the connection, or the server was rebuilt; "
            "confirm the fingerprint with the server admin before updating known_hosts.",
        )
    if settings["policy"] == "accept-new":
        report.warnings.append(
            f"Host key {key.get_name()} {found} is not in known_hosts; accepted for this "
            "check only (not saved). Compare it with what the server admin says."
        )
        return "new key accepted"
    raise CheckError(
        "UNKNOWN_HOST_KEY",
        EXIT_SETTINGS,
        f"The server key {key.get_name()} {found} is not in known_hosts.",
        "Confirm the fingerprint with the server admin, then set SFTP_FINGERPRINT to it "
        "(or SFTP_HOST_KEY_POLICY=accept-new to accept it for this check).",
    )


def login(driver: Any, transport: Any, settings: dict[str, Any]) -> str:
    user = settings["user"]
    allowed: list[str] = []
    try:
        transport.auth_none(user)
        return "none"
    except driver.BadAuthenticationType as exc:
        allowed = list(exc.allowed_types)
    except driver.SSHException:
        allowed = []
    if settings["key"]:
        passphrase = settings["passphrase"].encode() if settings["passphrase"] else None
        pkey = driver.PKey.from_path(settings["key"], passphrase)
        rest = transport.auth_publickey(user, pkey)
        if not rest:
            return "publickey"
        # Some servers want a key and then a password.
    if settings["password"]:
        if not allowed or "password" in allowed:
            try:
                transport.auth_password(user, settings["password"])
                return "password"
            except driver.BadAuthenticationType as exc:
                allowed = list(exc.allowed_types)
        if "keyboard-interactive" in allowed:
            password = settings["password"]
            transport.auth_interactive(user, lambda title, text, prompts: [password] * len(prompts))
            return "keyboard-interactive"
    raise CheckError(
        "AUTH_METHOD",
        EXIT_AUTH,
        f"The server allows only: {', '.join(allowed) or 'unknown'}.",
        "Use a login method the server allows (SFTP_KEY for publickey, SFTP_PASSWORD for "
        "password or keyboard-interactive).",
    )


def _load_driver() -> Any:
    return require_driver("paramiko", "sftp.py")


def check(ctx: Ctx) -> None:
    settings = read_settings(ctx.env)
    ctx.report.step("settings", f"{settings['user']} @ {settings['host']}:{settings['port']}")
    check_tcp([(settings["host"], settings["port"])], settings["timeout"], ctx.report)
    driver = ctx.driver or _load_driver()
    sock = socket.create_connection((settings["host"], settings["port"]), settings["timeout"])
    transport = driver.Transport(sock)
    ctx.stack.callback(transport.close)
    transport.banner_timeout = settings["timeout"]
    transport.auth_timeout = settings["timeout"]
    transport.start_client(timeout=settings["timeout"])
    key = transport.get_remote_server_key()
    how = verify_host_key(driver, settings, key, ctx.report)
    ctx.report.step("host key", f"{key.get_name()} {fingerprint_of(key)} ({how})")
    method = login(driver, transport, settings)
    ctx.report.step("login", f"{method}, paramiko {getattr(driver, '__version__', '?')}")
    sftp = driver.SFTPClient.from_transport(transport)
    ctx.stack.callback(sftp.close)
    sftp.get_channel().settimeout(settings["timeout"])
    home = sftp.normalize(".")
    path = settings["path"]
    entries = sftp.listdir_attr(path)
    ctx.report.step("list", f"{path}: {len(entries)} entries")
    if ctx.show_info:
        ctx.report.info.append(Item("server", transport.remote_version))
        ctx.report.info.append(Item("cipher", transport.remote_cipher))
        ctx.report.info.append(Item("mac", transport.remote_mac))
        ctx.report.info.append(Item("home", home))
        ctx.report.info.append(Item("path", sftp.normalize(path)))
    if ctx.show_perms:
        names = sorted(
            f"{e.filename}/" if stat_module.S_ISDIR(e.st_mode or 0) else e.filename for e in entries
        )
        more = [f"(+{len(names) - LIST_LIMIT} more)"] if len(names) > LIST_LIMIT else []
        ctx.report.permissions.append(Item("entries", names[:LIST_LIMIT] + more or "(empty)"))
        ctx.probe(ctx.report.permissions, "mode", lambda: _mode(sftp, path), rules=RULES)
    if settings["write_test"]:
        ctx.report.step("write test", write_test(sftp, path))
    elif ctx.show_perms:
        ctx.report.permissions.append(Item("write_test", "skipped (set SFTP_WRITE_TEST=1)"))


def _mode(sftp: Any, path: str) -> str:
    attrs = sftp.stat(path)
    return f"{stat_module.filemode(attrs.st_mode or 0)} uid={attrs.st_uid} gid={attrs.st_gid}"


def write_test(sftp: Any, path: str) -> str:
    name = posixpath.join(path, f".debox-kit-{int(time.time())}.tmp")
    with sftp.open(name, "w") as handle:
        handle.write(b"debox kit write test\n")
    sftp.remove(name)
    return "wrote and deleted a test file"


def main(
    argv: list[str] | None = None,
    *,
    driver: Any = None,
    environ: MutableMapping[str, str] | None = None,
) -> int:
    return run(
        "SFTP connection check.",
        check,
        argv=argv,
        environ=environ,
        rules=RULES,
        driver=driver,
    )


if __name__ == "__main__":
    sys.exit(main())
