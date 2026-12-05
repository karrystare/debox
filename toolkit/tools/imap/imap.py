"""IMAP connection check.

Connects to a mail server (implicit TLS, STARTTLS or plain), logs in (password or
XOAUTH2), lists the folders and opens one read-only to count its messages. On request it
prints the greeting, the capabilities and the namespace, and the folders, quota and access
rights of the mailbox. It never changes or deletes mail. Uses only the Python standard
library. Self-contained: needs only this file, ``.env`` and ``pyproject.toml``. Run it with::

    uv run imap.py            # login check
    uv run imap.py --all      # plus capabilities, folders, quota and rights
    uv run imap.py --json     # machine-readable output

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

import imaplib  # noqa: E402
import ssl  # noqa: E402

RULES: tuple[Rule, ...] = (
    (
        r"LOGINDISABLED|LOGIN command disabled|Plaintext authentication disallowed",
        "TLS_REQUIRED",
        EXIT_SETTINGS,
        "The server does not allow login without TLS.",
        "Set IMAP_TLS=ssl (port 993) or starttls (port 143).",
    ),
    (
        r"Application-specific password required|Web login required",
        "APP_PASSWORD_REQUIRED",
        EXIT_AUTH,
        "The account has two-step sign-in; the server wants an app password or OAuth.",
        "Create an app password, or use IMAP_AUTH=xoauth2 with IMAP_TOKEN.",
    ),
    (
        r"AUTHENTICATIONFAILED|AUTHENTICATE failed|LOGIN failed|Invalid credentials|"
        r"authentication failed|Login failure|\[AUTHORIZATIONFAILED\]",
        "AUTH_FAILED",
        EXIT_AUTH,
        "The server refused the login.",
        "Check IMAP_USER and IMAP_PASSWORD (Microsoft 365 and Gmail usually need "
        "IMAP_AUTH=xoauth2 or an app password).",
    ),
    (
        r"NONEXISTENT|Mailbox doesn't exist|Mailbox does not exist|Unknown Mailbox|"
        r"no such mailbox|Folder not found",
        "NO_MAILBOX",
        EXIT_SETTINGS,
        "The folder does not exist.",
        "Check IMAP_MAILBOX (folder names are case-sensitive; see the folder list with --perms).",
    ),
    (
        r"STARTTLS.*not supported|doesn't support STARTTLS|STARTTLS extension not supported",
        "NO_STARTTLS",
        EXIT_SETTINGS,
        "The server does not offer STARTTLS on this port.",
        "Use IMAP_TLS=ssl with port 993.",
    ),
    (
        r"SSLError|CERTIFICATE_VERIFY_FAILED|WRONG_VERSION_NUMBER|wrong version number|"
        r"UNEXPECTED_EOF",
        "TLS_FAILED",
        EXIT_SETTINGS,
        "The TLS connection failed.",
        "Check IMAP_TLS against the port (ssl on 993, starttls on 143) and IMAP_CA.",
    ),
    (
        r"socket error: EOF|abort|connection closed|timed out",
        "DISCONNECTED",
        EXIT_FAILED,
        "The server closed the connection.",
        "Often a TLS mode mismatch (ssl on 993, starttls on 143) or a blocked port.",
    ),
)
TLS_MODES = ("ssl", "starttls", "none")
AUTH_MODES = ("login", "xoauth2")
LIST_LIMIT = 50


def read_settings(env: Env) -> dict[str, Any]:
    env.require("IMAP_HOST", "IMAP_USER")
    tls = env.choice("IMAP_TLS", TLS_MODES, "ssl")
    token = env.secret("IMAP_TOKEN")
    auth = env.choice("IMAP_AUTH", AUTH_MODES, "xoauth2" if token else "login")
    password = env.secret("IMAP_PASSWORD")
    if auth == "xoauth2" and not token:
        raise bad_setting("MISSING_SETTING", "IMAP_AUTH=xoauth2 needs IMAP_TOKEN.")
    if auth == "login" and not password:
        raise bad_setting("MISSING_SETTING", "Set IMAP_PASSWORD (or IMAP_TOKEN for xoauth2).")
    verify = (env.get("IMAP_VERIFY") or "1").lower() not in ("0", "false", "no", "off")
    return {
        "host": env.get("IMAP_HOST"),
        "port": env.port("IMAP_PORT", 993 if tls == "ssl" else 143),
        "tls": tls,
        "auth": auth,
        "user": env.get("IMAP_USER"),
        "password": password or "",
        "token": token,
        "mailbox": env.get("IMAP_MAILBOX") or "INBOX",
        "ca": env.path("IMAP_CA"),
        "verify": verify,
        "timeout": env.seconds("IMAP_TIMEOUT", 10.0),
    }


def tls_context(settings: dict[str, Any]) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=settings["ca"])
    if not settings["verify"]:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def open_client(settings: dict[str, Any], lib: Any) -> Any:
    host, port, timeout = settings["host"], settings["port"], settings["timeout"]
    if settings["tls"] == "ssl":
        client = lib.IMAP4_SSL(host, port, ssl_context=tls_context(settings), timeout=timeout)
    else:
        client = lib.IMAP4(host, port, timeout=timeout)
        if settings["tls"] == "starttls":
            client.starttls(ssl_context=tls_context(settings))
    return client


def login(client: Any, settings: dict[str, Any]) -> str:
    if settings["auth"] == "xoauth2":
        token = f"user={settings['user']}\x01auth=Bearer {settings['token']}\x01\x01"
        client.authenticate("XOAUTH2", lambda challenge: token.encode())
        return "XOAUTH2"
    client.login(settings["user"], settings["password"])
    return "LOGIN"


def _text(value: Any) -> str:
    return value.decode(errors="replace") if isinstance(value, bytes) else str(value)


def mailbox_names(client: Any) -> list[str]:
    """Folder names from LIST answers like (\\HasNoChildren) "/" "INBOX"."""
    typ, lines = client.list()
    names = []
    for raw in lines or []:
        line = _text(raw)
        name = (
            line.rsplit(' "', 1)[-1].rstrip('"') if line.endswith('"') else line.rsplit(" ", 1)[-1]
        )
        names.append(name)
    return names


def quote_mailbox(name: str) -> str:
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


def check(ctx: Ctx) -> None:
    settings = read_settings(ctx.env)
    ctx.report.step(
        "settings",
        f"{settings['user']} @ {settings['host']}:{settings['port']} ({settings['tls']})",
    )
    if settings["tls"] == "none":
        ctx.report.warnings.append("IMAP_TLS=none: the password crosses the network unencrypted.")
    elif not settings["verify"]:
        ctx.report.warnings.append("TLS certificate verification is off (IMAP_VERIFY=0).")
    check_tcp([(settings["host"], settings["port"])], settings["timeout"], ctx.report)
    lib = ctx.driver or imaplib
    client = open_client(settings, lib)
    ctx.stack.callback(_logout, client)
    capabilities = sorted(_text(c) for c in getattr(client, "capabilities", ()))
    method = login(client, settings)
    ctx.report.step("login", method)
    typ, data = client.select(quote_mailbox(settings["mailbox"]), readonly=True)
    if typ != "OK":
        raise RuntimeError(f"SELECT {settings['mailbox']}: {_text(data[0] if data else '')}")
    ctx.report.step("open folder", f"{settings['mailbox']}: {_text(data[0])} messages (read-only)")
    if ctx.show_info:
        ctx.report.info.append(Item("greeting", _text(getattr(client, "welcome", b""))))
        ctx.report.info.append(Item("capabilities", capabilities))
        if "NAMESPACE" in capabilities:
            ctx.probe(ctx.report.info, "namespace", lambda: _text(client.namespace()[1][0]))
    if ctx.show_perms:
        names = mailbox_names(client)
        more = [f"(+{len(names) - LIST_LIMIT} more)"] if len(names) > LIST_LIMIT else []
        ctx.report.permissions.append(Item("folders", names[:LIST_LIMIT] + more or "(none)"))
        if "QUOTA" in capabilities:
            ctx.probe(ctx.report.permissions, "quota", lambda: _quota(client, settings["mailbox"]))
        if "ACL" in capabilities:
            ctx.probe(
                ctx.report.permissions,
                "my_rights",
                lambda: _text(client.myrights(quote_mailbox(settings["mailbox"]))[1][0]),
            )


def _quota(client: Any, mailbox: str) -> list[str]:
    typ, data = client.getquotaroot(quote_mailbox(mailbox))
    lines: list[str] = []
    for part in data or []:
        for line in part if isinstance(part, list) else [part]:
            if line:
                lines.append(_text(line))
    return [line for line in lines if "(" in line] or lines or ["(no quota)"]


def _logout(client: Any) -> None:
    try:
        client.logout()
    except Exception:  # noqa: BLE001 - the server may already have closed the connection
        client.shutdown()


def main(
    argv: list[str] | None = None,
    *,
    driver: Any = None,
    environ: MutableMapping[str, str] | None = None,
) -> int:
    return run(
        "IMAP connection check.",
        check,
        argv=argv,
        environ=environ,
        rules=RULES,
        driver=driver,
    )


if __name__ == "__main__":
    sys.exit(main())
