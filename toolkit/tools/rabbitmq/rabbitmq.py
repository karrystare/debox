"""RabbitMQ connection check.

Logs in over AMQP 0-9-1 (TLS, password or client certificate) to a virtual host, reads the
broker's facts and, when RABBITMQ_QUEUE is set, checks that queue without touching its
messages. On request, reads your tags and permissions from the management API and, with
RABBITMQ_WRITE_TEST=1, sends one message through a temporary queue that is deleted again.
Self-contained: needs only this file, ``.env`` and ``pyproject.toml``. Run it with::

    uv run rabbitmq.py            # login and open a channel
    uv run rabbitmq.py --all      # plus broker facts and your permissions
    uv run rabbitmq.py --json     # machine-readable output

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
import time  # noqa: E402
from urllib.parse import quote as url_quote  # noqa: E402
from urllib.parse import urlsplit  # noqa: E402

RULES: tuple[Rule, ...] = (
    (
        r"ACCESS_REFUSED - Login was refused|ProbableAuthenticationError|"
        r"authentication failure|EXTERNAL.*refused",
        "AUTH_FAILED",
        EXIT_AUTH,
        "The broker refused the login.",
        "Check RABBITMQ_USER and RABBITMQ_PASSWORD (or the client certificate for EXTERNAL).",
    ),
    (
        r"access to vhost .* refused|vhost .* not found|NOT_ALLOWED - vhost|"
        r"ProbableAccessDeniedError",
        "VHOST_DENIED",
        EXIT_AUTH,
        "The account may not use this virtual host (or it does not exist).",
        "Check RABBITMQ_VHOST (default /), and ask for permissions on it.",
    ),
    (
        r"NOT_FOUND - no queue",
        "NO_QUEUE",
        EXIT_SETTINGS,
        "The queue does not exist in this virtual host.",
        "Check RABBITMQ_QUEUE and RABBITMQ_VHOST.",
    ),
    (
        r"ACCESS_REFUSED - (access to|configure access|write access|read access)",
        "ACCESS_DENIED",
        EXIT_AUTH,
        "The account lacks the configure, write or read permission this needs.",
        "Ask for permissions on the virtual host (rabbitmqctl set_permissions).",
    ),
    (
        r"IncompatibleProtocolError|StreamLostError|SSLError|EOF occurred|"
        r"WRONG_VERSION_NUMBER|wrong version number",
        "TLS_MISMATCH",
        EXIT_SETTINGS,
        "TLS does not match the port (or the handshake failed).",
        "Use RABBITMQ_TLS=1 with port 5671 (amqps), or 0 with 5672, and check RABBITMQ_CA.",
    ),
    (
        r"AMQPConnectionError|ConnectionClosed",
        "CANNOT_CONNECT",
        EXIT_FAILED,
        "The broker did not accept the connection.",
        "Check RABBITMQ_HOST, the port and RABBITMQ_TLS. " + NETWORK_HINT,
    ),
)
DENIED = (r"\b401\b", r"\b403\b", r"not_authorised", r"Not management user")


def read_settings(env: Env) -> dict[str, Any]:
    env.require("RABBITMQ_HOST")
    cert, key = env.path("RABBITMQ_CLIENT_CERT"), env.path("RABBITMQ_CLIENT_KEY")
    if bool(cert) != bool(key):
        raise bad_setting(
            "MISSING_SETTING", "Set both RABBITMQ_CLIENT_CERT and RABBITMQ_CLIENT_KEY."
        )
    tls = env.flag("RABBITMQ_TLS") or bool(cert)
    user = env.get("RABBITMQ_USER")
    password = env.secret("RABBITMQ_PASSWORD")
    if not cert:
        env.require("RABBITMQ_USER", "RABBITMQ_PASSWORD")
    endpoints = parse_endpoints(
        env.get("RABBITMQ_HOST") or "", env.port("RABBITMQ_PORT", 5671 if tls else 5672)
    )
    management = env.get("RABBITMQ_MANAGEMENT_URL")
    if management:
        parts = urlsplit(management)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise bad_setting(
                "BAD_SETTING", "RABBITMQ_MANAGEMENT_URL must look like https://host:15671."
            )
    return {
        "endpoints": endpoints,
        "vhost": env.get("RABBITMQ_VHOST") or "/",
        "user": user,
        "password": password,
        "external": bool(cert) and not password,
        "tls": tls,
        "ca": env.path("RABBITMQ_CA"),
        "cert": cert,
        "key": key,
        "verify": (env.get("RABBITMQ_VERIFY") or "1").lower() not in ("0", "false", "no", "off"),
        "queue": env.get("RABBITMQ_QUEUE"),
        "management": management.rstrip("/") if management else None,
        "write_test": env.flag("RABBITMQ_WRITE_TEST"),
        "timeout": env.seconds("RABBITMQ_TIMEOUT", 10.0),
    }


def tls_context(settings: dict[str, Any]) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=settings["ca"])
    if not settings["verify"]:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    if settings["cert"]:
        context.load_cert_chain(settings["cert"], settings["key"])
    return context


def connection_parameters(pika: Any, settings: dict[str, Any]) -> list[Any]:
    if settings["external"]:
        credentials = pika.credentials.ExternalCredentials()
    else:
        credentials = pika.PlainCredentials(settings["user"], settings["password"])
    params = []
    for host, port in settings["endpoints"]:
        ssl_options = (
            pika.SSLOptions(tls_context(settings), server_hostname=host)
            if settings["tls"]
            else None
        )
        params.append(
            pika.ConnectionParameters(
                host=host,
                port=port,
                virtual_host=settings["vhost"],
                credentials=credentials,
                ssl_options=ssl_options,
                socket_timeout=settings["timeout"],
                blocked_connection_timeout=settings["timeout"],
                stack_timeout=settings["timeout"],
                connection_attempts=1,
                client_properties={"connection_name": "debox-kit"},
            )
        )
    return params


def check(ctx: Ctx) -> None:
    settings = read_settings(ctx.env)
    hosts = ", ".join(f"{h}:{p}" for h, p in settings["endpoints"])
    who = "client certificate (EXTERNAL)" if settings["external"] else settings["user"]
    tls = "TLS" if settings["tls"] else "plain"
    ctx.report.step("settings", f"{who} @ {hosts}, vhost {settings['vhost']} ({tls})")
    if not settings["tls"] and not settings["external"]:
        ctx.report.warnings.append(
            "RABBITMQ_TLS is off: the password crosses the network unencrypted."
        )
    elif settings["tls"] and not settings["verify"]:
        ctx.report.warnings.append("TLS certificate verification is off (RABBITMQ_VERIFY=0).")
    check_tcp(settings["endpoints"], settings["timeout"], ctx.report)
    pika = ctx.driver or require_driver("pika", "rabbitmq.py")
    connection = pika.BlockingConnection(connection_parameters(pika, settings))
    ctx.stack.callback(_close, connection)
    props = getattr(connection, "_impl", None)
    server = dict(getattr(props, "server_properties", None) or {})
    product = _text(server.get("product", "RabbitMQ"))
    version = _text(server.get("version", "?"))
    ctx.report.step("login", f"{product} {version}, pika {getattr(pika, '__version__', '?')}")
    channel = connection.channel()
    ctx.report.step("channel", f"open on vhost {settings['vhost']}")
    if settings["queue"]:
        answer = channel.queue_declare(queue=settings["queue"], passive=True)
        ctx.report.step(
            "queue",
            f"{settings['queue']}: {answer.method.message_count} messages, "
            f"{answer.method.consumer_count} consumers (read-only)",
        )
    if settings["write_test"]:
        ctx.report.step("write test", write_test(channel))
    if ctx.show_info:
        ctx.report.info.append(Item("product", f"{product} {version}"))
        if server.get("cluster_name"):
            ctx.report.info.append(Item("cluster_name", _text(server["cluster_name"])))
        caps = server.get("capabilities") or {}
        enabled = sorted(_text(k) for k, v in caps.items() if v is True)
        ctx.report.info.append(Item("capabilities", enabled or None))
    if settings["management"] and (ctx.show_info or ctx.show_perms):
        management_checks(ctx, settings, pika)


def write_test(channel: Any) -> str:
    """A server-named, exclusive, auto-delete queue: publish, get and delete one message."""
    answer = channel.queue_declare(queue="", exclusive=True, auto_delete=True)
    name = answer.method.queue
    try:
        channel.basic_publish(exchange="", routing_key=name, body=b"debox kit connection test")
        for _ in range(20):
            method, _props, body = channel.basic_get(queue=name, auto_ack=True)
            if method is not None:
                break
            time.sleep(0.1)
        else:
            raise CheckError("WRITE_LOST", EXIT_FAILED, "The test message did not come back.")
    finally:
        with contextlib.suppress(Exception):
            channel.queue_delete(queue=name)
    return f"sent and received one message through temporary queue {name}"


def management_checks(ctx: Ctx, settings: dict[str, Any], pika: Any) -> None:
    requests = getattr(pika, "requests", None) or require_driver("requests", "rabbitmq.py")
    http = requests.Session()
    ctx.stack.callback(http.close)
    http.auth = (settings["user"], settings["password"])
    verify = settings["ca"] or settings["verify"]
    base = settings["management"]

    def get(path: str, missing: Any = None) -> Any:
        response = http.get(base + path, timeout=settings["timeout"], verify=verify)
        if response.status_code == 404 and missing is not None:
            return missing
        if response.status_code >= 400:
            raise RuntimeError(f"HTTP {response.status_code} on {path.split('?')[0]}")
        return response.json()

    if ctx.show_info:
        ctx.probe(
            ctx.report.info,
            "cluster",
            lambda: _overview(get("/api/overview")),
            denied=DENIED,
            rules=RULES,
        )
    if ctx.show_perms:
        ctx.probe(
            ctx.report.permissions,
            "tags",
            lambda: _tags(get("/api/whoami")),
            denied=DENIED,
            rules=RULES,
        )
        user = url_quote(settings["user"] or "", safe="")
        vhost = url_quote(settings["vhost"], safe="")
        ctx.probe(
            ctx.report.permissions,
            "vhost_permissions",
            lambda: _permissions(get(f"/api/permissions/{vhost}/{user}")),
            denied=DENIED,
            rules=RULES,
        )
        ctx.probe(
            ctx.report.permissions,
            "topic_permissions",
            lambda: _topic_permissions(get(f"/api/topic-permissions/{vhost}/{user}", [])),
            denied=DENIED,
            rules=RULES,
        )


def _overview(data: dict) -> str:
    return (
        f"{data.get('cluster_name')}, RabbitMQ {data.get('rabbitmq_version')}, "
        f"Erlang {data.get('erlang_version')}"
    )


def _tags(data: dict) -> Any:
    tags = data.get("tags")
    if isinstance(tags, str):
        tags = [t for t in tags.split(",") if t]
    return tags or "(none)"


def _permissions(data: dict) -> list[str]:
    return [f"{k}: {data.get(k)!r}" for k in ("configure", "write", "read")]


def _topic_permissions(data: Any) -> Any:
    rows = data if isinstance(data, list) else [data]
    lines = [f"{r.get('exchange')}: write {r.get('write')!r}, read {r.get('read')!r}" for r in rows]
    return lines or "(none: all topics allowed)"


def _text(value: Any) -> str:
    return value.decode(errors="replace") if isinstance(value, bytes) else str(value)


def _close(connection: Any) -> None:
    if getattr(connection, "is_open", True):
        connection.close()


def main(
    argv: list[str] | None = None,
    *,
    driver: Any = None,
    environ: MutableMapping[str, str] | None = None,
) -> int:
    return run(
        "RabbitMQ connection check.",
        check,
        argv=argv,
        environ=environ,
        rules=RULES,
        driver=driver,
    )


if __name__ == "__main__":
    sys.exit(main())
