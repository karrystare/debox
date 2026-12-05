"""MQTT connection check.

Connects to a broker over TCP or WebSockets (TLS, mutual TLS, user name and password), waits
for the broker's CONNACK and, when MQTT_TOPIC is set, subscribes to it to learn whether the
broker grants it. With MQTT_WRITE_TEST=1, publishes one message to that topic and waits for
the broker's acknowledgement. Self-contained: needs only this file, ``.env`` and
``pyproject.toml``. Run it with::

    uv run mqtt.py            # connect
    uv run mqtt.py --all      # plus broker facts
    uv run mqtt.py --json     # machine-readable output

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
import uuid  # noqa: E402

RULES: tuple[Rule, ...] = (
    (
        r"Bad user name or password|bad username or password|Bad username",
        "AUTH_FAILED",
        EXIT_AUTH,
        "The broker refused the user name or password.",
        "Check MQTT_USER and MQTT_PASSWORD (a SAS token on Azure IoT Hub).",
    ),
    (
        r"Not authori[sz]ed",
        "NOT_AUTHORIZED",
        EXIT_AUTH,
        "The broker refused this client (not authorized).",
        "Check the login, the client certificate (AWS IoT: an attached, active policy) and "
        "MQTT_CLIENT_ID if the broker restricts it.",
    ),
    (
        r"Client identifier not valid|Identifier rejected",
        "BAD_CLIENT_ID",
        EXIT_SETTINGS,
        "The broker rejected the client id.",
        "Set MQTT_CLIENT_ID to an id the broker accepts (Azure IoT Hub: the device id).",
    ),
    (
        r"Unsupported [Pp]rotocol [Vv]ersion|protocol version",
        "BAD_PROTOCOL",
        EXIT_SETTINGS,
        "The broker does not speak this MQTT version.",
        "Set MQTT_VERSION to 3.1.1 or 5.",
    ),
    (
        r"Server unavailable|Server busy|Quota exceeded|Connection rate exceeded",
        "BROKER_BUSY",
        EXIT_FAILED,
        "The broker is unavailable or limiting connections.",
        "Wait and try again.",
    ),
    (
        r"SSLError|WRONG_VERSION_NUMBER|wrong version number|EOF occurred",
        "TLS_MISMATCH",
        EXIT_SETTINGS,
        "TLS does not match the port (or the handshake failed).",
        "Use MQTT_TLS=1 with 8883 (or 443 / 8884 for WebSockets), 0 with 1883, and check MQTT_CA.",
    ),
    (
        r"NO_CONNACK|no CONNACK",
        "NO_CONNACK",
        EXIT_FAILED,
        "The broker accepted the TCP connection but never answered the MQTT login.",
        "Often a TLS or WebSockets mismatch: check MQTT_TLS, MQTT_TRANSPORT and the port.",
    ),
)
VERSIONS = ("3.1.1", "5")
TRANSPORTS = ("tcp", "websockets")
SUBACK_FAILURE = 0x80


def read_settings(env: Env) -> dict[str, Any]:
    env.require("MQTT_HOST")
    transport = env.choice("MQTT_TRANSPORT", TRANSPORTS, "tcp")
    cert, key = env.path("MQTT_CLIENT_CERT"), env.path("MQTT_CLIENT_KEY")
    if bool(cert) != bool(key):
        raise bad_setting("MISSING_SETTING", "Set both MQTT_CLIENT_CERT and MQTT_CLIENT_KEY.")
    tls = env.flag("MQTT_TLS") or bool(cert)
    default_port = (443 if tls else 80) if transport == "websockets" else (8883 if tls else 1883)
    host = env.get("MQTT_HOST") or ""
    if "://" in host:
        raise bad_setting("BAD_SETTING", "MQTT_HOST is a host name, without a scheme.")
    endpoints = parse_endpoints(host, env.port("MQTT_PORT", default_port))
    if len(endpoints) != 1:
        raise bad_setting("BAD_SETTING", "MQTT_HOST must be one host.")
    user = env.get("MQTT_USER")
    password = env.secret("MQTT_PASSWORD")
    if password and not user:
        raise bad_setting("MISSING_SETTING", "MQTT_PASSWORD needs MQTT_USER.")
    topic = env.get("MQTT_TOPIC")
    write = env.flag("MQTT_WRITE_TEST")
    if write and not topic:
        raise bad_setting("MISSING_SETTING", "MQTT_WRITE_TEST needs MQTT_TOPIC.")
    if topic and write and any(c in topic for c in "+#"):
        raise bad_setting("BAD_SETTING", "MQTT_WRITE_TEST needs a topic without + or #.")
    return {
        "endpoint": endpoints[0],
        "transport": transport,
        "ws_path": env.get("MQTT_WS_PATH") or "/mqtt",
        "version": env.choice("MQTT_VERSION", VERSIONS, "3.1.1"),
        "client_id": env.get("MQTT_CLIENT_ID") or f"debox-kit-{uuid.uuid4().hex[:10]}",
        "user": user,
        "password": password,
        "tls": tls,
        "ca": env.path("MQTT_CA"),
        "cert": cert,
        "key": key,
        "verify": (env.get("MQTT_VERIFY") or "1").lower() not in ("0", "false", "no", "off"),
        "topic": topic,
        "write_test": write,
        "timeout": env.seconds("MQTT_TIMEOUT", 10.0),
    }


def tls_context(settings: dict[str, Any]) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=settings["ca"])
    if not settings["verify"]:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    if settings["cert"]:
        context.load_cert_chain(settings["cert"], settings["key"])
    return context


class Session:
    """A paho client driven by its own network loop, with the broker's answers recorded."""

    def __init__(self, mqtt: Any, settings: dict[str, Any]) -> None:
        self.settings = settings
        self.connack: Any = None
        self.properties: Any = None
        self.subacks: dict[int, Any] = {}
        self.pubacks: dict[int, Any] = {}
        self.messages: list[Any] = []
        version = mqtt.MQTTv5 if settings["version"] == "5" else mqtt.MQTTv311
        self.client = mqtt.Client(
            mqtt.CallbackAPIVersion.VERSION2,
            client_id=settings["client_id"],
            protocol=version,
            transport=settings["transport"],
            reconnect_on_failure=False,
        )
        if settings["transport"] == "websockets":
            self.client.ws_set_options(path=settings["ws_path"])
        if settings["tls"]:
            self.client.tls_set_context(tls_context(settings))
            if not settings["verify"]:
                self.client.tls_insecure_set(True)
        if settings["user"]:
            self.client.username_pw_set(settings["user"], settings["password"])
        self.client.on_connect = self._on_connect
        self.client.on_subscribe = self._on_subscribe
        self.client.on_publish = self._on_publish
        self.client.on_message = lambda client, userdata, message: self.messages.append(message)

    def _on_connect(self, client, userdata, flags, reason_code, properties) -> None:  # noqa: ANN001
        self.connack, self.properties = reason_code, properties

    def _on_subscribe(self, client, userdata, mid, reason_codes, properties) -> None:  # noqa: ANN001
        self.subacks[mid] = reason_codes

    def _on_publish(self, client, userdata, mid, reason_code, properties) -> None:  # noqa: ANN001
        self.pubacks[mid] = reason_code

    def wait(self, done: Callable[[], bool], what: str) -> None:
        deadline = time.monotonic() + self.settings["timeout"]
        while not done():
            if time.monotonic() > deadline:
                raise RuntimeError(f"NO_{what}: the broker did not answer in time")
            code = self.client.loop(timeout=0.2)
            if code and not done():
                raise RuntimeError(f"Connection lost while waiting for {what} (error {code})")

    def connect(self) -> None:
        host, port = self.settings["endpoint"]
        self.client.connect(host, port, keepalive=30)
        self.wait(lambda: self.connack is not None, "CONNACK")
        if _failed(self.connack):
            raise RuntimeError(f"CONNACK refused: {self.connack}")

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.client.disconnect()
            self.client.loop(timeout=0.2)


def _failed(code: Any) -> bool:
    failure = getattr(code, "is_failure", None)
    if failure is not None:
        return bool(failure)
    value = getattr(code, "value", code)
    return isinstance(value, int) and value >= SUBACK_FAILURE


def _code(code: Any) -> str:
    return str(getattr(code, "getName", lambda: code)())


def check(ctx: Ctx) -> None:
    settings = read_settings(ctx.env)
    host, port = settings["endpoint"]
    who = settings["user"] or ("client certificate" if settings["cert"] else "anonymous")
    tls = "TLS" if settings["tls"] else "plain"
    how = f"{settings['transport']}, {tls}, MQTT {settings['version']}"
    ctx.report.step("settings", f"{who} @ {host}:{port} ({how})")
    if settings["password"] and not settings["tls"]:
        ctx.report.warnings.append("MQTT_TLS is off: the password crosses the network unencrypted.")
    elif settings["tls"] and not settings["verify"]:
        ctx.report.warnings.append("TLS certificate verification is off (MQTT_VERIFY=0).")
    check_tcp([settings["endpoint"]], settings["timeout"], ctx.report)
    mqtt = ctx.driver or require_driver("paho.mqtt.client", "mqtt.py")
    session = Session(mqtt, settings)
    ctx.stack.callback(session.close)
    session.connect()
    ctx.report.step("connect", f"accepted as {settings['client_id']}")
    topic = settings["topic"]
    if topic:
        _, mid = session.client.subscribe(topic, qos=1)
        session.wait(lambda: mid in session.subacks, "SUBACK")
        granted = session.subacks[mid][0]
        if _failed(granted):
            raise CheckError(
                "SUBSCRIBE_DENIED",
                EXIT_AUTH,
                f"The broker refused the subscription to {topic} ({_code(granted)}).",
                "Ask for subscribe (read) rights on MQTT_TOPIC.",
            )
        qos = getattr(granted, "value", granted)
        ctx.report.step("subscribe", f"{topic} granted at QoS {qos}")
    if settings["write_test"]:
        ctx.report.step("write test", publish_one(session, topic))
    if ctx.show_info:
        ctx.report.info.append(Item("client_id", settings["client_id"]))
        ctx.report.info.append(Item("protocol", f"MQTT {settings['version']}"))
        props = session.properties
        if props is not None:
            for name in (
                "MaximumQoS",
                "RetainAvailable",
                "MaximumPacketSize",
                "TopicAliasMaximum",
                "WildcardSubscriptionAvailable",
                "SharedSubscriptionAvailable",
                "ServerKeepAlive",
                "AssignedClientIdentifier",
            ):
                if hasattr(props, name):
                    ctx.report.info.append(Item(name, getattr(props, name)))
        ctx.probe(ctx.report.info, "broker_version", lambda: _sys_version(session))


def publish_one(session: Session, topic: str) -> str:
    info = session.client.publish(topic, b"debox kit connection test", qos=1)
    session.wait(lambda: info.mid in session.pubacks, "PUBACK")
    answer = session.pubacks[info.mid]
    if _failed(answer):
        raise CheckError(
            "PUBLISH_DENIED",
            EXIT_AUTH,
            f"The broker refused the message to {topic} ({_code(answer)}).",
            "Ask for publish (write) rights on MQTT_TOPIC.",
        )
    return f"published one QoS 1 message to {topic}, acknowledged"


def _sys_version(session: Session) -> Any:
    """Mosquitto and some others announce their version on $SYS; others stay silent."""
    _, mid = session.client.subscribe("$SYS/broker/version", qos=0)
    deadline = time.monotonic() + min(session.settings["timeout"], 3)
    while time.monotonic() < deadline:
        session.client.loop(timeout=0.2)
        for message in session.messages:
            if message.topic == "$SYS/broker/version":
                return message.payload.decode(errors="replace")
    return "(not announced)"


def main(
    argv: list[str] | None = None,
    *,
    driver: Any = None,
    environ: MutableMapping[str, str] | None = None,
) -> int:
    return run(
        "MQTT connection check.",
        check,
        argv=argv,
        environ=environ,
        rules=RULES,
        driver=driver,
    )


if __name__ == "__main__":
    sys.exit(main())
