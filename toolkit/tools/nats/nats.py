"""NATS connection check.

Connects to a NATS server or cluster (TLS, user and password, token, NKey or a .creds file),
reads the server facts and the JetStream account, and, with NATS_SUBJECT set, checks that the
account may subscribe there. With NATS_WRITE_TEST=1, publishes one message to that subject
and receives it back. Self-contained: needs only this file, ``.env`` and ``pyproject.toml``.
Run it with::

    uv run nats.py            # connect and round-trip a PING
    uv run nats.py --all      # plus server facts and JetStream limits
    uv run nats.py --json     # machine-readable output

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

import asyncio  # noqa: E402
import ssl  # noqa: E402
import time  # noqa: E402
import uuid  # noqa: E402
from urllib.parse import urlsplit  # noqa: E402

RULES: tuple[Rule, ...] = (
    (
        r"Authorization Violation|authorization violation|Authentication Timeout|"
        r"User Authentication Expired|Account Authentication Expired",
        "AUTH_FAILED",
        EXIT_AUTH,
        "The server refused the login (or the credentials expired).",
        "Check NATS_USER / NATS_PASSWORD, NATS_TOKEN, NATS_NKEY_SEED or NATS_CREDS.",
    ),
    (
        r"Permissions Violation",
        "ACCESS_DENIED",
        EXIT_AUTH,
        "The account may not use this subject.",
        "Ask for publish and subscribe rights on NATS_SUBJECT.",
    ),
    (
        r"secure connection (required|not available)|TLS required|tls: first record does not look|"
        r"SSLError|WRONG_VERSION_NUMBER",
        "TLS_MISMATCH",
        EXIT_SETTINGS,
        "TLS does not match the server.",
        "Use tls:// in NATS_URL when the server requires TLS (and nats:// when it does not), "
        "and check NATS_CA.",
    ),
    (
        r"JetStream not enabled|jetstream not enabled|503",
        "NO_JETSTREAM",
        EXIT_SETTINGS,
        "JetStream is not enabled for this account.",
        "Ask for JetStream on the account, or leave the JetStream checks out.",
    ),
    (
        r"NoServersError|no servers available|nats: timeout|TimeoutError|Connection refused",
        "CANNOT_CONNECT",
        EXIT_FAILED,
        "No server answered.",
        "Check NATS_URL and the port (default 4222). " + NETWORK_HINT,
    ),
)
DENIED = (r"Permissions Violation", r"JetStream not enabled", r"\b503\b")


def read_settings(env: Env) -> dict[str, Any]:
    env.require("NATS_URL")
    urls = [u.strip() for u in (env.get("NATS_URL") or "").split(",") if u.strip()]
    endpoints = []
    for url in urls:
        parts = urlsplit(url if "://" in url else f"nats://{url}")
        if parts.scheme not in ("nats", "tls", "ws", "wss") or not parts.hostname:
            raise bad_setting("BAD_SETTING", "NATS_URL must look like nats://host:4222.")
        default = {"nats": 4222, "tls": 4222, "ws": 80, "wss": 443}[parts.scheme]
        endpoints.append((parts.hostname, parts.port or default))
    user, password = env.get("NATS_USER"), env.secret("NATS_PASSWORD")
    token, seed = env.secret("NATS_TOKEN"), env.secret("NATS_NKEY_SEED")
    creds = env.path("NATS_CREDS")
    methods = [
        m for m, on in (("user", user), ("token", token), ("nkey", seed), ("creds", creds)) if on
    ]
    if len(methods) > 1:
        raise bad_setting("BAD_SETTING", f"Use one login method, not {' and '.join(methods)}.")
    if user and not password:
        raise bad_setting("MISSING_SETTING", "NATS_USER needs NATS_PASSWORD.")
    cert, key = env.path("NATS_CLIENT_CERT"), env.path("NATS_CLIENT_KEY")
    if bool(cert) != bool(key):
        raise bad_setting("MISSING_SETTING", "Set both NATS_CLIENT_CERT and NATS_CLIENT_KEY.")
    subject = env.get("NATS_SUBJECT")
    write = env.flag("NATS_WRITE_TEST")
    if write and (not subject or any(c in subject for c in "*>")):
        raise bad_setting(
            "MISSING_SETTING", "NATS_WRITE_TEST needs NATS_SUBJECT without wildcards."
        )
    tls = (
        any(u.startswith(("tls://", "wss://")) for u in urls) or bool(cert) or env.flag("NATS_TLS")
    )
    return {
        "urls": urls,
        "endpoints": endpoints,
        "login": methods[0] if methods else "none",
        "user": user,
        "password": password,
        "token": token,
        "seed": seed,
        "creds": creds,
        "tls": tls,
        "ca": env.path("NATS_CA"),
        "cert": cert,
        "key": key,
        "verify": (env.get("NATS_VERIFY") or "1").lower() not in ("0", "false", "no", "off"),
        "subject": subject,
        "write_test": write,
        "timeout": env.seconds("NATS_TIMEOUT", 10.0),
    }


def tls_context(settings: dict[str, Any]) -> ssl.SSLContext | None:
    if not settings["tls"]:
        return None
    context = ssl.create_default_context(cafile=settings["ca"])
    if not settings["verify"]:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    if settings["cert"]:
        context.load_cert_chain(settings["cert"], settings["key"])
    return context


async def session(ctx: Ctx, nats: Any, settings: dict[str, Any]) -> None:
    errors: list[str] = []

    async def on_error(exc: Exception) -> None:
        errors.append(f"{type(exc).__name__}: {exc}")

    kwargs: dict[str, Any] = {
        "servers": settings["urls"],
        "name": "debox-kit",
        "connect_timeout": max(1, int(settings["timeout"])),
        "allow_reconnect": False,
        "max_reconnect_attempts": 0,
        "error_cb": on_error,
        "tls": tls_context(settings),
    }
    if settings["login"] == "user":
        kwargs |= {"user": settings["user"], "password": settings["password"]}
    elif settings["login"] == "token":
        kwargs["token"] = settings["token"]
    elif settings["login"] == "nkey":
        kwargs["nkeys_seed_str"] = settings["seed"]
    elif settings["login"] == "creds":
        kwargs["user_credentials"] = settings["creds"]
    try:
        client = await nats.connect(**kwargs)
    except Exception as exc:
        # The server's -ERR line arrives through the error callback before the failure.
        seen = dict.fromkeys([*errors, f"{type(exc).__name__}: {exc}"])
        raise RuntimeError(" | ".join(seen)[:500]) from None
    try:
        await run_checks(ctx, client, settings, errors)
    finally:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(client.close(), timeout=5)


async def run_checks(ctx: Ctx, client: Any, settings: dict[str, Any], errors: list[str]) -> None:
    info = client._server_info if hasattr(client, "_server_info") else {}
    started = time.monotonic()
    await client.flush(timeout=settings["timeout"])
    rtt = (time.monotonic() - started) * 1000
    url = client.connected_url
    where = f"{url.hostname}:{url.port}" if url is not None else "?"
    ctx.report.step(
        "connect", f"{where}, nats-server {info.get('version', '?')}, round trip {rtt:.0f} ms"
    )
    subject = settings["subject"]
    if subject:
        received: list[Any] = []

        async def on_message(message: Any) -> None:
            received.append(message)

        await client.subscribe(subject, cb=on_message)
        await client.flush(timeout=settings["timeout"])
        await asyncio.sleep(0.3)  # a permission violation arrives asynchronously
        _raise_violation(errors, "Subscription")
        ctx.report.step("subscribe", f"{subject} allowed")
        if settings["write_test"]:
            marker = f"debox kit connection test {uuid.uuid4().hex[:8]}".encode()
            await client.publish(subject, marker)
            await client.flush(timeout=settings["timeout"])
            deadline = time.monotonic() + settings["timeout"]
            while not any(m.data == marker for m in received) and time.monotonic() < deadline:
                _raise_violation(errors, "Publish")
                await asyncio.sleep(0.1)
            _raise_violation(errors, "Publish")
            if not any(m.data == marker for m in received):
                raise CheckError(
                    "WRITE_LOST",
                    EXIT_FAILED,
                    "The test message did not come back.",
                    "The server may drop it (for example a subject mapping); check NATS_SUBJECT.",
                )
            ctx.report.step("write test", f"published to {subject} and received it back")
    if ctx.show_info:
        for field in ("server_name", "version", "cluster", "domain", "max_payload", "proto"):
            if info.get(field) not in (None, ""):
                ctx.report.info.append(Item(field, info[field]))
        ctx.report.info.append(Item("jetstream_on_server", bool(info.get("jetstream"))))
        ctx.report.info.append(Item("tls", "on" if settings["tls"] else "off"))
        if info.get("jetstream"):
            ctx.report.info.append(Item("jetstream_account", await _jetstream(client, settings)))
    if ctx.show_perms and subject is None:
        ctx.report.permissions.append(
            Item("subject", None, "set NATS_SUBJECT to check subscribe and publish rights")
        )


def _raise_violation(errors: list[str], kind: str) -> None:
    for error in errors:
        if "permissions violation" in error.lower() and kind.lower() in error.lower():
            raise RuntimeError(error)


async def _jetstream(client: Any, settings: dict[str, Any]) -> Any:
    try:
        account = await client.jetstream(timeout=settings["timeout"]).account_info()
    except Exception as exc:  # noqa: BLE001 - reported as a value, not a failure
        text = f"{type(exc).__name__}: {exc}"
        if re.search("|".join(DENIED), text):
            return "(not enabled for this account, or not visible)"
        return f"error: {text[:200]}"
    limits = account.limits
    return (
        f"{account.streams} streams, {account.consumers} consumers, "
        f"{account.storage / 1048576:.1f} MB stored; limits: max streams "
        f"{limits.max_streams}, max storage {limits.max_storage}"
    )


def check(ctx: Ctx) -> None:
    settings = read_settings(ctx.env)
    ctx.report.step(
        "settings",
        f"{', '.join(settings['urls'])} (login: {settings['login']}, "
        f"{'TLS' if settings['tls'] else 'plain'})",
    )
    if settings["login"] in ("user", "token") and not settings["tls"]:
        ctx.report.warnings.append("No TLS: the password or token crosses the network unencrypted.")
    elif settings["tls"] and not settings["verify"]:
        ctx.report.warnings.append("TLS certificate verification is off (NATS_VERIFY=0).")
    check_tcp(settings["endpoints"], settings["timeout"], ctx.report)
    nats = ctx.driver or require_driver("nats", "nats.py")
    asyncio.run(session(ctx, nats, settings))


def main(
    argv: list[str] | None = None,
    *,
    driver: Any = None,
    environ: MutableMapping[str, str] | None = None,
) -> int:
    return run(
        "NATS connection check.",
        check,
        argv=argv,
        environ=environ,
        rules=RULES,
        driver=driver,
    )


if __name__ == "__main__":
    sys.exit(main())
