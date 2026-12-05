"""Redis connection check.

Connects to a single server, a cluster or a Sentinel-managed primary (TLS optional), logs in
with a password or an ACL user, and runs PING. On request, shows server facts, your ACL
rules and, with REDIS_WRITE_TEST=1, writes, reads and deletes one short-lived key.
Self-contained: needs only this file, ``.env`` and ``pyproject.toml``. Run it with::

    uv run redis.py            # login and PING
    uv run redis.py --all      # plus server facts and your ACL rules
    uv run redis.py --json     # machine-readable output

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
        r"WRONGPASS|invalid username-password|invalid password",
        "AUTH_FAILED",
        EXIT_AUTH,
        "The server refused the login.",
        "Check REDIS_USER (the ACL user; empty means 'default') and REDIS_PASSWORD.",
    ),
    (
        r"NOAUTH|Authentication required|HELLO must be called with the client already "
        r"authenticated",
        "AUTH_REQUIRED",
        EXIT_AUTH,
        "The server wants a password.",
        "Set REDIS_PASSWORD (and REDIS_USER for an ACL user).",
    ),
    (
        r"AUTH <password> called without any password configured|"
        r"Client sent AUTH, but no password is set",
        "NO_PASSWORD_SET",
        EXIT_SETTINGS,
        "The server has no password, but one was sent.",
        "Leave REDIS_PASSWORD empty for this server.",
    ),
    (
        r"NOPERM",
        "ACCESS_DENIED",
        EXIT_AUTH,
        "Your ACL user may not run this command or touch this key.",
        "Ask for the command or key pattern in your ACL rules.",
    ),
    (
        r"DB index is out of range|invalid DB index",
        "BAD_DB",
        EXIT_SETTINGS,
        "REDIS_DB does not exist on this server.",
        "Use a smaller REDIS_DB (cluster mode only has 0).",
    ),
    (
        r"MOVED \d+|CLUSTERDOWN|cluster support disabled|This instance has cluster support",
        "CLUSTER_MODE",
        EXIT_SETTINGS,
        "Cluster mode does not match the server.",
        "Set REDIS_MODE=cluster for a cluster, or standalone for a single server.",
    ),
    (
        r"MasterNotFoundError|No master found|SlaveNotFoundError",
        "NO_PRIMARY",
        EXIT_SETTINGS,
        "Sentinel does not know that primary.",
        "Check REDIS_SENTINEL_MASTER (the name in sentinel.conf).",
    ),
    (
        r"READONLY",
        "READ_ONLY",
        EXIT_FAILED,
        "This server is a read-only replica.",
        "Point REDIS_HOST at the primary, or use REDIS_MODE=sentinel.",
    ),
    (
        r"LOADING|BUSY ",
        "SERVER_BUSY",
        EXIT_FAILED,
        "The server is loading its data or busy with a script.",
        "Wait and try again.",
    ),
    (
        r"SSLError|ssl|Connection closed by server|Error while reading from|"
        r"Connection reset by peer",
        "CONNECTION_CLOSED",
        EXIT_FAILED,
        "The server closed the connection.",
        "Often a TLS mismatch: set REDIS_TLS=1 for a TLS port (6380 on Azure, rediss://) "
        "or 0 for plain text, and check REDIS_CA.",
    ),
)
DENIED = (r"NOPERM", r"unknown command", r"unknown subcommand")
MODES = ("standalone", "cluster", "sentinel")
INFO_FIELDS = ("redis_version", "valkey_version", "dragonfly_version", "redis_mode", "os")


def read_settings(env: Env) -> dict[str, Any]:
    env.require("REDIS_HOST")
    mode = env.choice("REDIS_MODE", MODES, "standalone")
    default_port = 26379 if mode == "sentinel" else 6379
    endpoints = parse_endpoints(env.get("REDIS_HOST") or "", env.port("REDIS_PORT", default_port))
    if mode == "standalone" and len(endpoints) > 1:
        raise bad_setting(
            "BAD_SETTING",
            "REDIS_HOST lists several hosts; set REDIS_MODE=cluster or sentinel, or list one.",
        )
    master = env.get("REDIS_SENTINEL_MASTER")
    if mode == "sentinel" and not master:
        env.require("REDIS_SENTINEL_MASTER")
    cert, key = env.path("REDIS_CLIENT_CERT"), env.path("REDIS_CLIENT_KEY")
    if bool(cert) != bool(key):
        raise bad_setting("MISSING_SETTING", "Set both REDIS_CLIENT_CERT and REDIS_CLIENT_KEY.")
    tls = env.flag("REDIS_TLS") or bool(cert)
    user = env.get("REDIS_USER")
    password = env.secret("REDIS_PASSWORD")
    if user and not password:
        raise bad_setting("MISSING_SETTING", "REDIS_USER needs REDIS_PASSWORD.")
    db = env.integer("REDIS_DB", 0, 0, 10_000)
    if mode == "cluster" and db:
        raise bad_setting("BAD_SETTING", "A cluster only has database 0; leave REDIS_DB empty.")
    return {
        "mode": mode,
        "endpoints": endpoints,
        "master": master,
        "user": user,
        "password": password,
        "sentinel_user": env.get("REDIS_SENTINEL_USER"),
        "sentinel_password": env.secret("REDIS_SENTINEL_PASSWORD"),
        "db": db,
        "tls": tls,
        "ca": env.path("REDIS_CA"),
        "cert": cert,
        "key": key,
        "verify": (env.get("REDIS_VERIFY") or "1").lower() not in ("0", "false", "no", "off"),
        "write_test": env.flag("REDIS_WRITE_TEST"),
        "key_prefix": env.get("REDIS_KEY_PREFIX") or "debox-kit:",
        "timeout": env.seconds("REDIS_TIMEOUT", 10.0),
    }


def client_kwargs(settings: dict[str, Any]) -> dict[str, Any]:
    kwargs: dict[str, Any] = {
        "username": settings["user"],
        "password": settings["password"],
        "socket_timeout": settings["timeout"],
        "socket_connect_timeout": settings["timeout"],
        "decode_responses": True,
    }
    if settings["mode"] != "cluster":
        kwargs["db"] = settings["db"]
    if settings["tls"]:
        kwargs |= {
            "ssl": True,
            "ssl_ca_certs": settings["ca"],
            "ssl_certfile": settings["cert"],
            "ssl_keyfile": settings["key"],
            "ssl_cert_reqs": ssl.CERT_REQUIRED if settings["verify"] else ssl.CERT_NONE,
            "ssl_check_hostname": settings["verify"],
        }
    return kwargs


def connect(driver: Any, settings: dict[str, Any], report: Report) -> Any:
    kwargs = client_kwargs(settings)
    if settings["mode"] == "cluster":
        nodes = [driver.ClusterNode(host, port) for host, port in settings["endpoints"]]
        return driver.RedisCluster(startup_nodes=nodes, **kwargs)
    if settings["mode"] == "sentinel":
        sentinel_kwargs = {"socket_timeout": settings["timeout"]}
        if settings["sentinel_password"]:
            sentinel_kwargs |= {
                "username": settings["sentinel_user"],
                "password": settings["sentinel_password"],
            }
        if settings["tls"]:
            sentinel_kwargs |= {k: v for k, v in kwargs.items() if k.startswith("ssl")}
        sentinel = driver.Sentinel(settings["endpoints"], sentinel_kwargs=sentinel_kwargs, **kwargs)
        host, port = sentinel.discover_master(settings["master"])
        report.step("sentinel", f"primary of {settings['master']} is {host}:{port}")
        return sentinel.master_for(settings["master"])
    host, port = settings["endpoints"][0]
    return driver.Redis(host=host, port=port, **kwargs)


def _load_driver() -> Any:
    import types

    redis = require_driver("redis", "redis.py")
    cluster = importlib.import_module("redis.cluster")
    sentinel = importlib.import_module("redis.sentinel")
    return types.SimpleNamespace(
        __version__=getattr(redis, "__version__", "?"),
        Redis=redis.Redis,
        RedisCluster=cluster.RedisCluster,
        ClusterNode=cluster.ClusterNode,
        Sentinel=sentinel.Sentinel,
    )


def check(ctx: Ctx) -> None:
    settings = read_settings(ctx.env)
    who = settings["user"] or ("default" if settings["password"] else "(no login)")
    hosts = ", ".join(f"{h}:{p}" for h, p in settings["endpoints"])
    tls = "TLS" if settings["tls"] else "plain"
    ctx.report.step("settings", f"{who} @ {hosts} ({settings['mode']}, {tls})")
    if not settings["tls"] and settings["password"]:
        ctx.report.warnings.append(
            "REDIS_TLS is off: the password crosses the network unencrypted."
        )
    elif settings["tls"] and not settings["verify"]:
        ctx.report.warnings.append("TLS certificate verification is off (REDIS_VERIFY=0).")
    check_tcp(settings["endpoints"], settings["timeout"], ctx.report)
    driver = ctx.driver or _load_driver()
    client = connect(driver, settings, ctx.report)
    ctx.stack.callback(client.close)
    started = time.monotonic()
    try:
        client.ping()
    except Exception as exc:
        # The TCP check passed, so a stalled handshake means TLS against a plain port.
        if settings["tls"] and "Timeout" in type(exc).__name__ + str(exc):
            raise CheckError(
                "TLS_MISMATCH",
                EXIT_SETTINGS,
                "The server did not answer the TLS handshake.",
                "REDIS_TLS=1, but this port may be plain text; set REDIS_TLS=0 or use the "
                "TLS port.",
            ) from None
        raise
    elapsed = (time.monotonic() - started) * 1000
    server = client.info("server")
    version = next((server[f] for f in INFO_FIELDS[:3] if server.get(f)), "?")
    ctx.report.step("ping", f"PONG in {elapsed:.0f} ms, server {version}")
    if server.get("redis_mode") == "cluster" and settings["mode"] != "cluster":
        ctx.report.warnings.append(
            "This server is a cluster node: set REDIS_MODE=cluster, or keys on other nodes "
            "answer MOVED."
        )
    if settings["write_test"]:
        ctx.report.step("write test", write_test(client, settings["key_prefix"]))
    if ctx.show_info:
        for field in INFO_FIELDS:
            if server.get(field):
                ctx.report.info.append(Item(field, server[field]))
        ctx.probe(ctx.report.info, "role", lambda: _role(client), denied=DENIED, rules=RULES)
        ctx.probe(ctx.report.info, "memory", lambda: _memory(client), denied=DENIED, rules=RULES)
        ctx.probe(
            ctx.report.info, "keyspace", lambda: _keyspace(client), denied=DENIED, rules=RULES
        )
        if settings["mode"] == "cluster":
            ctx.probe(
                ctx.report.info,
                "cluster",
                lambda: _cluster(client),
                denied=DENIED,
                rules=RULES,
            )
    if ctx.show_perms:
        ctx.probe(
            ctx.report.permissions,
            "acl_user",
            lambda: client.acl_whoami(),
            denied=DENIED,
            rules=RULES,
        )
        ctx.probe(
            ctx.report.permissions,
            "acl_rules",
            lambda: _acl_rules(client),
            denied=DENIED,
            rules=RULES,
        )


def write_test(client: Any, prefix: str) -> str:
    key = f"{prefix}{uuid.uuid4().hex}"
    try:
        client.set(key, "ok", px=60_000)
        if client.get(key) != "ok":
            raise CheckError("WRITE_MISMATCH", EXIT_FAILED, "The test key read back differently.")
    finally:
        with contextlib.suppress(Exception):
            client.delete(key)
    return f"wrote, read and deleted {key} (expires in 60s regardless)"


def _role(client: Any) -> str:
    info = client.info("replication")
    role = info.get("role", "?")
    if role == "master":
        return f"primary, {info.get('connected_slaves', 0)} replicas"
    return f"replica of {info.get('master_host')}:{info.get('master_port')}"


def _memory(client: Any) -> str:
    info = client.info("memory")
    limit = info.get("maxmemory_human") if info.get("maxmemory") else "no limit"
    policy = info.get("maxmemory_policy", "?")
    return f"{info.get('used_memory_human', '?')} used, max {limit}, policy {policy}"


def _keyspace(client: Any) -> Any:
    info = client.info("keyspace")
    if not info:
        return "(no keys)"
    return {db: f"{v.get('keys', 0)} keys" if isinstance(v, dict) else v for db, v in info.items()}


def _cluster(client: Any) -> str:
    info = client.cluster_info()
    if isinstance(info, dict) and "cluster_state" not in info:
        info = next(iter(info.values()))
    return (
        f"{info.get('cluster_state')}, {info.get('cluster_known_nodes')} nodes, "
        f"{info.get('cluster_slots_ok')} slots ok"
    )


def _acl_rules(client: Any) -> Any:
    me = client.acl_whoami()
    user = client.acl_getuser(me)
    if not user:
        return "(no ACL entry)"
    rules: list[str] = []
    for name in ("flags", "commands", "keys", "channels"):
        value = user.get(name)
        if value:
            rules.append(f"{name}: {' '.join(value) if isinstance(value, list) else value}")
    return rules or "(none)"


def main(
    argv: list[str] | None = None,
    *,
    driver: Any = None,
    environ: MutableMapping[str, str] | None = None,
) -> int:
    return run(
        "Redis connection check.",
        check,
        argv=argv,
        environ=environ,
        rules=RULES,
        driver=driver,
    )


if __name__ == "__main__":
    sys.exit(main())
