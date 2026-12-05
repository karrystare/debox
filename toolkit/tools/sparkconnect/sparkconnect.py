"""Spark Connect connection check.

Opens a Spark Connect session (sc://host:15002, TLS and bearer token optional), runs
``SELECT 1`` and reports the Spark version, current catalog and database, and the catalogs and
databases the session can see. Self-contained: needs only this file, ``.env`` and
``pyproject.toml``. Run it with::

    uv run sparkconnect.py            # connect and run SELECT 1
    uv run sparkconnect.py --all      # plus catalogs and databases
    uv run sparkconnect.py --json     # machine-readable output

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

import logging  # noqa: E402
import time  # noqa: E402
import warnings  # noqa: E402
from urllib.parse import quote as url_quote  # noqa: E402

RULES: tuple[Rule, ...] = (
    (
        r"UNAUTHENTICATED|Unauthenticated|invalid token|401",
        "AUTH_FAILED",
        EXIT_AUTH,
        "The server refused the token.",
        "Check SPARK_CONNECT_TOKEN.",
    ),
    (
        r"PERMISSION_DENIED|INSUFFICIENT_PERMISSIONS|403",
        "ACCESS_DENIED",
        EXIT_AUTH,
        "The server knows the login but refuses this.",
        "Ask for access to the catalog or database in question.",
    ),
    (
        r"SCHEMA_NOT_FOUND|CATALOG_NOT_FOUND|NoSuchDatabase|NoSuchNamespace",
        "NO_DATABASE",
        EXIT_SETTINGS,
        "The catalog or database does not exist.",
        "Check SPARK_CONNECT_CATALOG and SPARK_CONNECT_DATABASE.",
    ),
    (
        r"SSL|ssl_transport_security|handshake|CERTIFICATE_VERIFY",
        "TLS_FAILED",
        EXIT_SETTINGS,
        "The TLS handshake failed, or TLS is on at one end only.",
        "Set SPARK_CONNECT_TLS to match the server (1 behind TLS gateways) and check "
        "SPARK_CONNECT_CA.",
    ),
    (
        r"UNAVAILABLE|failed to connect|Connection refused|DEADLINE_EXCEEDED",
        "CANNOT_CONNECT",
        EXIT_FAILED,
        "The Spark Connect server did not answer.",
        "Check SPARK_CONNECT_HOST and the port (default 15002), and SPARK_CONNECT_TLS. "
        + NETWORK_HINT,
    ),
    (
        r"version|Unsupported|UNIMPLEMENTED",
        "VERSION_MISMATCH",
        EXIT_DRIVER,
        "The client and the Spark server do not understand each other.",
        "This tool's client is for Spark 4; for an older server pin pyspark-client (or "
        "pyspark[connect]) to the server's version in pyproject.toml.",
    ),
)
DENIED = (r"PERMISSION_DENIED", r"INSUFFICIENT_PERMISSIONS")
LIST_LIMIT = 50


def read_settings(env: Env) -> dict[str, Any]:
    env.require("SPARK_CONNECT_HOST")
    host = env.get("SPARK_CONNECT_HOST") or ""
    if "://" in host:
        raise bad_setting("BAD_SETTING", "SPARK_CONNECT_HOST is a host name, without sc://.")
    endpoints = parse_endpoints(host, env.port("SPARK_CONNECT_PORT", 15002))
    if len(endpoints) != 1:
        raise bad_setting("BAD_SETTING", "SPARK_CONNECT_HOST must be one host.")
    token = env.secret("SPARK_CONNECT_TOKEN")
    tls = env.flag("SPARK_CONNECT_TLS") or bool(token)
    return {
        "endpoint": endpoints[0],
        "token": token,
        "tls": tls,
        "ca": env.path("SPARK_CONNECT_CA"),
        "user_id": env.get("SPARK_CONNECT_USER") or "debox-kit",
        "catalog": env.get("SPARK_CONNECT_CATALOG"),
        "database": env.get("SPARK_CONNECT_DATABASE"),
        "headers": _headers(env.secret("SPARK_CONNECT_HEADERS")),
        "timeout": env.seconds("SPARK_CONNECT_TIMEOUT", 60.0),
    }


def _headers(raw: str | None) -> dict[str, str]:
    headers = {}
    for part in (raw or "").split(";"):
        if not part.strip():
            continue
        name, sep, value = part.partition(":")
        if not sep or not name.strip():
            raise bad_setting(
                "BAD_SETTING", "SPARK_CONNECT_HEADERS must look like 'x-name: value; other: v'."
            )
        headers[name.strip().lower()] = value.strip()
    return headers


def connection_string(settings: dict[str, Any]) -> str:
    """sc://host:port/;param=value;... (the Spark Connect URL format)."""
    host, port = settings["endpoint"]
    params = [f"user_id={url_quote(settings['user_id'], safe='')}"]
    if settings["tls"]:
        params.append("use_ssl=true")
    if settings["token"]:
        params.append(f"token={url_quote(settings['token'], safe='')}")
    for name, value in settings["headers"].items():
        params.append(f"{name}={url_quote(value, safe='')}")
    return f"sc://{host}:{port}/;" + ";".join(params)


def _load_driver() -> Any:
    import types

    pyspark = require_driver("pyspark", "sparkconnect.py")
    session = importlib.import_module("pyspark.sql.connect.session")
    return types.SimpleNamespace(
        __version__=getattr(pyspark, "__version__", "?"),
        builder=lambda: session.SparkSession.builder,
    )


def check(ctx: Ctx) -> None:
    settings = read_settings(ctx.env)
    if settings["ca"]:
        os.environ.setdefault("GRPC_DEFAULT_SSL_ROOTS_FILE_PATH", settings["ca"])
    host, port = settings["endpoint"]
    login = "token" if settings["token"] else "no token"
    tls = "TLS" if settings["tls"] else "plain"
    ctx.report.step("settings", f"sc://{host}:{port} ({login}, {tls})")
    check_tcp([settings["endpoint"]], settings["timeout"], ctx.report)
    os.environ.setdefault("GRPC_VERBOSITY", "NONE")
    logging.getLogger("pyspark").setLevel(logging.CRITICAL)
    warnings.filterwarnings("ignore", module=r"pyspark\.")
    driver = ctx.driver or _load_driver()
    if ctx.driver is None:
        channel_check(settings)
    started = time.monotonic()
    spark, value = with_deadline(
        lambda: _open(driver, settings), settings["timeout"], "opening the session"
    )
    ctx.stack.callback(spark.stop)
    elapsed = time.monotonic() - started
    ctx.report.step(
        "query",
        f"SELECT 1 returned {value} in {elapsed:.1f}s, Spark {spark.version}, "
        f"client {driver.__version__}",
    )
    if settings["catalog"]:
        spark.catalog.setCurrentCatalog(settings["catalog"])
    if settings["database"]:
        spark.catalog.setCurrentDatabase(settings["database"])
    if settings["catalog"] or settings["database"]:
        ctx.report.step(
            "namespace", f"{spark.catalog.currentCatalog()}.{spark.catalog.currentDatabase()}"
        )
    if ctx.show_info:
        ctx.report.info.append(Item("spark_version", spark.version))
        ctx.report.info.append(Item("current_catalog", spark.catalog.currentCatalog()))
        ctx.report.info.append(Item("current_database", spark.catalog.currentDatabase()))
        ctx.probe(
            ctx.report.info,
            "user",
            lambda: spark.sql("SELECT current_user()").collect()[0][0],
            denied=DENIED,
            rules=RULES,
        )
    if ctx.show_perms:
        ctx.probe(
            ctx.report.permissions,
            "catalogs",
            lambda: _names(c.name for c in spark.catalog.listCatalogs()),
            denied=DENIED,
            rules=RULES,
        )
        ctx.probe(
            ctx.report.permissions,
            "databases",
            lambda: _names(d.name for d in spark.catalog.listDatabases()),
            denied=DENIED,
            rules=RULES,
        )


def _open(driver: Any, settings: dict[str, Any]) -> tuple[Any, Any]:
    spark = driver.builder().remote(connection_string(settings)).getOrCreate()
    return spark, spark.sql("SELECT 1 AS ok").collect()[0][0]


def with_deadline(fn: Callable[[], Any], timeout: float, what: str) -> Any:
    """The Spark Connect client retries for minutes; give up after SPARK_CONNECT_TIMEOUT."""
    import threading

    box: dict[str, Any] = {}

    def target() -> None:
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - handed to the caller
            box["error"] = exc

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise CheckError(
            "TIMEOUT",
            EXIT_FAILED,
            f"No answer after {timeout:.0f}s while {what}.",
            "The server may be busy starting; raise SPARK_CONNECT_TIMEOUT. " + NETWORK_HINT,
        )
    if "error" in box:
        raise box["error"]
    return box["value"]


def channel_check(settings: dict[str, Any]) -> None:
    """A plain gRPC handshake first: a TLS mismatch fails here in seconds, with a reason."""
    grpc = require_driver("grpc", "sparkconnect.py")
    host, port = settings["endpoint"]
    target = f"{host}:{port}"
    if settings["tls"]:
        root = Path(settings["ca"]).read_bytes() if settings["ca"] else None
        channel = grpc.secure_channel(target, grpc.ssl_channel_credentials(root_certificates=root))
    else:
        channel = grpc.insecure_channel(target)
    try:
        grpc.channel_ready_future(channel).result(timeout=min(settings["timeout"], 15))
    except grpc.FutureTimeoutError:
        raise CheckError(
            "CHANNEL_FAILED",
            EXIT_SETTINGS if settings["tls"] else EXIT_FAILED,
            "The gRPC channel did not come up.",
            "Usually TLS on one end only: set SPARK_CONNECT_TLS to match the server (a token "
            "turns TLS on), and check SPARK_CONNECT_CA.",
        ) from None
    finally:
        channel.close()


def _names(values: Any) -> Any:
    names = sorted(values)
    more = [f"(+{len(names) - LIST_LIMIT} more)"] if len(names) > LIST_LIMIT else []
    return names[:LIST_LIMIT] + more or "(none)"


def main(
    argv: list[str] | None = None,
    *,
    driver: Any = None,
    environ: MutableMapping[str, str] | None = None,
) -> int:
    return run(
        "Spark Connect connection check.",
        check,
        argv=argv,
        environ=environ,
        rules=RULES,
        driver=driver,
    )


if __name__ == "__main__":
    sys.exit(main())
