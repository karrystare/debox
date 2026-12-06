"""Load table.

Bulk loads a file into a database table: CSV (delimiter and types detected), Parquet or JSON
lines, read with DuckDB. Rows go in batches inside one transaction, so a failure part way
leaves the table as it was. ``--create`` makes the table from the file's column types when it
does not exist; ``--truncate`` empties it first. File columns are matched to table columns by
name, ignoring case; ``--map file_col=table_col`` renames. ``--dry-run`` checks everything and
shows the CREATE statement without writing.

Run it with::

    uv run loadtable.py customers.csv --table stg.customers --dry-run
    uv run loadtable.py customers.csv --table stg.customers --create
    uv run loadtable.py orders.parquet --table orders --truncate --map order_no=order_id
"""

from __future__ import annotations

# --- kit util: begin (generated from toolkit/template/kit_util.py; do not edit) ---
# Shared by every toolkit utility. Edit toolkit/template/kit_util.py, then run
# `uv run python toolkit/template/sync_common.py` to copy it into each script.
import argparse
import contextlib
import importlib
import json
import math
import os
import re
import sys
import threading
import time
import tomllib
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlsplit

EXIT_OK, EXIT_FAILED, EXIT_INPUT, EXIT_REFUSED, EXIT_DRIVER = 0, 1, 2, 3, 4
EXIT_INTERRUPTED = 130
REPORT_SCHEMA = "kit-utility-report"
REPORT_SCHEMA_VERSION = 1
SCRIPT_DIR = Path(__file__).resolve().parent
SCRIPT_NAME = Path(__file__).stem
DEFAULT_ENV = SCRIPT_DIR / ".env"
MIN_SCRUB_LENGTH = 3  # shorter "secrets" would blank out ordinary letters

_ENV_LINE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
_PLACEHOLDER = re.compile(r"^<[^<>]+>$")
_TRUE = ("1", "true", "yes", "on")
_FALSE = ("0", "false", "no", "off")
_SECRET_NAME = re.compile(r"(password|passwd|pwd|secret|token|apikey|accountkey|accesskey|sig)$")
_PAIR = re.compile(r"""(?:^|[;\s&])([A-Za-z][\w.\- ]*?)\s*=\s*('[^']*'|"[^"]*"|[^;\s&]+)""")

# (regex searched in "<ExceptionType>: <message>", code, exit code, message, hint)
Rule = tuple[str, str, int, str, str]


class UtilError(Exception):
    """A failure with a code, an exit code and a hint. Never contains a secret."""

    def __init__(self, code: str, exit_code: int, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code
        self.message = message
        self.hint = hint


def bad_input(code: str, message: str, hint: str = "") -> UtilError:
    """Invalid settings or input: exit 2."""
    return UtilError(code, EXIT_INPUT, message, hint)


def _unquote(raw: str) -> str:
    raw = raw.strip()
    if raw.startswith("#"):
        return ""  # KEY= # comment
    if raw[:1] in ("'", '"'):
        end = raw.find(raw[0], 1)
        if end > 0 and (raw[end + 1 :].strip() == "" or raw[end + 1 :].lstrip().startswith("#")):
            return raw[1:end]
    return re.split(r"\s+#", raw, maxsplit=1)[0].strip()


def load_env(path: Path, environ: MutableMapping[str, str], *, required: bool = False) -> None:
    """Read KEY=VALUE lines into ``environ``; real environment variables win."""
    if not path.is_file():
        if required:
            raise bad_input("ENV_NOT_FOUND", f"Settings file {path.name} does not exist.")
        return
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _ENV_LINE.match(stripped)
        if match:
            values[match.group(1)] = _unquote(match.group(2))
    for key, value in values.items():
        if key not in environ:
            environ[key] = value


def local_path(value: str | None) -> Path | None:
    """Relative paths in .env are relative to this script's folder."""
    if not value:
        return None
    path = Path(value).expanduser()
    return path if path.is_absolute() else SCRIPT_DIR / path


def embedded_secrets(value: str) -> list[str]:
    """Credentials inside a URL (user:password@, ?token=) or a key=value string."""
    found: list[str] = []
    if "://" in value:
        for part in value.split(","):
            with contextlib.suppress(ValueError):
                parts = urlsplit(part.strip())
                if parts.password:
                    found += [parts.password, unquote(parts.password)]
                for name, val in parse_qsl(parts.query):
                    if _SECRET_NAME.search(re.sub(r"[^a-z]", "", name.lower())):
                        found.append(val)
    if "=" in value:
        for name, raw in _PAIR.findall(value):
            if _SECRET_NAME.search(re.sub(r"[^a-z]", "", name.lower())):
                found.append(raw.strip("'\""))
    return [s for s in found if s and len(s) >= MIN_SCRUB_LENGTH]


def scrub(text: str, secrets: Sequence[str]) -> str:
    for secret in sorted(secrets, key=len, reverse=True):
        if secret and len(secret) >= MIN_SCRUB_LENGTH:
            text = text.replace(secret, "***")
            if quote(secret, safe="") != secret:
                text = text.replace(quote(secret, safe=""), "***")
    return text


def scrub_value(value: Any, secrets: Sequence[str]) -> Any:
    """``scrub`` through strings, lists, tuples and dicts."""
    if not secrets:
        return value
    if isinstance(value, str):
        return scrub(value, secrets)
    if isinstance(value, (list, tuple)):
        return type(value)(scrub_value(v, secrets) for v in value)
    if isinstance(value, dict):
        return {scrub_value(k, secrets): scrub_value(v, secrets) for k, v in value.items()}
    return value


class Env:
    """Typed access to settings. Every error exits 2 and names the key, never its value."""

    def __init__(self, environ: Mapping[str, str], secrets: list[str] | None = None) -> None:
        self._environ = environ
        self.secrets: list[str] = secrets if secrets is not None else []

    def _raw(self, key: str) -> str:
        value = (self._environ.get(key) or "").strip()
        if _PLACEHOLDER.match(value):
            raise bad_input(
                "PLACEHOLDER_SETTING", f"{key} still has its placeholder value.", "Edit .env."
            )
        for secret in embedded_secrets(value) if value else ():
            if secret not in self.secrets:
                self.secrets.append(secret)
        return value

    def get(self, key: str, default: str | None = None) -> str | None:
        return self._raw(key) or default

    def text(self, key: str, default: str = "") -> str:
        return self._raw(key) or default

    def secret(self, key: str) -> str | None:
        """The value, unstripped, and scrubbed from every message from now on."""
        value = self._environ.get(key) or ""
        if _PLACEHOLDER.match(value.strip()):
            raise bad_input("PLACEHOLDER_SETTING", f"{key} still has its placeholder value.")
        if value and value not in self.secrets:
            self.secrets.append(value)
        return value or None

    def require(self, *keys: str) -> None:
        missing = [key for key in keys if not self._raw(key)]
        if missing:
            raise bad_input(
                "MISSING_SETTING", f"Missing settings: {', '.join(missing)}.", "Edit .env."
            )

    def integer(self, key: str, default: int, low: int = 0, high: int = 2**31) -> int:
        raw = self._raw(key)
        if not raw:
            return default
        if not re.fullmatch(r"-?[0-9]+", raw) or not low <= int(raw) <= high:
            raise bad_input("BAD_SETTING", f"{key} must be a whole number from {low} to {high}.")
        return int(raw)

    def seconds(self, key: str, default: float) -> float:
        raw = self._raw(key)
        if not raw:
            return default
        try:
            value = float(raw)
        except ValueError:
            value = 0.0
        if not math.isfinite(value) or value <= 0:
            raise bad_input("BAD_SETTING", f"{key} must be a number of seconds above 0.")
        return value

    def boolean(self, key: str, default: bool) -> bool:
        raw = self._raw(key).lower()
        if not raw:
            return default
        if raw in _TRUE:
            return True
        if raw in _FALSE:
            return False
        raise bad_input("BAD_SETTING", f"{key} must be 1 or 0 (or true/false, yes/no, on/off).")

    def choice(self, key: str, choices: Sequence[str], default: str) -> str:
        value = (self._raw(key) or default).lower()
        if value not in choices:
            raise bad_input("BAD_SETTING", f"{key} must be one of: {', '.join(choices)}.")
        return value

    def items(self, key: str, default: Sequence[str] = ()) -> list[str]:
        """A comma-separated list; empty items are dropped."""
        raw = self._raw(key)
        if not raw:
            return list(default)
        return [part.strip() for part in raw.split(",") if part.strip()]

    def ports(self, key: str, default: Sequence[int] = ()) -> list[int]:
        """``80, 8080-8082`` -> [80, 8080, 8081, 8082]."""
        raw = self._raw(key)
        return parse_ports(raw, key) if raw else list(default)

    def path(self, key: str, *, must_exist: bool = False) -> Path | None:
        value = local_path(self._raw(key) or None)
        if value is not None and must_exist and not value.exists():
            raise bad_input("FILE_NOT_FOUND", f"{key} points to a path that does not exist.")
        return value


def parse_ports(raw: str, name: str = "ports") -> list[int]:
    ports: list[int] = []
    for part in (p.strip() for p in raw.split(",")):
        if not part:
            continue
        match = re.fullmatch(r"(\d+)(?:\s*-\s*(\d+))?", part)
        if not match:
            raise bad_input("BAD_SETTING", f"{name}: cannot read {part!r} as a port or range.")
        low = int(match.group(1))
        high = int(match.group(2) or low)
        if not 0 < low <= high < 65536 or high - low > 1000:
            raise bad_input(
                "BAD_SETTING", f"{name}: {part} is not a port range from 1 to 65535 (max 1000)."
            )
        ports += [p for p in range(low, high + 1) if p not in ports]
    return ports


def need(module: str) -> Any:
    """Import a dependency, never this script (a script named like its module would import
    itself, because Python puts the script's folder first on sys.path)."""
    saved = sys.path[:]
    sys.path[:] = [p for p in sys.path if Path(p or ".").resolve() != SCRIPT_DIR]
    try:
        return importlib.import_module(module)
    except ModuleNotFoundError as exc:
        what = exc.name or module
        raise UtilError(
            "DRIVER_MISSING",
            EXIT_DRIVER,
            f"The {what} package is not installed.",
            f"Run with `uv run {SCRIPT_NAME}.py`, `run.sh` or `run.cmd`, not plain python.",
        ) from None
    except ImportError as exc:  # a native library did not load
        first = (str(exc).splitlines() or [type(exc).__name__])[0]
        raise UtilError(
            "DRIVER_LOAD_FAILED",
            EXIT_DRIVER,
            f"{module} could not load: {first}",
            "On Windows install the Microsoft Visual C++ Redistributable (x64).",
        ) from None
    finally:
        sys.path[:] = saved


@dataclass
class Report:
    """What a utility found. ``say`` prints at once (scrubbed); ``result`` goes to --json."""

    json_mode: bool = False
    quiet: bool = False
    shape: str = "oneshot"
    result: dict[str, Any] = field(default_factory=dict)
    lines: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: UtilError | None = None
    secrets: list[str] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add_secret(self, value: str | None) -> None:
        if value and value not in self.secrets:
            self.secrets.append(value)

    def say(self, text: str = "") -> None:
        text = scrub(text, self.secrets)
        with self._lock:
            self.lines.append(text)
            if not self.json_mode and not self.quiet:
                print(text, flush=True)

    def warn(self, text: str) -> None:
        self.warnings.append(scrub(text, self.secrets))

    def event(self, kind: str, text: str, **fields: Any) -> None:
        """A server event: one human line, or one JSON line with --json."""
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            if self.json_mode:
                data = {"time": stamp, "event": kind, **fields}
                print(json.dumps(scrub_value(data, self.secrets), default=str), flush=True)
            elif not self.quiet:
                print(scrub(f"{stamp} {kind:<8} {text}", self.secrets), flush=True)


def build_info() -> dict[str, Any]:
    """What `kit fetch` stamped into pyproject.toml ([tool.kit.build]); empty when not fetched."""
    with contextlib.suppress(Exception):
        data = tomllib.loads((SCRIPT_DIR / "pyproject.toml").read_text(encoding="utf-8"))
        return dict(data["tool"]["kit"].get("build", {}))
    return {}


def _dependencies() -> list[str]:
    with contextlib.suppress(Exception):
        data = tomllib.loads((SCRIPT_DIR / "pyproject.toml").read_text(encoding="utf-8"))
        return [
            re.split(r"[\s\[<>=!~;]", dep, maxsplit=1)[0]
            for dep in data.get("project", {}).get("dependencies", [])
        ]
    return []


def self_test(report: Report, check: Callable[[Report], None] | None) -> None:
    """--self-test: every dependency is installed, every module the script needs imports,
    and the utility's own offline check passes. No settings, no network."""
    from importlib import metadata  # noqa: PLC0415 - only here

    report.say(f"python {sys.version.split()[0]} at {sys.executable}")
    for dist in _dependencies():
        try:
            report.say(f"{dist} {metadata.version(dist)}")
        except metadata.PackageNotFoundError:
            raise UtilError(
                "DRIVER_MISSING", EXIT_DRIVER, f"The {dist} package is not installed."
            ) from None
    source = Path(__file__).read_text(encoding="utf-8")
    for module in dict.fromkeys(re.findall(r"""need\(\s*["']([\w.]+)["']\s*\)""", source)):
        need(module)
        report.say(f"import {module}: ok")
    if check is not None:
        check(report)
    report.result["self_test"] = "ok"


def serve(report: Report, duration: float | None, stop: threading.Event | None = None) -> str:
    """Block until Ctrl-C, ``duration`` seconds or ``stop``. Returns why it stopped."""
    stop = stop or threading.Event()
    deadline = time.monotonic() + duration if duration else None
    try:
        while not stop.is_set():
            left = 0.5 if deadline is None else min(0.5, deadline - time.monotonic())
            if left <= 0:
                return "duration"
            stop.wait(left)
        return "stopped"
    except KeyboardInterrupt:
        return "interrupted"


@dataclass
class Ctx:
    env: Env
    args: argparse.Namespace
    report: Report
    environ: MutableMapping[str, str]
    stack: contextlib.ExitStack


def classify_error(exc: BaseException, rules: Sequence[Rule], secrets: Sequence[str]) -> UtilError:
    if isinstance(exc, UtilError):
        return exc
    text = scrub(f"{type(exc).__name__}: {exc}".strip(), secrets)
    first = text.splitlines()[0] if text else type(exc).__name__
    for pattern, code, exit_code, message, hint in rules:
        if re.search(pattern, text, re.IGNORECASE):
            return UtilError(code, exit_code, f"{message} ({first})", hint)
    return UtilError("UNEXPECTED", EXIT_FAILED, type(exc).__name__)


def print_json(report: Report, exit_code: int, duration_ms: int) -> None:
    error = report.error
    data = {
        "schema": REPORT_SCHEMA,
        "schema_version": REPORT_SCHEMA_VERSION,
        "tool": SCRIPT_NAME,
        "build": build_info(),
        "kind": "utility",
        "shape": report.shape,
        "ok": error is None,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "result": report.result,
        "warnings": report.warnings,
        "error": (
            {"code": error.code, "message": error.message, "hint": error.hint} if error else None
        ),
    }
    indent = None if report.shape == "server" else 2
    print(json.dumps(scrub_value(data, report.secrets), indent=indent, default=str))


def parse_command_line(parser: argparse.ArgumentParser, argv: list[str] | None) -> Any:
    """Let options sit between positionals ("hex -d 41"); REMAINDER needs the plain parser."""
    if any(action.nargs == argparse.REMAINDER for action in parser._actions):
        return parser.parse_args(argv)
    return parser.parse_intermixed_args(argv)


def utf8_streams() -> None:
    """Redirected output on Windows uses the ANSI code page, which cannot hold Vietnamese and
    most other text; switch stdout and stderr to UTF-8, which holds anything."""
    for stream in (sys.stdout, sys.stderr):
        encoding = (getattr(stream, "encoding", "") or "").lower().replace("-", "")
        if encoding != "utf8" and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")


def run(
    description: str,
    work: Callable[[Ctx], None],
    *,
    argv: Sequence[str] | None,
    environ: MutableMapping[str, str] | None,
    shape: str,
    add_arguments: Callable[[argparse.ArgumentParser], None] | None = None,
    self_check: Callable[[Report], None] | None = None,
    rules: Sequence[Rule] = (),
) -> int:
    """Parse flags, load .env, run ``work`` and print the report. Returns the exit code."""
    utf8_streams()
    parser = argparse.ArgumentParser(prog=f"{SCRIPT_NAME}.py", description=description)
    parser.add_argument("--json", action="store_true", help="print JSON on stdout")
    parser.add_argument("--quiet", action="store_true", help="print only the outcome")
    parser.add_argument("--env", type=Path, help="settings file (default: .env next to the script)")
    parser.add_argument(
        "--self-test", action="store_true", help="check the dependencies load (offline)"
    )
    parser.add_argument("--version", action="store_true", help="print the build and exit")
    if shape == "server":
        parser.add_argument(
            "--duration", type=float, metavar="SECONDS", help="stop after this many seconds"
        )
    if add_arguments:
        add_arguments(parser)
    try:
        args = parse_command_line(parser, argv)
    except SystemExit as exc:
        return int(exc.code or 0) and EXIT_INPUT
    if args.version:
        build = build_info()
        stamp = " ".join(f"{k}={v}" for k, v in build.items()) or "not fetched with kit"
        print(f"{SCRIPT_NAME} ({stamp})")
        return EXIT_OK
    merged: MutableMapping[str, str] = dict(os.environ if environ is None else environ)
    report = Report(json_mode=args.json, quiet=args.quiet, shape=shape)
    env = Env(merged, report.secrets)
    stack = contextlib.ExitStack()
    started = time.monotonic()
    try:
        if args.self_test:
            self_test(report, self_check)
        else:
            load_env(args.env or DEFAULT_ENV, merged, required=args.env is not None)
            work(Ctx(env=env, args=args, report=report, environ=merged, stack=stack))
    except UtilError as exc:
        report.error = exc
    except KeyboardInterrupt:
        report.error = UtilError("INTERRUPTED", EXIT_INTERRUPTED, "Interrupted.")
    except Exception as exc:  # noqa: BLE001 - classified, never a traceback with secrets
        report.error = classify_error(exc, rules, report.secrets)
    finally:
        with contextlib.suppress(Exception, KeyboardInterrupt):
            stack.close()
    report.warnings = [scrub(w, report.secrets) for w in report.warnings]
    if report.error:
        report.error.message = scrub(report.error.message, report.secrets)
        report.error.hint = scrub(report.error.hint, report.secrets)
    exit_code = report.error.exit_code if report.error else EXIT_OK
    if args.json:
        print_json(report, exit_code, int((time.monotonic() - started) * 1000))
    elif args.quiet and report.error is None:
        print(f"ok: {SCRIPT_NAME}")
    for warning in report.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    if report.error:
        print(f"error: {report.error.code}: {report.error.message}", file=sys.stderr)
        if report.error.hint:
            print(f"hint: {report.error.hint}", file=sys.stderr)
    return exit_code


# --- kit util: end ---

import datetime as dt  # noqa: E402
import sqlite3  # noqa: E402
from decimal import Decimal  # noqa: E402

# --- database block (copied from tablechecksum): begin ---
ENGINES = {
    "oracle": "oracle",
    "postgresql": "postgres",
    "postgres": "postgres",
    "mysql": "mysql",
    "mariadb": "mysql",
    "mssql": "mssql",
    "sqlserver": "mssql",
    "sqlite": "sqlite",
}
DEFAULT_PORTS = {"oracle": 1521, "postgres": 5432, "mysql": 3306, "mssql": 1433}

RULES = (
    (
        r"ORA-01017|ORA-28000|password authentication failed|Access denied for user|"
        r"Login failed|Authentication failed",
        "LOGIN_FAILED",
        EXIT_REFUSED,
        "The database refused the login",
        "Check the URL user and the password.",
    ),
    (
        r"ORA-00942|ORA-04043|does not exist|no such table|Invalid object name|doesn't exist",
        "NO_TABLE",
        EXIT_INPUT,
        "A table does not exist, or this login cannot see it",
        "Check the name (schema.table) and the grants.",
    ),
    (
        r"DPY-6005|DPY-6000|connection refused|timed out|timeout expired|could not connect|"
        r"Can't connect|Unable to connect|Adaptive Server is unavailable|No route to host",
        "UNREACHABLE",
        EXIT_FAILED,
        "The database did not answer",
        "Check host, port and firewall (try portscan).",
    ),
)


@dataclass(frozen=True)
class Target:
    engine: str
    host: str
    port: int
    database: str
    user: str
    password: str | None
    path: Path | None = None


def parse_url(url: str, password: str | None) -> Target:
    parts = urlsplit(url)
    engine = ENGINES.get(parts.scheme.lower().split("+")[0])
    if engine is None:
        raise bad_input(
            "BAD_URL",
            f"Unsupported database URL scheme {parts.scheme!r}.",
            "Use oracle://, postgresql://, mysql://, mssql:// or sqlite:///.",
        )
    if engine == "sqlite":
        # As in SQLAlchemy: sqlite:///app.db is relative (to this folder), sqlite:////srv/app.db
        # and sqlite:///C:/data/app.db are absolute.
        raw = unquote(url.split("://", 1)[1]).removeprefix("/")
        path = Path(raw) if Path(raw).is_absolute() else local_path(raw)
        if not raw or path is None or not path.is_file():
            raise bad_input("FILE_NOT_FOUND", f"SQLite file {raw or '(none)'} does not exist.")
        return Target("sqlite", "", 0, "", "", None, path)
    if not parts.hostname:
        raise bad_input("BAD_URL", f"The {engine} URL has no host.")
    try:
        port = parts.port or DEFAULT_PORTS[engine]
    except ValueError:
        raise bad_input("BAD_URL", f"The {engine} URL has an invalid port.") from None
    return Target(
        engine=engine,
        host=parts.hostname,
        port=port,
        database=unquote(parts.path.lstrip("/")),
        user=unquote(parts.username or ""),
        password=password if password is not None else unquote(parts.password or "") or None,
    )


def connect(target: Target, timeout: float) -> Any:
    if target.engine == "sqlite":
        assert target.path is not None
        # Unlike the read-only tools this block came from, a loader writes.
        return sqlite3.connect(str(target.path), timeout=timeout)
    if target.engine == "oracle":
        oracledb = need("oracledb")
        dsn = f"{target.host}:{target.port}/{target.database}"
        return oracledb.connect(
            user=target.user, password=target.password, dsn=dsn, tcp_connect_timeout=timeout
        )
    if target.engine == "postgres":
        psycopg = need("psycopg")
        return psycopg.connect(
            host=target.host,
            port=target.port,
            dbname=target.database or None,
            user=target.user or None,
            password=target.password,
            connect_timeout=max(1, int(timeout)),
        )
    if target.engine == "mysql":
        pymysql = need("pymysql")
        return pymysql.connect(
            host=target.host,
            port=target.port,
            user=target.user,
            password=target.password or "",
            database=target.database or None,
            connect_timeout=timeout,
        )
    pymssql = need("pymssql")
    return pymssql.connect(
        server=target.host,
        port=str(target.port),
        user=target.user,
        password=target.password or "",
        database=target.database or "",
        login_timeout=max(1, int(timeout)),
    )


def quote_ident(engine: str, name: str) -> str:
    if engine == "mysql":
        return "`" + name.replace("`", "``") + "`"
    if engine == "mssql":
        return "[" + name.replace("]", "]]") + "]"
    return '"' + name.replace('"', '""') + '"'


def bind(engine: str, sql: str) -> str:
    """Turn ? placeholders into the driver's style (no ? or % may appear in literals)."""
    if engine == "sqlite":
        return sql
    if engine == "oracle":
        parts = sql.split("?")
        return "".join(p + (f":{i}" if i < len(parts) else "") for i, p in enumerate(parts, 1))
    return sql.replace("%", "%%").replace("?", "%s")


def fetch(con: Any, engine: str, sql: str, params: Sequence[Any] = ()) -> list[tuple]:
    cursor = con.cursor()
    try:
        if params:
            cursor.execute(bind(engine, sql), tuple(params))
        else:
            cursor.execute(sql)
        return [tuple(row) for row in cursor.fetchall()]
    finally:
        cursor.close()


def open_database(ctx: Ctx, url: str, password: str | None, timeout: float) -> tuple[Any, str]:
    target = parse_url(url, password)
    ctx.report.add_secret(target.password)
    con = connect(target, timeout)
    ctx.stack.callback(con.close)
    return con, target.engine


# --- database block: end ---


FORMATS = ("csv", "parquet", "jsonl")
EXAMPLES = (
    ("uv run loadtable.py customers.csv --table stg.customers --dry-run", "check, write nothing"),
    ("uv run loadtable.py customers.csv --table stg.customers --create", "create if missing"),
    ("uv run loadtable.py orders.parquet --table orders --truncate --map order_no=order_id",
     "empty first, rename a column"),
)  # fmt: skip
ERRORS = (
    ("MISSING_SETTING", 2, "LOADTABLE_URL is not set.", "Edit .env."),
    ("BAD_INPUT", 2, "The file cannot be read, or a --map or table name cannot be read.",
     "Check the path, --format and --delimiter."),
    ("NO_TABLE", 2, "The table does not exist.", "Add --create, or check the name and grants."),
    ("COLUMNS", 2, "File columns have no match in the table.",
     "Add --map file_col=table_col, or --skip-extra to leave them out."),
    ("LOAD_FAILED", 1, "The database refused a batch; nothing was kept.",
     "The message names the batch's first line; fix the value or the column type."),
    ("LOGIN_FAILED", 3, "The database refused the login.", "Check the user and the password."),
    ("UNREACHABLE", 1, "The database did not answer.", "Check host, port and firewall."),
)  # fmt: skip
_PART = r'("[^"]+"|[A-Za-z_][\w$#]*)'
TYPED_NAME = re.compile(rf"^{_PART}(\.{_PART})?$")
# DuckDB type -> column type per engine; {n} is the longest text, {p},{s} a decimal's size.
TYPE_MAP = {
    "BOOLEAN": {"oracle": "NUMBER(1)", "postgres": "boolean", "mysql": "tinyint(1)",
                "mssql": "bit", "sqlite": "INTEGER"},
    "INTEGER": {"oracle": "NUMBER(19)", "postgres": "bigint", "mysql": "bigint",
                "mssql": "bigint", "sqlite": "INTEGER"},
    "DOUBLE": {"oracle": "BINARY_DOUBLE", "postgres": "double precision", "mysql": "double",
               "mssql": "float", "sqlite": "REAL"},
    "DECIMAL": {"oracle": "NUMBER({p},{s})", "postgres": "numeric({p},{s})",
                "mysql": "decimal({p},{s})", "mssql": "decimal({p},{s})", "sqlite": "NUMERIC"},
    "DATE": {"oracle": "DATE", "postgres": "date", "mysql": "date", "mssql": "date",
             "sqlite": "TEXT"},
    "TIMESTAMP": {"oracle": "TIMESTAMP", "postgres": "timestamp", "mysql": "datetime(6)",
                  "mssql": "datetime2", "sqlite": "TEXT"},
    "TEXT": {"oracle": "VARCHAR2({n} CHAR)", "postgres": "text", "mysql": "varchar({n})",
             "mssql": "nvarchar({n})", "sqlite": "TEXT"},
    "LONGTEXT": {"oracle": "CLOB", "postgres": "text", "mysql": "longtext",
                 "mssql": "nvarchar(max)", "sqlite": "TEXT"},
}  # fmt: skip
LONG_TEXT = {"oracle": 4000, "mysql": 16000, "mssql": 4000}


@dataclass
class FileColumn:
    name: str
    duck_type: str
    longest: int = 0


def typed_name(engine: str, name: str) -> str:
    """A name the person typed: plain parts left to the database, quoted parts re-quoted."""
    if not TYPED_NAME.match(name):
        raise bad_input("BAD_INPUT", f"Cannot read table name {name!r}.",
                        'Use table, schema.table, or "Mixed Case" in quotes.')  # fmt: skip
    parts = re.findall(_PART, name)
    return ".".join(quote_ident(engine, p[1:-1]) if p.startswith('"') else p for p in parts)


def kind_of(path: Path, fmt: str | None) -> str:
    if fmt:
        return fmt
    suffix = path.suffix.lower()
    if suffix in (".parquet", ".pq"):
        return "parquet"
    if suffix in (".jsonl", ".ndjson", ".json"):
        return "jsonl"
    return "csv"


def open_file(duck: Any, path: Path, kind: str, delimiter: str | None) -> Any:
    if not path.is_file():
        raise bad_input("BAD_INPUT", f"{path} does not exist or is not a file.")
    try:
        if kind == "parquet":
            return duck.read_parquet(str(path))
        if kind == "jsonl":
            return duck.read_json(str(path), format="newline_delimited")
        options = {"delimiter": delimiter} if delimiter else {}
        return duck.read_csv(str(path), header=True, **options)
    except Exception as exc:  # boundary: DuckDB's errors become one clear message
        first = (str(exc).strip().splitlines() or [type(exc).__name__])[0]
        raise bad_input("BAD_INPUT", f"Cannot read {path.name} as {kind}: {first[:200]}") from None


def general_type(duck_type: str) -> str:
    upper = duck_type.upper()
    if upper == "BOOLEAN":
        return "BOOLEAN"
    if upper.startswith("DECIMAL"):
        return "DECIMAL"
    if upper in ("TINYINT", "SMALLINT", "INTEGER", "BIGINT", "HUGEINT", "UTINYINT",
                 "USMALLINT", "UINTEGER", "UBIGINT"):  # fmt: skip
        return "INTEGER"
    if upper in ("FLOAT", "DOUBLE", "REAL"):
        return "DOUBLE"
    if upper == "DATE":
        return "DATE"
    if upper.startswith("TIMESTAMP"):
        return "TIMESTAMP"
    return "TEXT"


def describe(duck: Any, relation: Any) -> list[FileColumn]:
    columns = [FileColumn(str(n), str(t)) for n, t in zip(relation.columns, relation.types,
                                                         strict=True)]  # fmt: skip
    texts = [c for c in columns if general_type(c.duck_type) == "TEXT"]
    if texts:
        sql = ", ".join(f'max(length(CAST("{c.name.replace(chr(34), chr(34) * 2)}" AS VARCHAR)))'
                        for c in texts)  # fmt: skip
        longest = duck.execute(f"SELECT {sql} FROM src").fetchall()[0]
        for column, size in zip(texts, longest, strict=True):
            column.longest = int(size or 0)
    return columns


def column_type(engine: str, column: FileColumn) -> str:
    kind = general_type(column.duck_type)
    if kind == "TEXT" and column.longest > LONG_TEXT.get(engine, 10**9):
        kind = "LONGTEXT"
    template = TYPE_MAP[kind][engine]
    match = re.search(r"\((\d+),\s*(\d+)\)", column.duck_type)
    p, s = (match.group(1), match.group(2)) if match else ("38", "10")
    # Room to grow: test data rarely holds the longest value a column will see.
    n = max(50, min(LONG_TEXT.get(engine, 4000), column.longest * 2))
    return template.format(p=p, s=s, n=n)


def create_sql(engine: str, table: str, columns: list[FileColumn], names: list[str]) -> str:
    parts = [f"  {quote_ident(engine, name)} {column_type(engine, column)}"
             for column, name in zip(columns, names, strict=True)]  # fmt: skip
    return f"CREATE TABLE {table} (\n" + ",\n".join(parts) + "\n)"


def table_columns(con: Any, engine: str, table: str) -> list[str] | None:
    """The table's column names, or None when it does not exist."""
    cursor = con.cursor()
    try:
        cursor.execute(f"SELECT * FROM {table} WHERE 1 = 0")
        return [str(d[0]) for d in cursor.description or []]
    except Exception:  # boundary: any refusal here means the table is not usable as named
        with contextlib.suppress(Exception):
            con.rollback()  # PostgreSQL refuses further statements until a rollback
        return None
    finally:
        cursor.close()


def parse_map(items: list[str]) -> dict[str, str]:
    mapping = {}
    for item in items:
        source, sep, target = item.partition("=")
        if not sep or not source.strip() or not target.strip():
            raise bad_input("BAD_INPUT", f"--map needs file_col=table_col, not {item!r}.")
        mapping[source.strip().lower()] = target.strip()
    return mapping


def match_columns(
    file_cols: list[FileColumn],
    table_cols: list[str] | None,
    mapping: dict[str, str],
    skip_extra: bool,
) -> tuple[list[int], list[str]]:
    """Indexes of the file columns to load, and the table column each goes to."""
    wanted = [mapping.get(c.name.lower(), c.name) for c in file_cols]
    if table_cols is None:
        return list(range(len(file_cols))), wanted
    by_lower = {name.lower(): name for name in table_cols}
    keep, names, extra = [], [], []
    for index, name in enumerate(wanted):
        found = by_lower.get(name.lower())
        if found is None:
            extra.append(file_cols[index].name)
            continue
        keep.append(index)
        names.append(found)
    if extra and not skip_extra:
        raise bad_input("COLUMNS", f"No table column for: {', '.join(extra[:10])}.",
                        "Add --map file_col=table_col, or --skip-extra.")  # fmt: skip
    if not keep:
        raise bad_input("COLUMNS", "No file column matches a table column.")
    return keep, names


def adapt(engine: str, value: Any) -> Any:
    if engine == "sqlite":
        if isinstance(value, (dt.date, dt.datetime)):
            return value.isoformat(sep=" ") if isinstance(value, dt.datetime) else value.isoformat()
        if isinstance(value, Decimal):
            return str(value)
    if engine == "oracle" and isinstance(value, bool):
        return int(value)
    return value


def load(con: Any, engine: str, table: str, names: list[str], source: Any, keep: list[int],
         batch: int, report: Report) -> int:  # fmt: skip
    placeholders = ", ".join("?" for _ in names)
    columns = ", ".join(quote_ident(engine, n) for n in names)
    sql = bind(engine, f"INSERT INTO {table} ({columns}) VALUES ({placeholders})")
    cursor = con.cursor()
    loaded = 0
    started = time.monotonic()
    try:
        while True:
            chunk = source.fetchmany(batch)
            if not chunk:
                break
            rows = [tuple(adapt(engine, row[i]) for i in keep) for row in chunk]
            try:
                cursor.executemany(sql, rows)
            except Exception as exc:  # boundary: the driver's refusal, reported by line
                first = (str(exc).strip().splitlines() or [type(exc).__name__])[0]
                raise UtilError(
                    "LOAD_FAILED",
                    EXIT_FAILED,
                    f"Rows {loaded + 1:,}-{loaded + len(rows):,} were refused: {first[:200]}",
                    "Nothing was kept. Fix the value or the column type.",
                ) from None
            loaded += len(rows)
            rate = loaded / max(time.monotonic() - started, 1e-6)
            report.say(f"  {loaded:,} rows ({rate:,.0f}/s)")
    finally:
        cursor.close()
    return loaded


def execute(con: Any, sql: str) -> None:
    cursor = con.cursor()
    try:
        cursor.execute(sql)
    finally:
        cursor.close()


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    if not args.file or not args.table:
        raise bad_input("BAD_INPUT", "Give the file and --table.",
                        "e.g. loadtable.py data.csv --table stg.data")  # fmt: skip
    env.require("LOADTABLE_URL")
    batch = env.integer("LOADTABLE_BATCH", 5000, low=1, high=1_000_000)
    duck = need("duckdb").connect()
    ctx.stack.callback(duck.close)
    path = Path(args.file).expanduser()
    relation = open_file(duck, path, kind_of(path, args.format), args.delimiter)
    relation.create_view("src")
    file_cols = describe(duck, relation)
    total = int(duck.execute("SELECT count(*) FROM src").fetchall()[0][0])
    con, engine = open_database(ctx, env.text("LOADTABLE_URL"), env.secret("LOADTABLE_PASSWORD"),
                                env.seconds("LOADTABLE_TIMEOUT", 15.0))  # fmt: skip
    table = typed_name(engine, args.table)
    existing = table_columns(con, engine, table)
    mapping = parse_map(args.map or [])
    keep, names = match_columns(file_cols, existing, mapping, args.skip_extra)
    ddl = create_sql(engine, table, [file_cols[i] for i in keep], names) if existing is None \
        else None  # fmt: skip
    report.result.update(
        {
            "engine": engine,
            "table": table,
            "file_rows": total,
            "columns": names,
            "create": ddl,
            "exists": existing is not None,
        }
    )
    report.say(f"{path.name}: {total:,} rows, {len(file_cols)} columns -> {engine} {table}")
    if existing is None:
        if not args.create and not args.dry_run:
            raise bad_input("NO_TABLE", f"{table} does not exist.",
                            "Add --create to make it from the file's types.")  # fmt: skip
        report.say(ddl)
    if args.dry_run:
        report.say("dry run: nothing written")
        report.result["loaded"] = 0
        return
    try:
        if ddl:
            execute(con, ddl)
        if args.truncate and existing is not None:
            execute(con, f"DELETE FROM {table}")  # in the transaction, unlike TRUNCATE
        loaded = load(con, engine, table, names, duck.execute("SELECT * FROM src"), keep, batch,
                      report)  # fmt: skip
        con.commit()
    except BaseException:
        with contextlib.suppress(Exception):
            con.rollback()
        raise
    report.result["loaded"] = loaded
    report.say(f"loaded {loaded:,} rows into {table}")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", nargs="?", help="CSV, Parquet or JSON lines file")
    parser.add_argument("--table", help="target table, such as stg.customers")
    parser.add_argument("--format", choices=FORMATS, help="file format (default from the name)")
    parser.add_argument("--delimiter", help="CSV delimiter (default detected)")
    parser.add_argument("--create", action="store_true", help="create the table if missing")
    parser.add_argument("--truncate", action="store_true", help="delete existing rows first")
    parser.add_argument(
        "--map",
        action="append",
        metavar="FILE_COL=TABLE_COL",
        help="load a file column into a differently named table column",
    )
    parser.add_argument("--skip-extra", action="store_true",
                        help="leave out file columns the table does not have")  # fmt: skip
    parser.add_argument("--dry-run", action="store_true", help="check and show, write nothing")


def check_offline(report: Report) -> None:
    for module in ("duckdb", "oracledb", "psycopg", "pymysql", "pymssql"):
        need(module)
    sample = [FileColumn("id", "BIGINT"), FileColumn("name", "VARCHAR", 12)]
    assert "NUMBER(19)" in create_sql("oracle", "t", sample, ["id", "name"])
    report.say("drivers and type mapping: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Load table: bulk load a CSV, Parquet or JSON lines file into a database table.",
        work,
        argv=argv,
        environ=environ,
        shape="check",
        add_arguments=add_arguments,
        self_check=check_offline,
        rules=RULES,
    )


if __name__ == "__main__":
    sys.exit(main())
