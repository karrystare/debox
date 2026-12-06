"""DDL dump.

Writes the DDL of a schema to files, one per object, so it can go into Git, be compared
between environments with a diff tool, or rebuild an empty copy: sequences, tables (with
constraints), indexes, views, routines (procedures, functions, packages), triggers and grants,
plus ``_all.sql`` with everything in a safe order. It uses each engine's own generator where
there is one (Oracle ``DBMS_METADATA``, MySQL ``SHOW CREATE``, PostgreSQL ``pg_get_*def``,
SQL Server ``sys.sql_modules``, SQLite ``sqlite_master``) and rebuilds ``CREATE TABLE`` from
the catalog where there is not (PostgreSQL, SQL Server). Read only.

Run it with::

    uv run ddldump.py --schema SALES --out ddl/prod
    uv run ddldump.py --schema app --types table,view --out ddl/uat --force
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

import shutil  # noqa: E402
import sqlite3  # noqa: E402
import tempfile  # noqa: E402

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
        return sqlite3.connect(f"{target.path.resolve().as_uri()}?mode=ro", uri=True)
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


EXAMPLES = (
    ("uv run ddldump.py --schema SALES --out ddl/prod", "everything in a schema"),
    ("uv run ddldump.py --types table,view --out ddl/uat --force", "only tables and views"),
    ("diff -r ddl/uat ddl/prod", "then compare two environments"),
)

ERRORS = (
    ("MISSING_SETTING", 2, "URL or output folder not set.", "Edit .env or use --out."),
    ("BAD_URL", 2, "The database URL cannot be read.", "e.g. postgresql://user@host:5432/db"),
    (
        "BAD_SETTING",
        2,
        "Unknown kind in --types.",
        "sequence,table,index,view,routine,trigger,grant",
    ),
    ("OUTPUT_EXISTS", 2, "The output folder already has files.", "Add --force to replace them."),
    ("NO_OBJECTS", 2, "Nothing found in the schema.", "Check the schema name and grants."),
    ("LOGIN_FAILED", 3, "The database refused the login.", "Check the user and the password."),
    ("UNREACHABLE", 1, "The database did not answer.", "Check host, port and firewall."),
    ("SOME_FAILED", 1, "Some objects could not be read.", "See the list; the rest were written."),
)

KINDS = ("sequence", "table", "index", "view", "routine", "trigger", "grant")
DEFAULT_SCHEMA = {"postgres": "public", "mssql": "dbo", "sqlite": "main"}
SAFE = re.compile(r"[^\w.$#-]+")


@dataclass
class Dump:
    items: list[dict[str, str]] = field(default_factory=list)
    failed: list[dict[str, str]] = field(default_factory=list)

    def add(self, kind: str, name: str, ddl: str) -> None:
        text = ddl.strip()
        self.items.append({"kind": kind, "name": name, "ddl": text if text.endswith(
            (";", "/")) else text + ";"})  # fmt: skip

    def grab(self, con: Any, kind: str, name: str, producer: Callable[[], str | None]) -> None:
        try:
            ddl = producer()
        except Exception as exc:  # boundary: one object's failure is listed, the rest go on
            with contextlib.suppress(Exception):
                con.rollback()  # PostgreSQL refuses further statements until a rollback
            first = (str(exc).strip().splitlines() or [type(exc).__name__])[0]
            self.failed.append({"kind": kind, "name": name, "error": first[:300]})
            return
        if ddl:
            self.add(kind, name, ddl)
        else:
            self.failed.append(
                {
                    "kind": kind,
                    "name": name,
                    "error": "no DDL returned (encrypted, or no rights to see it)",
                }
            )


def text_of(value: Any) -> str:
    return value.read() if hasattr(value, "read") else str(value or "")


def one(con: Any, engine: str, sql: str, params: Sequence[Any] = (), column: int = 0) -> str:
    rows = fetch(con, engine, sql, params)
    return text_of(rows[0][column]) if rows else ""


# --- Oracle ---------------------------------------------------------------------------------
ORACLE_KINDS = {"SEQUENCE": "sequence", "TABLE": "table", "INDEX": "index", "VIEW": "view",
                "MATERIALIZED VIEW": "view", "PROCEDURE": "routine", "FUNCTION": "routine",
                "PACKAGE": "routine", "TYPE": "routine", "SYNONYM": "routine",
                "TRIGGER": "trigger"}  # fmt: skip
ORACLE_TRANSFORMS = (
    "BEGIN "
    "DBMS_METADATA.SET_TRANSFORM_PARAM(DBMS_METADATA.SESSION_TRANSFORM, 'SQLTERMINATOR', TRUE); "
    "DBMS_METADATA.SET_TRANSFORM_PARAM(DBMS_METADATA.SESSION_TRANSFORM, 'SEGMENT_ATTRIBUTES', "
    "FALSE); "
    "DBMS_METADATA.SET_TRANSFORM_PARAM(DBMS_METADATA.SESSION_TRANSFORM, 'PRETTY', TRUE); END;"
)


def dump_oracle(con: Any, schema: str, dump: Dump) -> None:
    cursor = con.cursor()
    try:
        cursor.execute(ORACLE_TRANSFORMS)  # a PL/SQL block: no rows to fetch
    finally:
        cursor.close()
    types = ", ".join(f"'{t}'" for t in ORACLE_KINDS)
    rows = fetch(con, "oracle", "SELECT object_type, object_name FROM all_objects "
                 f"WHERE owner = ? AND object_type IN ({types}) AND generated = 'N' "
                 "AND object_name NOT LIKE 'BIN$%' AND NOT (object_type = 'INDEX' AND "
                 "object_name IN (SELECT index_name FROM all_constraints WHERE owner = ? "
                 "AND index_name IS NOT NULL)) ORDER BY object_type, object_name",
                 [schema, schema])  # fmt: skip
    for kind, name in rows:
        meta = str(kind).replace(" ", "_")
        dump.grab(
            con,
            ORACLE_KINDS[str(kind)],
            str(name),
            lambda m=meta, n=name: one(
                con, "oracle", "SELECT DBMS_METADATA.GET_DDL(?, ?, ?) FROM dual", [m, n, schema]
            ),
        )
        if kind in ("TABLE", "VIEW"):
            try:
                ddl = one(con, "oracle", "SELECT DBMS_METADATA.GET_DEPENDENT_DDL('OBJECT_GRANT', "
                          "?, ?) FROM dual", [name, schema])  # fmt: skip
            except Exception as exc:  # ORA-31608: the object simply has no grants
                if "ORA-31608" not in str(exc):
                    dump.failed.append({"kind": "grant", "name": str(name),
                                        "error": str(exc).splitlines()[0][:300]})  # fmt: skip
                continue
            dump.add("grant", str(name), ddl)


# --- MySQL ----------------------------------------------------------------------------------
def dump_mysql(con: Any, schema: str, dump: Dump) -> None:
    q = lambda name: f"{quote_ident('mysql', schema)}.{quote_ident('mysql', name)}"  # noqa: E731
    for name, kind in fetch(con, "mysql", "SELECT table_name, table_type FROM "
                            "information_schema.tables WHERE table_schema = ? ORDER BY 1",
                            [schema]):  # fmt: skip
        word = "VIEW" if kind == "VIEW" else "TABLE"
        dump.grab(con, word.lower(), str(name), lambda w=word, n=name: one(
            con, "mysql", f"SHOW CREATE {w} {q(n)}", column=1))  # fmt: skip
    for name, kind in fetch(con, "mysql", "SELECT routine_name, routine_type FROM "
                            "information_schema.routines WHERE routine_schema = ? ORDER BY 1",
                            [schema]):  # fmt: skip
        dump.grab(con, "routine", str(name), lambda k=kind, n=name: one(
            con, "mysql", f"SHOW CREATE {k} {q(n)}", column=2))  # fmt: skip
    for (name,) in fetch(con, "mysql", "SELECT trigger_name FROM information_schema.triggers "
                         "WHERE trigger_schema = ? ORDER BY 1", [schema]):  # fmt: skip
        dump.grab(con, "trigger", str(name), lambda n=name: one(
            con, "mysql", f"SHOW CREATE TRIGGER {q(n)}", column=2))  # fmt: skip


# --- PostgreSQL -----------------------------------------------------------------------------
PG_COLUMNS = (
    "SELECT c.relname, a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull, "
    "pg_get_expr(d.adbin, d.adrelid), a.attidentity FROM pg_attribute a "
    "JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace "
    "LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum "
    "WHERE n.nspname = ? AND c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped "
    "ORDER BY c.relname, a.attnum"
)
PG_CONSTRAINTS = (
    "SELECT c.relname, con.conname, pg_get_constraintdef(con.oid) FROM pg_constraint con "
    "JOIN pg_class c ON c.oid = con.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace "
    "WHERE n.nspname = ? AND con.contype IN ('p', 'u', 'c', 'f', 'x') "
    "ORDER BY c.relname, con.contype = 'f', con.conname"
)


def pg_table(schema: str, table: str, columns: list[tuple], constraints: list[tuple]) -> str:
    q = f"{quote_ident('postgres', schema)}.{quote_ident('postgres', table)}"
    lines = []
    for _, name, kind, not_null, default, identity in columns:
        line = f"    {quote_ident('postgres', name)} {kind}"
        if identity in ("a", "d"):
            line += " GENERATED " + ("ALWAYS" if identity == "a" else "BY DEFAULT") + \
                " AS IDENTITY"  # fmt: skip
        elif default is not None:
            line += f" DEFAULT {default}"
        lines.append(line + (" NOT NULL" if not_null else ""))
    ddl = f"CREATE TABLE {q} (\n" + ",\n".join(lines) + "\n);"
    for _, name, definition in constraints:
        ddl += f"\nALTER TABLE {q} ADD CONSTRAINT {quote_ident('postgres', name)} {definition};"
    return ddl


def dump_postgres(con: Any, schema: str, dump: Dump) -> None:
    e, s = "postgres", [schema]
    qn = lambda name: f"{quote_ident(e, schema)}.{quote_ident(e, name)}"  # noqa: E731
    for name, start, step, low, high, cycle in fetch(
        con,
        e,
        (
            "SELECT c.relname, s.seqstart, s.seqincrement, s.seqmin, s.seqmax, s.seqcycle "
            "FROM pg_sequence s JOIN pg_class c ON c.oid = s.seqrelid JOIN pg_namespace n "
            "ON n.oid = c.relnamespace WHERE n.nspname = ? AND NOT EXISTS (SELECT 1 FROM "
            "pg_depend d WHERE d.objid = c.oid AND d.deptype IN ('a', 'i')) ORDER BY 1"
        ),
        s,
    ):
        dump.add("sequence", str(name), f"CREATE SEQUENCE {qn(name)} START WITH {start} "
                 f"INCREMENT BY {step} MINVALUE {low} MAXVALUE {high}"
                 + (" CYCLE" if cycle else ""))  # fmt: skip
    columns: dict[str, list[tuple]] = {}
    for row in fetch(con, e, PG_COLUMNS, s):
        columns.setdefault(str(row[0]), []).append(row)
    constraints: dict[str, list[tuple]] = {}
    for row in fetch(con, e, PG_CONSTRAINTS, s):
        constraints.setdefault(str(row[0]), []).append(row)
    for table, cols in columns.items():
        dump.add("table", table, pg_table(schema, table, cols, constraints.get(table, [])))
    for name, definition in fetch(con, e, (
            "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = ? AND indexname NOT "
            "IN (SELECT conname FROM pg_constraint con JOIN pg_namespace n ON n.oid = "
            "con.connamespace WHERE n.nspname = ?) ORDER BY 1"), [schema, schema]):  # fmt: skip
        dump.add("index", str(name), str(definition))
    for name, kind, definition in fetch(con, e, (
            "SELECT c.relname, c.relkind, pg_get_viewdef(c.oid, true) FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = ? "
            "AND c.relkind IN ('v', 'm') ORDER BY 1"), s):  # fmt: skip
        head = "CREATE MATERIALIZED VIEW" if kind == "m" else "CREATE OR REPLACE VIEW"
        dump.add("view", str(name), f"{head} {qn(name)} AS\n{str(definition).rstrip().rstrip(';')}")
    for name, definition in fetch(con, e, (
            "SELECT p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')', "
            "pg_get_functiondef(p.oid) FROM pg_proc p JOIN pg_namespace n ON n.oid = "
            "p.pronamespace WHERE n.nspname = ? AND p.prokind IN ('f', 'p') AND NOT EXISTS "
            "(SELECT 1 FROM pg_depend d WHERE d.objid = p.oid AND d.deptype = 'e') ORDER BY 1"),
            s):  # fmt: skip
        dump.add("routine", str(name), str(definition))
    for name, definition in fetch(con, e, (
            "SELECT t.tgname, pg_get_triggerdef(t.oid, true) FROM pg_trigger t JOIN pg_class c "
            "ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = ? AND NOT t.tgisinternal ORDER BY 1"), s):  # fmt: skip
        dump.add("trigger", str(name), str(definition))
    grants: dict[str, list[str]] = {}
    for table, grantee, privilege in fetch(con, e, (
            "SELECT table_name, grantee, privilege_type FROM information_schema.table_privileges "
            "WHERE table_schema = ? AND grantee <> grantor ORDER BY 1, 2, 3"), s):  # fmt: skip
        grants.setdefault(str(table), []).append(
            f"GRANT {privilege} ON {qn(table)} TO {quote_ident(e, str(grantee))};"
        )
    for table, lines in grants.items():
        dump.add("grant", table, "\n".join(lines))


# --- SQL Server -----------------------------------------------------------------------------
MSSQL_COLUMNS = (
    "SELECT c.TABLE_NAME, c.COLUMN_NAME, c.DATA_TYPE, c.CHARACTER_MAXIMUM_LENGTH, "
    "c.NUMERIC_PRECISION, c.NUMERIC_SCALE, c.IS_NULLABLE, c.COLUMN_DEFAULT, "
    "COLUMNPROPERTY(OBJECT_ID(QUOTENAME(c.TABLE_SCHEMA) + '.' + QUOTENAME(c.TABLE_NAME)), "
    "c.COLUMN_NAME, 'IsIdentity') FROM INFORMATION_SCHEMA.COLUMNS c "
    "JOIN INFORMATION_SCHEMA.TABLES t ON t.TABLE_SCHEMA = c.TABLE_SCHEMA "
    "AND t.TABLE_NAME = c.TABLE_NAME AND t.TABLE_TYPE = 'BASE TABLE' "
    "WHERE c.TABLE_SCHEMA = ? ORDER BY c.TABLE_NAME, c.ORDINAL_POSITION"
)
MSSQL_KEYS = (
    "SELECT tc.TABLE_NAME, tc.CONSTRAINT_NAME, tc.CONSTRAINT_TYPE, k.COLUMN_NAME "
    "FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS tc JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE k "
    "ON k.CONSTRAINT_NAME = tc.CONSTRAINT_NAME AND k.TABLE_SCHEMA = tc.TABLE_SCHEMA "
    "WHERE tc.TABLE_SCHEMA = ? AND tc.CONSTRAINT_TYPE IN ('PRIMARY KEY', 'UNIQUE') "
    "ORDER BY tc.TABLE_NAME, tc.CONSTRAINT_NAME, k.ORDINAL_POSITION"
)
MSSQL_MODULE_KINDS = {"V": "view", "P": "routine", "FN": "routine", "IF": "routine",
                      "TF": "routine", "TR": "trigger"}  # fmt: skip


def mssql_type(kind: str, length: Any, precision: Any, scale: Any) -> str:
    kind = str(kind).lower()
    if kind in ("varchar", "nvarchar", "varbinary", "char", "nchar", "binary"):
        return f"{kind}({'max' if length == -1 else length})"
    if kind in ("decimal", "numeric"):
        return f"{kind}({precision},{scale})"
    return kind


def dump_mssql(con: Any, schema: str, dump: Dump) -> None:
    e, s = "mssql", [schema]
    qn = lambda name: f"{quote_ident(e, schema)}.{quote_ident(e, name)}"  # noqa: E731
    for name, kind, start, step in fetch(con, e, (
            "SELECT name, TYPE_NAME(system_type_id), CAST(start_value AS VARCHAR(40)), "
            "CAST(increment AS VARCHAR(40)) FROM sys.sequences "
            "WHERE SCHEMA_NAME(schema_id) = ? ORDER BY name"), s):  # fmt: skip
        dump.add(
            "sequence",
            str(name),
            f"CREATE SEQUENCE {qn(name)} AS {kind} START WITH {start} INCREMENT BY {step}",
        )
    tables: dict[str, list[str]] = {}
    for table, col, kind, length, precision, scale, nullable, default, identity in fetch(
            con, e, MSSQL_COLUMNS, s):  # fmt: skip
        line = f"    {quote_ident(e, str(col))} {mssql_type(kind, length, precision, scale)}"
        if identity == 1:
            line += " IDENTITY(1,1)"
        if default is not None:
            line += f" DEFAULT {default}"
        tables.setdefault(str(table), []).append(line + ("" if nullable == "YES" else " NOT NULL"))
    keys: dict[tuple[str, str, str], list[str]] = {}
    for table, name, kind, col in fetch(con, e, MSSQL_KEYS, s):
        keys.setdefault((str(table), str(name), str(kind)), []).append(quote_ident(e, str(col)))
    for table, lines in tables.items():
        ddl = f"CREATE TABLE {qn(table)} (\n" + ",\n".join(lines) + "\n);"
        for (t, name, kind), cols in keys.items():
            if t == table:
                ddl += (f"\nALTER TABLE {qn(table)} ADD CONSTRAINT {quote_ident(e, name)} "
                        f"{kind} ({', '.join(cols)});")  # fmt: skip
        dump.add("table", table, ddl)
    for name, kind, definition in fetch(
        con,
        e,
        (
            "SELECT o.name, RTRIM(o.type), m.definition FROM sys.sql_modules m JOIN sys.objects o "
            "ON o.object_id = m.object_id WHERE SCHEMA_NAME(o.schema_id) = ? ORDER BY o.name"
        ),
        s,
    ):
        target = MSSQL_MODULE_KINDS.get(str(kind), "routine")
        if definition is None:
            dump.failed.append(
                {
                    "kind": target,
                    "name": str(name),
                    "error": "no DDL returned (encrypted, or no rights to see it)",
                }
            )
        else:
            dump.add(target, str(name), str(definition).strip() + "\nGO")
    grants: dict[str, list[str]] = {}
    for obj, state, permission, grantee in fetch(con, e, (
            "SELECT o.name, p.state_desc, p.permission_name, u.name "
            "FROM sys.database_permissions p "
            "JOIN sys.objects o ON o.object_id = p.major_id JOIN sys.database_principals u "
            "ON u.principal_id = p.grantee_principal_id WHERE p.class = 1 "
            "AND SCHEMA_NAME(o.schema_id) = ? ORDER BY 1, 4, 3"), s):  # fmt: skip
        verb = "GRANT" if str(state).startswith("GRANT") else str(state)
        grants.setdefault(str(obj), []).append(
            f"{verb} {permission} ON {qn(obj)} TO {quote_ident(e, str(grantee))};"
        )
    for obj, lines in grants.items():
        dump.add("grant", obj, "\n".join(lines))


# --- SQLite ---------------------------------------------------------------------------------
def dump_sqlite(con: Any, schema: str, dump: Dump) -> None:
    for kind, name, sql in fetch(con, "sqlite", "SELECT type, name, sql FROM sqlite_master "
                                 "WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' "
                                 "ORDER BY name"):  # fmt: skip
        dump.add(str(kind), str(name), str(sql))


DUMPERS: dict[str, Callable[[Any, str, Dump], None]] = {
    "oracle": dump_oracle, "mysql": dump_mysql, "postgres": dump_postgres,
    "mssql": dump_mssql, "sqlite": dump_sqlite,
}  # fmt: skip


def file_name(name: str) -> str:
    return (SAFE.sub("_", name).strip("._") or "_unnamed")[:120] + ".sql"


def write_dump(out: Path, schema: str, items: list[dict[str, str]]) -> list[str]:
    """Write into a staging folder beside out, then move it into place."""
    out.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(dir=out.parent, prefix=f".{out.name}-"))
    try:
        base = staging / file_name(schema)[:-4]
        written, taken = [], set()
        for item in items:
            name = file_name(item["name"])
            while (item["kind"], name) in taken:
                name = name[:-4] + "~.sql"
            taken.add((item["kind"], name))
            path = base / item["kind"] / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(item["ddl"] + "\n", encoding="utf-8", newline="\n")
            written.append(path.relative_to(staging).as_posix())
        ordered = sorted(items, key=lambda i: KINDS.index(i["kind"]))
        base.mkdir(parents=True, exist_ok=True)
        (base / "_all.sql").write_text("\n\n".join(i["ddl"] for i in ordered) + "\n",
                                       encoding="utf-8", newline="\n")  # fmt: skip
        if out.exists():
            shutil.rmtree(out)
        os.replace(staging, out)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    return written


def schema_name(engine: str, given: str | None, con: Any) -> str:
    if given:
        return given.upper() if engine == "oracle" else given
    if engine == "oracle":
        return str(fetch(con, engine, "SELECT user FROM dual")[0][0])
    if engine == "mysql":
        return str(fetch(con, engine, "SELECT database()")[0][0] or "")
    return DEFAULT_SCHEMA[engine]


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    env.require("DDLDUMP_URL")
    out_name = args.out or env.text("DDLDUMP_OUT")
    if not out_name:
        raise bad_input("MISSING_SETTING", "Name the output folder (--out).", "Edit .env.")
    out = Path(out_name).expanduser()
    wanted = [k.strip().lower() for k in (args.types or env.text("DDLDUMP_TYPES")).split(",")
              if k.strip()] or list(KINDS)  # fmt: skip
    unknown = [k for k in wanted if k not in KINDS]
    if unknown:
        raise bad_input("BAD_SETTING", f"Unknown kinds: {', '.join(unknown)}.",
                        f"Use: {', '.join(KINDS)}.")  # fmt: skip
    if out.exists() and any(out.iterdir()) and not args.force:
        raise bad_input("OUTPUT_EXISTS", f"{out} already has files.", "Add --force to replace it.")
    con, engine = open_database(ctx, env.text("DDLDUMP_URL"), env.secret("DDLDUMP_PASSWORD"),
                                env.seconds("DDLDUMP_TIMEOUT", 30.0))  # fmt: skip
    schema = schema_name(engine, args.schema or env.text("DDLDUMP_SCHEMA") or None, con)
    dump = Dump()
    DUMPERS[engine](con, schema, dump)
    items = [i for i in dump.items if i["kind"] in wanted]
    failed = [f for f in dump.failed if f["kind"] in wanted]
    if not items and not failed:
        raise bad_input("NO_OBJECTS", f"No objects in {schema}.",
                        "Check the schema name and that this login can see it.")  # fmt: skip
    files = write_dump(out, schema, items)
    counts = {k: sum(1 for i in items if i["kind"] == k) for k in KINDS if k in wanted}
    report.say(f"{engine} {schema} -> {out}: " + ", ".join(f"{n} {k}" for k, n in counts.items()))
    for item in failed:
        report.warn(f"{item['kind']} {item['name']}: {item['error']}")
    report.result.update({"engine": engine, "schema": schema, "out": str(out), "counts": counts,
                          "files": files, "failed": failed})  # fmt: skip
    if failed:
        raise UtilError("SOME_FAILED", EXIT_FAILED, f"{len(failed)} objects could not be read.",
                        "See the warnings; the other files were written.")  # fmt: skip


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--schema", help="schema to dump (default: the login's)")
    parser.add_argument("--out", help="output folder (DDLDUMP_OUT)")
    parser.add_argument("--types", help="kinds to dump, comma-separated (default all)")
    parser.add_argument("--force", action="store_true", help="replace an existing folder")


def check_offline(report: Report) -> None:
    for module in ("oracledb", "psycopg", "pymysql", "pymssql"):
        need(module)
    assert file_name("../a b/c") == "a_b_c.sql"
    report.say("drivers: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "DDL dump: a schema's DDL to files, one per object.",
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
