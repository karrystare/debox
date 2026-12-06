"""Schema diff.

Compares the tables and columns of a schema on two databases (or two schemas on one): tables
or columns missing on either side, type differences and nullability differences. Between the
same engine it compares type names exactly; between different engines (Oracle to PostgreSQL,
SQL Server to MySQL) it compares type families (text, integer, decimal, float, date, datetime,
boolean, binary) with lengths, precision and scale, so ``VARCHAR2(50)`` and
``character varying(50)`` match. Read only: catalog queries and nothing else.

Run it with::

    uv run schemadiff.py --schema SALES --target-schema sales
    uv run schemadiff.py --schema dbo --tables orders,lines --json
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

import sqlite3  # noqa: E402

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
    ("uv run schemadiff.py --schema SALES --target-schema sales", "Oracle schema vs PostgreSQL"),
    ("uv run schemadiff.py --schema dbo --tables orders,lines", "only some tables"),
    ("uv run schemadiff.py --schema app --ignore-nullability", "types and columns only"),
)

ERRORS = (
    ("MISSING_SETTING", 2, "Source or target not set.", "Edit .env."),
    ("BAD_URL", 2, "A database URL cannot be read.", "e.g. postgresql://user@host:5432/db"),
    ("NO_TABLES", 2, "The source schema has no tables.", "Check the schema name and grants."),
    ("LOGIN_FAILED", 3, "The database refused the login.", "Check the user and the password."),
    ("UNREACHABLE", 1, "The database did not answer.", "Check host, port and firewall."),
    ("DIFFERENT", 1, "The schemas differ.", "See the list."),
)

DEFAULT_SCHEMA = {"postgres": "public", "mssql": "dbo", "sqlite": "main"}
_INFO = (
    "SELECT c.table_name, c.column_name, c.data_type, c.character_maximum_length, "
    "c.numeric_precision, c.numeric_scale, c.is_nullable, c.ordinal_position "
    "FROM information_schema.columns c JOIN information_schema.tables t "
    "ON t.table_schema = c.table_schema AND t.table_name = c.table_name "
    "AND t.table_type = 'BASE TABLE' WHERE lower(c.table_schema) = lower(?)"
)
COLUMN_SQL = {
    "oracle": "SELECT c.table_name, c.column_name, c.data_type, c.char_length, "
    "c.data_precision, c.data_scale, c.nullable, c.column_id FROM all_tab_columns c "
    "JOIN all_tables t ON t.owner = c.owner AND t.table_name = c.table_name "
    "WHERE c.owner = ?",
    "postgres": _INFO,
    "mysql": _INFO,
    "mssql": _INFO,
    "sqlite": "SELECT m.name, p.name, p.type, NULL, NULL, NULL, "
    "CASE WHEN p.\"notnull\" = 1 OR p.pk > 0 THEN 'N' ELSE 'Y' END, p.cid "
    "FROM sqlite_master m JOIN pragma_table_info(m.name) p "
    "WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%'",
}
FAMILIES = (
    ("datetime", r"^(timestamp|datetime|datetime2|smalldatetime|datetimeoffset)\b"),
    ("text", r"char|text|clob|string|^long$|^enum|^set$|^uuid$|^uniqueidentifier$|^json"),
    ("integer", r"int|serial|^year$"),
    ("decimal", r"^(number|numeric|decimal|money|smallmoney|dec)$"),
    ("float", r"float|double|real"),
    ("date", r"^date$"),
    ("boolean", r"^(bool|boolean|bit)$"),
    ("binary", r"blob|bytea|raw|binary|image"),
)
_SIZE = re.compile(r"\((\d+)(?:\s*,\s*(\d+))?\)")


@dataclass(frozen=True)
class Column:
    name: str
    type: str
    length: int | None
    precision: int | None
    scale: int | None
    nullable: bool

    def describe(self) -> str:
        size = ""
        if self.length:
            size = f"({self.length})"
        elif self.precision is not None:
            size = f"({self.precision},{self.scale or 0})"
        return f"{self.type}{size} {'null' if self.nullable else 'not null'}"


def as_int(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def make_column(engine: str, row: tuple) -> Column:
    _, name, raw_type, length, precision, scale, nullable, _ = row
    text = str(raw_type or "").lower().strip()
    size = _SIZE.search(text)
    base = _SIZE.sub("", text).strip()
    if size and length is None and precision is None:
        if base in ("number", "numeric", "decimal", "dec"):
            precision, scale = int(size.group(1)), int(size.group(2) or 0)
        else:
            length = int(size.group(1))
    if "char" not in base and base not in ("binary", "varbinary", "raw"):
        length = None  # a size only means something for character and binary types
    if base in ("float", "double", "real", "double precision") or "int" in base:
        precision = scale = None  # the engine's own bit width, not a declared size
    return Column(str(name), base, as_int(length), as_int(precision), as_int(scale),
                  str(nullable).upper() in ("Y", "YES", "1", "TRUE"))  # fmt: skip


def family(engine: str, column: Column) -> str:
    if engine == "oracle" and column.type == "date":
        return "datetime"  # an Oracle DATE holds a time of day
    if column.type in ("number", "numeric", "decimal") and column.scale == 0 and column.precision:
        return "integer"
    return next((name for name, pattern in FAMILIES if re.search(pattern, column.type)), "other")


def read_schema(con: Any, engine: str, schema: str) -> dict[str, dict[str, Column]]:
    sql = COLUMN_SQL[engine]
    rows = fetch(con, engine, sql) if engine == "sqlite" else fetch(con, engine, sql, [schema])
    tables: dict[str, dict[str, Column]] = {}
    for row in sorted(rows, key=lambda r: (str(r[0]).lower(), as_int(r[7]) or 0)):
        tables.setdefault(str(row[0]).lower(), {})[str(row[1]).lower()] = make_column(engine, row)
    return tables


def column_differences(engines: tuple[str, str], left: Column, right: Column,
                       nullability: bool) -> list[str]:  # fmt: skip
    found = []
    if engines[0] == engines[1]:
        same_type = (left.type, left.length, left.precision, left.scale) == (
            right.type, right.length, right.precision, right.scale)  # fmt: skip
    else:
        same_type = family(engines[0], left) == family(engines[1], right)
        for a, b in ((left.length, right.length), (left.precision, right.precision),
                     (left.scale, right.scale)):  # fmt: skip
            if same_type and a is not None and b is not None and a != b:
                same_type = False
    if not same_type:
        found.append("type")
    if nullability and left.nullable != right.nullable:
        found.append("nullability")
    return found


def diff(
    engines: tuple[str, str],
    source: dict[str, dict[str, Column]],
    target: dict[str, dict[str, Column]],
    nullability: bool,
) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for table in sorted(set(source) | set(target)):
        if table not in target:
            found.append({"table": table, "column": None, "kind": "table missing on target"})
            continue
        if table not in source:
            found.append({"table": table, "column": None, "kind": "table missing on source"})
            continue
        left, right = source[table], target[table]
        for name in [*left, *(c for c in right if c not in left)]:
            if name not in right:
                found.append({"table": table, "column": name, "kind": "column missing on target",
                              "source": left[name].describe()})  # fmt: skip
            elif name not in left:
                found.append({"table": table, "column": name, "kind": "column missing on source",
                              "target": right[name].describe()})  # fmt: skip
            else:
                for kind in column_differences(engines, left[name], right[name], nullability):
                    found.append({"table": table, "column": name, "kind": f"{kind} differs",
                                  "source": left[name].describe(),
                                  "target": right[name].describe()})  # fmt: skip
    return found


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
    env.require("SCHEMADIFF_SOURCE", "SCHEMADIFF_TARGET")
    timeout = env.seconds("SCHEMADIFF_TIMEOUT", 15.0)
    cons, engines = {}, {}
    for side in ("source", "target"):
        key = f"SCHEMADIFF_{side.upper()}"
        cons[side], engines[side] = open_database(
            ctx, env.text(key), env.secret(f"{key}_PASSWORD"), timeout
        )
    given = args.schema or env.text("SCHEMADIFF_SCHEMA") or None
    other = args.target_schema or env.text("SCHEMADIFF_TARGET_SCHEMA") or None
    source_schema = schema_name(engines["source"], given, cons["source"])
    target_schema = schema_name(engines["target"], other or (given if engines["source"] ==
                                engines["target"] else None), cons["target"])  # fmt: skip
    source = read_schema(cons["source"], engines["source"], source_schema)
    target = read_schema(cons["target"], engines["target"], target_schema)
    only = {t.strip().lower() for t in (args.tables or env.text("SCHEMADIFF_TABLES")).split(",")
            if t.strip()}  # fmt: skip
    if only:
        source = {k: v for k, v in source.items() if k in only}
        target = {k: v for k, v in target.items() if k in only}
    if not source:
        raise bad_input("NO_TABLES", f"No tables in {source_schema} on the source.",
                        "Check the schema name and that this login can see it.")  # fmt: skip
    nullability = not (args.ignore_nullability or env.boolean("SCHEMADIFF_IGNORE_NULLABILITY",
                                                               False))  # fmt: skip
    pair = (engines["source"], engines["target"])
    found = diff(pair, source, target, nullability)
    report.say(f"{engines['source']} {source_schema} ({len(source)} tables) vs "
               f"{engines['target']} {target_schema} ({len(target)} tables)"
               + ("" if pair[0] == pair[1] else ", types compared by family"))  # fmt: skip
    for item in found:
        where = item["table"] + (f".{item['column']}" if item["column"] else "")
        sides = " -> ".join(x for x in (item.get("source"), item.get("target")) if x)
        report.say(f"  {item['kind']:<26} {where}" + (f": {sides}" if sides else ""))
    report.result.update({"source": {"engine": pair[0], "schema": source_schema,
                                     "tables": len(source)},
                          "target": {"engine": pair[1], "schema": target_schema,
                                     "tables": len(target)},
                          "differences": found})  # fmt: skip
    if found:
        raise UtilError("DIFFERENT", EXIT_FAILED, f"{len(found)} differences.", "See the list.")
    report.say("no differences")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--schema", help="schema on the source (and target, same engine)")
    parser.add_argument("--target-schema", help="schema on the target")
    parser.add_argument("--tables", help="only these tables, comma-separated")
    parser.add_argument("--ignore-nullability", action="store_true", help="skip NULL/NOT NULL")


def check_offline(report: Report) -> None:
    for module in ("oracledb", "psycopg", "pymysql", "pymssql"):
        need(module)
    a = make_column("oracle", ("T", "C", "VARCHAR2", 50, None, None, "Y", 1))
    b = make_column("postgres", ("t", "c", "character varying", 50, None, None, "YES", 1))
    assert column_differences(("oracle", "postgres"), a, b, True) == []
    report.say("drivers and type families: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Schema diff: tables, columns, types and nullability of two schemas.",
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
