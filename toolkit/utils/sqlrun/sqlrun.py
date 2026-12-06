"""SQL run.

Runs a SQL script against Oracle, PostgreSQL, MySQL/MariaDB, SQL Server or SQLite one
statement at a time, timing each, and writes every result set to a CSV file. The script is
split the way each engine's own client splits it: quotes and comments are respected,
PostgreSQL ``$$`` bodies stay whole, Oracle PL/SQL blocks end at a ``/`` line, T-SQL batches end
at ``GO`` and MySQL scripts may change the delimiter with ``DELIMITER``.

Everything runs in one transaction that is rolled back at the end, so a script can be tried
safely. Add ``--commit`` to keep the changes. Oracle and MySQL commit DDL (CREATE, ALTER,
DROP, ...) on their own, so a warning names those statements before anything runs. The run stops
at the first error and names the statement and its line; ``--continue`` runs the rest.

Run it with::

    uv run sqlrun.py patch_42.sql --dry-run
    uv run sqlrun.py patch_42.sql
    uv run sqlrun.py patch_42.sql --commit --out results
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

import csv  # noqa: E402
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
        return sqlite3.connect(target.path, autocommit=False)  # DDL joins the transaction too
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
    ("uv run sqlrun.py patch.sql --dry-run", "see how the script is split, run nothing"),
    ("uv run sqlrun.py patch.sql", "run it and roll back: a safe rehearsal"),
    ("uv run sqlrun.py patch.sql --commit", "run it and keep the changes"),
    ('uv run sqlrun.py --sql "select * from orders" --out res', "a query's rows to res/001.csv"),
)

ERRORS = (
    ("MISSING_INPUT", 2, "No script given.", "Name a .sql file or use --sql."),
    ("FILE_NOT_FOUND", 2, "The script file does not exist.", "Check the path."),
    ("MISSING_SETTING", 2, "The database URL is not set.", "Edit .env."),
    ("BAD_URL", 2, "The database URL cannot be read.", "e.g. postgresql://user@host:5432/db"),
    ("NO_STATEMENTS", 2, "The script holds only comments.", "Check the file."),
    ("OUTPUT_EXISTS", 2, "The results folder already has files.", "Add --force to replace them."),
    ("LOGIN_FAILED", 3, "The database refused the login.", "Check the user and the password."),
    ("UNREACHABLE", 1, "The database did not answer.", "Check host, port and firewall."),
    (
        "STATEMENT_FAILED",
        1,
        "A statement failed; the run stopped and rolled back.",
        "Fix it, or add --continue to run the rest.",
    ),  # fmt: skip
    ("SOME_FAILED", 1, "Some statements failed (--continue).", "See the list."),
)

# Statements whose body holds semicolons: they end only at a terminator line (or, for SQLite
# triggers, at the semicolon after END).
BLOCKS = {
    "oracle": re.compile(r"(CREATE\s+(OR\s+REPLACE\s+)?((NON)?EDITIONABLE\s+)?(PROCEDURE|FUNCTION"
                         r"|PACKAGE|TRIGGER|TYPE|LIBRARY)\b|DECLARE\b|BEGIN\b)", re.IGNORECASE),
    "sqlite": re.compile(r"CREATE\s+(TEMP\s+|TEMPORARY\s+)?TRIGGER\b", re.IGNORECASE),
    "mssql": re.compile(r"(CREATE\s+OR\s+ALTER|CREATE|ALTER)\s+(PROC|PROCEDURE|FUNCTION|TRIGGER)\b",
                        re.IGNORECASE),
}  # fmt: skip
TERMINATOR = {"oracle": re.compile(r"[ \t]*/[ \t]*", re.IGNORECASE),
              "mssql": re.compile(r"[ \t]*GO[ \t]*", re.IGNORECASE)}  # fmt: skip
DELIMITER = re.compile(r"[ \t]*DELIMITER[ \t]+(\S+)[ \t]*", re.IGNORECASE)
SQLPLUS = re.compile(r"[ \t]*(SET\s+(?!TRANSACTION\b|ROLE\b|CONSTRAINTS?\b)\w|PROMPT\b|REM\b|"
                     r"REMARK\b|SPOOL\b|WHENEVER\b|EXIT\b|@)", re.IGNORECASE)  # fmt: skip
DOLLAR = re.compile(r"\$([A-Za-z_]\w*)?\$")
END_WORD = re.compile(r"\bEND\s*$", re.IGNORECASE)
SELF_COMMITTING = re.compile(r"(CREATE|ALTER|DROP|TRUNCATE|RENAME|GRANT|REVOKE|COMMENT|ANALYZE|"
                             r"FLASHBACK|PURGE)\b", re.IGNORECASE)  # fmt: skip
TRANSACTION = re.compile(r"(COMMIT|ROLLBACK|BEGIN|START\s+TRANSACTION|END)(\s+(WORK|TRAN|"
                         r"TRANSACTION))?\s*$",
                         re.IGNORECASE)  # fmt: skip
SECRETS = (
    re.compile(r"(IDENTIFIED\s+BY\s+)(\"[^\"]*\"|'[^']*'|\S+)", re.IGNORECASE),
    re.compile(r"(PASSWORD\s*(?:=|\s)\s*)(\"[^\"]*\"|'[^']*'|[^\s;,]+)", re.IGNORECASE),
    re.compile(r"((?:pwd|password)\s*=\s*)([^;\s,']+)", re.IGNORECASE),
)


@dataclass
class Statement:
    sql: str
    line: int


@dataclass
class Splitter:
    """Cuts a script into statements the way the engine's own client does."""

    text: str
    engine: str
    statements: list[Statement] = field(default_factory=list)
    skipped: list[int] = field(default_factory=list)
    buf: list[str] = field(default_factory=list)
    code: list[str] = field(default_factory=list)
    start: int = 0
    started: bool = False
    i: int = 0
    line: int = 1

    def emit(self, chunk: str, is_code: bool = True) -> None:
        if is_code and not self.started and chunk.strip():
            self.started = True
            self.start = self.line + chunk[: len(chunk) - len(chunk.lstrip())].count("\n")
        self.buf.append(chunk)
        if is_code:
            self.code.append(chunk)
        self.line += chunk.count("\n")

    def flush(self) -> None:
        if self.started:
            self.statements.append(Statement("".join(self.buf).strip(), self.start))
        self.buf, self.code, self.started = [], [], False

    def at_line_start(self) -> bool:
        return self.i == 0 or self.text[self.i - 1] == "\n"

    def rest_of_line(self) -> str:
        stop = self.text.find("\n", self.i)
        stop = len(self.text) if stop < 0 else stop
        chunk, self.i = self.text[self.i : stop], stop
        return chunk

    def take_until(self, end: str, from_offset: int) -> str:
        stop = self.text.find(end, self.i + from_offset)
        stop = len(self.text) if stop < 0 else stop + len(end)
        chunk, self.i = self.text[self.i : stop], stop
        return chunk

    def is_block(self) -> bool:
        pattern = BLOCKS.get(self.engine)
        return bool(pattern and pattern.match("".join(self.code).lstrip()))

    def line_command(self, delimiter: str) -> tuple[bool, str]:
        """Handle a whole-line client command at self.i; returns (handled, delimiter)."""
        end = self.text.find("\n", self.i)
        end = len(self.text) if end < 0 else end
        raw = self.text[self.i : end].rstrip("\r")
        terminator = TERMINATOR.get(self.engine)
        handled = False
        if terminator and terminator.fullmatch(raw):
            self.flush()
            handled = True
        elif self.engine == "mysql" and (match := DELIMITER.fullmatch(raw)):
            self.flush()
            delimiter, handled = match.group(1), True
        elif self.engine == "oracle" and not self.started and SQLPLUS.match(raw):
            self.skipped.append(self.line)
            handled = True
        if handled:
            self.i = min(end + 1, len(self.text))
            self.line += 1
        return handled, delimiter

    def split(self) -> list[Statement]:
        text, delimiter = self.text, ";"
        go_batches = self.engine == "mssql" and re.search(r"(?im)^[ \t]*GO[ \t]*\r?$", text)
        while self.i < len(text):
            if self.at_line_start():
                handled, delimiter = self.line_command(delimiter)
                if handled:
                    continue
            two = text[self.i : self.i + 2]
            char = text[self.i]
            if two == "--":
                self.emit(self.rest_of_line(), is_code=False)
            elif two == "/*":
                self.emit(self.take_until("*/", 2), is_code=False)
            elif char in "'\"" or (char == "`" and self.engine == "mysql"):
                self.emit(self.quoted(char))
            elif char == "$" and self.engine == "postgres" and (m := DOLLAR.match(text, self.i)):
                self.emit(self.take_until(m.group(0), len(m.group(0))))
            elif text.startswith(delimiter, self.i) and not go_batches:
                self.i += len(delimiter)
                if self.ends_here():
                    self.flush()
                else:
                    self.emit(delimiter)  # a statement inside a PL/SQL, T-SQL or trigger body
            else:
                self.emit(char)
                self.i += 1
        self.flush()
        return self.statements

    def quoted(self, mark: str) -> str:
        j = self.i + 1
        while True:
            j = self.text.find(mark, j)
            if j < 0:
                j = len(self.text)
                break
            if self.text.startswith(mark * 2, j):
                j += 2
                continue
            j += 1
            break
        chunk, self.i = self.text[self.i : j], j
        return chunk

    def ends_here(self) -> bool:
        if not self.is_block():
            return True
        # SQLite trigger bodies end at "END;"; PL/SQL and T-SQL bodies at their terminator line.
        return self.engine == "sqlite" and bool(END_WORD.search("".join(self.code)))


def split_sql(text: str, engine: str) -> tuple[list[Statement], list[int]]:
    splitter = Splitter(text, engine)
    return splitter.split(), splitter.skipped


def mask(sql: str) -> str:
    text = " ".join(sql.split())
    for pattern in SECRETS:
        text = pattern.sub(lambda m: m.group(1) + "***", text)
    return text


def preview(sql: str, width: int = 80) -> str:
    text = mask(sql)
    return text if len(text) <= width else text[: width - 3] + "..."


@dataclass
class ResultSet:
    columns: list[str]
    rows: list[tuple]
    truncated: bool


def read_results(cursor: Any, max_rows: int) -> list[ResultSet]:
    sets: list[ResultSet] = []
    while True:
        if cursor.description:
            rows = [tuple(row) for row in cursor.fetchmany(max_rows + 1)]
            sets.append(ResultSet([str(d[0]) for d in cursor.description], rows[:max_rows],
                                  len(rows) > max_rows))  # fmt: skip
        nextset = getattr(cursor, "nextset", None)
        if nextset is None or not nextset():
            return sets


def cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes | bytearray | memoryview):
        return bytes(value).hex()
    return str(value.read() if hasattr(value, "read") else value)


def write_results(out: Path, files: dict[str, ResultSet]) -> None:
    """Write into a staging folder beside out, then move it into place."""
    out.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(dir=out.parent, prefix=f".{out.name}-"))
    try:
        for name, result in files.items():
            with (staging / name).open("w", encoding="utf-8", newline="") as handle:
                writer = csv.writer(handle, lineterminator="\n")
                writer.writerow(result.columns)
                writer.writerows([cell(v) for v in row] for row in result.rows)
        if out.exists():
            shutil.rmtree(out)
        os.replace(staging, out)
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def first_line(exc: BaseException) -> str:
    # pymssql puts the message in the args as bytes; str() would show their repr.
    if any(isinstance(arg, bytes) for arg in exc.args):
        text = " ".join(
            arg.decode("utf-8", "replace") if isinstance(arg, bytes) else str(arg)
            for arg in exc.args
        )
    else:
        text = str(exc)
    return ((text.strip().splitlines() or [type(exc).__name__])[0])[:300]


def run_one(con: Any, statement: Statement, max_rows: int) -> tuple[list[ResultSet], int]:
    cursor = con.cursor()
    try:
        cursor.execute(statement.sql)
        sets = read_results(cursor, max_rows)
        return sets, -1 if sets else int(getattr(cursor, "rowcount", -1) or 0)
    finally:
        cursor.close()


def savepoint(con: Any, sql: str) -> None:
    cursor = con.cursor()
    try:
        cursor.execute(sql)
    finally:
        cursor.close()


def read_script(ctx: Ctx) -> str:
    args, env = ctx.args, ctx.env
    if args.sql:
        return str(args.sql)
    name = args.file or env.text("SQLRUN_FILE")
    if not name:
        raise bad_input("MISSING_INPUT", "Name a .sql file or use --sql.")
    path = Path(name).expanduser()
    if not path.is_file():
        raise bad_input("FILE_NOT_FOUND", f"{path} does not exist.")
    return path.read_text(encoding="utf-8-sig")


def warn_transactions(report: Report, engine: str, statements: list[Statement]) -> None:
    if engine in ("oracle", "mysql"):
        ddl = [str(n) for n, s in enumerate(statements, 1) if SELF_COMMITTING.match(s.sql)]
        if ddl:
            report.warn(
                f"{engine} commits DDL on its own: statements #{', #'.join(ddl)} and "
                "everything before them stay committed even if the run rolls back."
            )
    own = [str(n) for n, s in enumerate(statements, 1) if TRANSACTION.match(s.sql.rstrip(";"))]
    if own:
        report.warn(f"Statements #{', #'.join(own)} end or start a transaction themselves, so "
                    "the final rollback may not undo what came before them.")  # fmt: skip


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    script = read_script(ctx)
    env.require("SQLRUN_URL")
    url, password = env.text("SQLRUN_URL"), env.secret("SQLRUN_PASSWORD")
    engine = parse_url(url, password).engine
    statements, skipped = split_sql(script, engine)
    if not statements:
        raise bad_input("NO_STATEMENTS", "The script holds no statements.", "Check the file.")
    if skipped:
        report.warn(f"Skipped SQL*Plus commands on lines {', '.join(map(str, skipped))}.")
    max_rows = args.max_rows if args.max_rows is not None else env.integer("SQLRUN_MAX_ROWS",
                                                                           1000, 1)  # fmt: skip
    out_name = args.out or env.text("SQLRUN_OUT")
    out = Path(out_name).expanduser() if out_name else None
    if out and out.exists() and any(out.iterdir()) and not args.force:
        raise bad_input("OUTPUT_EXISTS", f"{out} already has files.", "Add --force to replace it.")
    warn_transactions(report, engine, statements)
    listed = [{"n": n, "line": s.line, "sql": preview(s.sql)} for n, s in enumerate(statements, 1)]
    if args.dry_run:
        for item in listed:
            report.say(f"#{item['n']} line {item['line']}: {item['sql']}")
        report.result.update({"engine": engine, "dry_run": True, "statements": listed})
        return
    con, engine = open_database(ctx, url, password, env.seconds("SQLRUN_TIMEOUT", 15.0))
    keep = args.continue_ and engine == "postgres"  # PostgreSQL aborts the transaction on error
    results, files, failures, stopped = [], {}, 0, None
    started = time.perf_counter()
    for item, statement in zip(listed, statements, strict=True):
        clock = time.perf_counter()
        try:
            if keep:
                savepoint(con, f"SAVEPOINT sqlrun_{item['n']}")
            sets, count = run_one(con, statement, max_rows)
            if keep:
                savepoint(con, f"RELEASE SAVEPOINT sqlrun_{item['n']}")
        except Exception as exc:  # boundary: a statement's failure is reported, not raised
            item.update({"ms": round((time.perf_counter() - clock) * 1000, 1),
                         "error": first_line(exc)})  # fmt: skip
            results.append(item)
            failures += 1
            report.warn(f"#{item['n']} line {item['line']} failed: {item['error']}")
            if not args.continue_:
                stopped = item
                break
            if keep:
                savepoint(con, f"ROLLBACK TO SAVEPOINT sqlrun_{item['n']}")
            continue
        item["ms"] = round((time.perf_counter() - clock) * 1000, 1)
        if sets:
            item["rows"] = sum(len(s.rows) for s in sets)
            item["truncated"] = any(s.truncated for s in sets)
            names = [f"{item['n']:03d}.csv"] if len(sets) == 1 else [
                f"{item['n']:03d}_{k}.csv" for k in range(1, len(sets) + 1)]  # fmt: skip
            if out:
                files.update(zip(names, sets, strict=True))
                item["files"] = names
            done = f"{item['rows']} rows" + (" (cut at --max-rows)" if item["truncated"] else "")
        else:
            item["affected"] = count
            done = f"{count} affected" if count >= 0 else "done"
        results.append(item)
        report.say(f"#{item['n']} line {item['line']}: {done}, {item['ms']} ms  {item['sql']}")
    commit = args.commit and stopped is None
    (con.commit if commit else con.rollback)()
    if out and files:
        write_results(out, files)
    total = round((time.perf_counter() - started) * 1000, 1)
    report.say(("Committed" if commit else "Rolled back") + f" after {len(results)} of "
               f"{len(statements)} statements in {total} ms.")  # fmt: skip
    report.result.update({"engine": engine, "committed": commit, "ms": total,
                          "statements": results, "failed": failures,
                          "out": str(out) if out and files else None})  # fmt: skip
    if stopped:
        raise UtilError("STATEMENT_FAILED", EXIT_FAILED,
                        f"Statement #{stopped['n']} (line {stopped['line']}) failed: "
                        f"{stopped['error']}", "Everything was rolled back.")  # fmt: skip
    if failures:
        raise UtilError("SOME_FAILED", EXIT_FAILED, f"{failures} statements failed.",
                        "See the warnings.")  # fmt: skip


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", nargs="?", help="the .sql script (SQLRUN_FILE)")
    parser.add_argument("--sql", help="the SQL itself instead of a file")
    parser.add_argument(
        "--commit", action="store_true", help="commit at the end (default: roll back)"
    )
    parser.add_argument("--continue", dest="continue_", action="store_true",
                        help="run the remaining statements after an error")  # fmt: skip
    parser.add_argument("--dry-run", action="store_true", help="only list the statements")
    parser.add_argument("--out", help="folder for one CSV per result set (SQLRUN_OUT)")
    parser.add_argument("--max-rows", type=int, help="rows kept per result set (default 1000)")
    parser.add_argument("--force", action="store_true", help="replace an existing results folder")


def check_offline(report: Report) -> None:
    for module in ("oracledb", "psycopg", "pymysql", "pymssql"):
        need(module)
    assert len(split_sql("select ';' from t; select 2", "postgres")[0]) == 2
    report.say("drivers: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "SQL run: a script statement by statement, rolled back unless --commit.",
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
