"""Subset.

Copies a small slice of a database that still holds together: the rows you pick from a start
table, every parent row they reference through foreign keys (and their parents, up to the
top), and, with ``--children N``, child rows down N levels, each of which brings its own
parents. The slice goes into a target database whose tables already exist, in one
transaction and parent-first order, or into a folder of CSVs numbered in load order. The
source is only read.

Run it with::

    uv run subset.py --start orders --where "order_date >= '2026-11-01'" --limit 200 --out slice
    uv run subset.py --start customers --limit 50 --children 1 --truncate
    uv run subset.py --start orders --limit 10 --dry-run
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


def connect(target: Target, timeout: float, write: bool = False) -> Any:
    if target.engine == "sqlite":
        assert target.path is not None
        if write:  # only the target; the source stays read-only as in the original block
            return sqlite3.connect(str(target.path), timeout=timeout)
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


def open_database(ctx: Ctx, url: str, password: str | None, timeout: float,
                  write: bool = False) -> tuple[Any, str]:  # fmt: skip
    target = parse_url(url, password)
    ctx.report.add_secret(target.password)
    con = connect(target, timeout, write)
    ctx.stack.callback(con.close)
    return con, target.engine


# --- database block: end ---


EXAMPLES = (
    ('uv run subset.py --start orders --where "order_date >= \'2026-11-01\'" --limit 200 '
     "--out slice", "200 orders, their customers and products, as CSVs"),
    ("uv run subset.py --start customers --limit 50 --children 1 --truncate",
     "50 customers with their orders, into SUBSET_TARGET"),
    ("uv run subset.py --start orders --limit 10 --dry-run", "show what would be copied"),
)  # fmt: skip
ERRORS = (
    ("MISSING_SETTING", 2, "SUBSET_SOURCE is not set, or there is no target.",
     "Set SUBSET_TARGET, or give --out FOLDER."),
    ("BAD_INPUT", 2, "The start table is unknown, a name cannot be read, or --out is not empty.",
     "Use a table in SUBSET_SCHEMA; --out needs an empty or new folder."),
    ("TOO_MANY_ROWS", 1, "The slice grew past SUBSET_MAX_ROWS.",
     "Lower --limit, or raise SUBSET_MAX_ROWS."),
    ("LOAD_FAILED", 1, "The target refused a batch; nothing was kept.",
     "Check that the target has the same tables and columns."),
    ("LOGIN_FAILED", 3, "A database refused the login.", "Check the user and the password."),
    ("UNREACHABLE", 1, "A database did not answer.", "Check host, port and firewall."),
)  # fmt: skip
CHUNK = 200
FK_SQL = {
    "oracle": """
        SELECT c.table_name, cc.column_name, r.table_name, rc.column_name, c.constraint_name,
               cc.position
        FROM all_constraints c
        JOIN all_cons_columns cc ON cc.owner = c.owner AND cc.constraint_name = c.constraint_name
        JOIN all_constraints r ON r.owner = c.r_owner AND r.constraint_name = c.r_constraint_name
        JOIN all_cons_columns rc ON rc.owner = r.owner AND rc.constraint_name = r.constraint_name
             AND rc.position = cc.position
        WHERE c.constraint_type = 'R' AND c.owner = ?""",
    "postgres": """
        SELECT cl.relname, a.attname, rcl.relname, ra.attname, con.conname, k.n
        FROM pg_constraint con
        JOIN pg_class cl ON cl.oid = con.conrelid
        JOIN pg_namespace ns ON ns.oid = cl.relnamespace
        JOIN pg_class rcl ON rcl.oid = con.confrelid
        CROSS JOIN LATERAL unnest(con.conkey, con.confkey) WITH ORDINALITY AS k(c, rc, n)
        JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.c
        JOIN pg_attribute ra ON ra.attrelid = con.confrelid AND ra.attnum = k.rc
        WHERE con.contype = 'f' AND ns.nspname = ?""",
    "mysql": """
        SELECT table_name, column_name, referenced_table_name, referenced_column_name,
               constraint_name, ordinal_position
        FROM information_schema.key_column_usage
        WHERE referenced_table_name IS NOT NULL AND table_schema = ?""",
    "mssql": """
        SELECT t.name, c.name, rt.name, rc.name, fk.name, fkc.constraint_column_id
        FROM sys.foreign_keys fk
        JOIN sys.foreign_key_columns fkc ON fkc.constraint_object_id = fk.object_id
        JOIN sys.tables t ON t.object_id = fk.parent_object_id
        JOIN sys.columns c ON c.object_id = fkc.parent_object_id
             AND c.column_id = fkc.parent_column_id
        JOIN sys.tables rt ON rt.object_id = fk.referenced_object_id
        JOIN sys.columns rc ON rc.object_id = fkc.referenced_object_id
             AND rc.column_id = fkc.referenced_column_id
        WHERE SCHEMA_NAME(t.schema_id) = ?""",
}
DEFAULT_SCHEMA = {"postgres": "public", "mssql": "dbo"}


@dataclass(frozen=True)
class ForeignKey:
    child: str
    child_cols: tuple[str, ...]
    parent: str
    parent_cols: tuple[str, ...]


@dataclass
class Slice:
    columns: dict[str, list[str]] = field(default_factory=dict)
    rows: dict[str, dict[tuple, None]] = field(default_factory=dict)  # ordered, deduplicated
    seen: dict[tuple[str, tuple[str, ...]], set[tuple]] = field(default_factory=dict)

    def total(self) -> int:
        return sum(len(r) for r in self.rows.values())

    def add(self, table: str, columns: list[str], rows: list[tuple]) -> list[tuple]:
        self.columns.setdefault(table, columns)
        bucket = self.rows.setdefault(table, {})
        new = [row for row in rows if row not in bucket]
        bucket.update(dict.fromkeys(new))
        return new


def schema_of(con: Any, engine: str, given: str | None) -> str:
    if given:
        return given.upper() if engine == "oracle" and not given.startswith('"') else \
            given.strip('"')  # fmt: skip
    if engine == "oracle":
        return str(fetch(con, engine, "SELECT user FROM dual")[0][0])
    if engine == "mysql":
        return str(fetch(con, engine, "SELECT database()")[0][0] or "")
    return DEFAULT_SCHEMA.get(engine, "main")


def foreign_keys(con: Any, engine: str, schema: str) -> list[ForeignKey]:
    grouped: dict[tuple[str, str, str], list[tuple[int, str, str]]] = {}
    if engine == "sqlite":
        tables = [r[0] for r in fetch(con, engine, "SELECT name FROM sqlite_master WHERE "
                                      "type = 'table' AND name NOT LIKE 'sqlite_%'")]  # fmt: skip
        for table in tables:
            for row in fetch(con, engine, f"PRAGMA foreign_key_list({quote_ident(engine, table)})"):
                ident, seq, parent, child_col, parent_col = row[0], row[1], row[2], row[3], row[4]
                grouped.setdefault((table, parent, str(ident)), []).append(
                    (seq, child_col, parent_col)
                )
    else:
        for child, child_col, parent, parent_col, name, position in fetch(
                con, engine, FK_SQL[engine], [schema]):  # fmt: skip
            grouped.setdefault((str(child), str(parent), str(name)), []).append(
                (int(position), str(child_col), str(parent_col))
            )
    keys = []
    for (child, parent, _), parts in sorted(grouped.items()):
        parts.sort()
        keys.append(ForeignKey(child, tuple(p[1] for p in parts), parent,
                               tuple(p[2] for p in parts)))  # fmt: skip
    return keys


def table_names(con: Any, engine: str, schema: str) -> list[str]:
    if engine == "sqlite":
        sql = "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        return [str(r[0]) for r in fetch(con, engine, sql)]
    sql = {"oracle": "SELECT table_name FROM all_tables WHERE owner = ?"}.get(
        engine, "SELECT table_name FROM information_schema.tables WHERE table_schema = ? "
        "AND table_type = 'BASE TABLE'")  # fmt: skip
    return [str(r[0]) for r in fetch(con, engine, sql, [schema])]


def full_name(engine: str, schema: str, table: str) -> str:
    if engine == "sqlite":
        return quote_ident(engine, table)
    return f"{quote_ident(engine, schema)}.{quote_ident(engine, table)}"


def select(
    con: Any, engine: str, sql: str, params: Sequence[Any] = ()
) -> tuple[list[str], list[tuple]]:
    cursor = con.cursor()
    try:
        if params:
            cursor.execute(bind(engine, sql), tuple(params))
        else:
            cursor.execute(sql)
        return [str(d[0]) for d in cursor.description], [tuple(r) for r in cursor.fetchall()]
    finally:
        cursor.close()


def limited(engine: str, sql: str, limit: int | None) -> str:
    if not limit:
        return sql
    if engine == "oracle":
        return f"{sql} FETCH FIRST {limit} ROWS ONLY"
    if engine == "mssql":
        return sql.replace("SELECT *", f"SELECT TOP {limit} *", 1)
    return f"{sql} LIMIT {limit}"


def fetch_matching(
    con: Any,
    engine: str,
    table: str,
    cols: tuple[str, ...],
    values: list[tuple],
    limit: int | None = None,
) -> tuple[list[str], list[tuple]]:
    columns: list[str] = []
    rows: list[tuple] = []
    for start in range(0, len(values), CHUNK):
        chunk = values[start : start + CHUNK]
        if len(cols) == 1:
            where = f"{quote_ident(engine, cols[0])} IN ({', '.join('?' for _ in chunk)})"
            params = [v[0] for v in chunk]
        else:
            one = "(" + " AND ".join(f"{quote_ident(engine, c)} = ?" for c in cols) + ")"
            where = " OR ".join(one for _ in chunk)
            params = [x for v in chunk for x in v]
        columns, got = select(con, engine, limited(engine, f"SELECT * FROM {table} WHERE {where}",
                                                   limit), params)  # fmt: skip
        rows.extend(got)
        if limit and len(rows) >= limit:
            return columns, rows[:limit]
    return columns, rows


def key_values(columns: list[str], rows: list[tuple], cols: tuple[str, ...]) -> list[tuple]:
    lowered = [c.lower() for c in columns]
    index = [lowered.index(c.lower()) for c in cols]
    values = {tuple(row[i] for i in index) for row in rows}
    return [v for v in values if all(x is not None for x in v)]


def grow(con: Any, engine: str, schema: str, keys: list[ForeignKey], start: str,
         start_rows: tuple[list[str], list[tuple]], children: int, child_limit: int,
         max_rows: int) -> Slice:  # fmt: skip
    piece = Slice()
    queue = [(start, piece.add(start, *start_rows), 0)]
    while queue:
        table, new, depth = queue.pop(0)
        if not new:
            continue
        columns = piece.columns[table]
        for key in (k for k in keys if k.child.lower() == table.lower()):
            wanted = key_values(columns, new, key.child_cols)
            seen = piece.seen.setdefault((key.parent.lower(), key.parent_cols), set())
            wanted = [v for v in wanted if v not in seen]
            seen.update(wanted)
            if wanted:
                cols, rows = fetch_matching(con, engine, full_name(engine, schema, key.parent),
                                            key.parent_cols, wanted)  # fmt: skip
                # Parents never fan out to their other children, or the slice would be the database.
                queue.append((key.parent, piece.add(key.parent, cols, rows), children))
        if depth < children:
            for key in (k for k in keys if k.parent.lower() == table.lower()):
                values = key_values(columns, new, key.parent_cols)
                if values:
                    cols, rows = fetch_matching(con, engine, full_name(engine, schema, key.child),
                                                key.child_cols, values, child_limit)  # fmt: skip
                    queue.append((key.child, piece.add(key.child, cols, rows), depth + 1))
        if piece.total() > max_rows:
            raise UtilError("TOO_MANY_ROWS", EXIT_FAILED, f"The slice passed {max_rows:,} rows.",
                            "Lower --limit or --children, or raise SUBSET_MAX_ROWS.")  # fmt: skip
    return piece


def load_order(tables: list[str], keys: list[ForeignKey]) -> list[str]:
    """Parents before children; a cycle keeps the remaining tables in name order."""
    lowered = {t.lower(): t for t in tables}
    needs = {t.lower(): {k.parent.lower() for k in keys if k.child.lower() == t.lower()
                         and k.parent.lower() in lowered and k.parent.lower() != t.lower()}
             for t in tables}  # fmt: skip
    order: list[str] = []
    while needs:
        ready = sorted(t for t, parents in needs.items() if not parents & needs.keys())
        if not ready:
            ready = sorted(needs)  # a cycle: the target must defer its checks
        for table in ready:
            order.append(lowered[table])
            del needs[table]
    return order


def adapt(engine: str, value: Any) -> Any:
    if engine == "sqlite" and isinstance(value, (dt.date, dt.datetime, Decimal)):
        return value.isoformat(sep=" ") if isinstance(value, dt.datetime) else str(value)
    return value


def write_csvs(folder: Path, piece: Slice, order: list[str]) -> list[str]:
    if folder.exists() and any(folder.iterdir()):
        raise bad_input("BAD_INPUT", f"{folder} is not empty.", "Give a new or empty folder.")
    folder.mkdir(parents=True, exist_ok=True)
    written = []
    for number, table in enumerate(order, start=1):
        name = f"{number:02d}_{re.sub(r'[^A-Za-z0-9_.-]', '_', table)}.csv"
        staged = folder / (name + ".tmp")
        with staged.open("w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.writer(handle, lineterminator="\n")
            writer.writerow(piece.columns[table])
            writer.writerows(["" if v is None else v for v in row] for row in piece.rows[table])
        os.replace(staged, folder / name)
        written.append(name)
    return written


def write_target(con: Any, engine: str, schema: str | None, piece: Slice, order: list[str],
                 truncate: bool) -> None:  # fmt: skip
    cursor = con.cursor()
    try:
        names = {t: (full_name(engine, schema, t) if schema else quote_ident(engine, t))
                 for t in order}  # fmt: skip
        if truncate:
            for table in reversed(order):
                cursor.execute(f"DELETE FROM {names[table]}")
        for table in order:
            columns = ", ".join(quote_ident(engine, c) for c in piece.columns[table])
            marks = ", ".join("?" for _ in piece.columns[table])
            sql = bind(engine, f"INSERT INTO {names[table]} ({columns}) VALUES ({marks})")
            rows = [tuple(adapt(engine, v) for v in row) for row in piece.rows[table]]
            try:
                cursor.executemany(sql, rows)
            except Exception as exc:  # boundary: the driver's refusal, named by table
                first = (str(exc).strip().splitlines() or [type(exc).__name__])[0]
                raise UtilError(
                    "LOAD_FAILED",
                    EXIT_FAILED,
                    f"{table}: {first[:200]}",
                    "Nothing was kept. Check the target's tables.",
                ) from None
        con.commit()
    except BaseException:
        with contextlib.suppress(Exception):
            con.rollback()
        raise
    finally:
        cursor.close()


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    env.require("SUBSET_SOURCE")
    if not args.start:
        raise bad_input(
            "BAD_INPUT", "Give --start, the table to begin from.", "e.g. --start orders"
        )
    target_url = env.text("SUBSET_TARGET")
    if not args.dry_run and not args.out and not target_url:
        raise bad_input("MISSING_SETTING", "Say where the slice goes.",
                        "Set SUBSET_TARGET, or give --out FOLDER.")  # fmt: skip
    timeout = env.seconds("SUBSET_TIMEOUT", 15.0)
    source, engine = open_database(ctx, env.text("SUBSET_SOURCE"),
                                   env.secret("SUBSET_SOURCE_PASSWORD"), timeout)  # fmt: skip
    schema = schema_of(source, engine, args.schema or env.text("SUBSET_SCHEMA") or None)
    tables = {t.lower(): t for t in table_names(source, engine, schema)}
    start = tables.get(args.start.strip('"').lower())
    if start is None:
        raise bad_input("BAD_INPUT", f"No table {args.start} in {schema}.",
                        "Check --start and SUBSET_SCHEMA.")  # fmt: skip
    keys = foreign_keys(source, engine, schema)
    sql = f"SELECT * FROM {full_name(engine, schema, start)}"
    if args.where:
        sql += f" WHERE {args.where}"
    start_rows = select(source, engine, limited(engine, sql, args.limit or 100))
    piece = grow(source, engine, schema, keys, start, start_rows, args.children,
                 args.child_limit, env.integer("SUBSET_MAX_ROWS", 100_000, low=1))  # fmt: skip
    order = load_order(list(piece.rows), keys)
    counts = {t: len(piece.rows[t]) for t in order}
    report.say(f"{engine} {schema}: {piece.total():,} rows in {len(order)} tables, load order:")
    for table in order:
        report.say(f"  {table:<30} {counts[table]:>8,}")
    report.result.update({"engine": engine, "schema": schema, "order": order, "rows": counts,
                          "foreign_keys": len(keys)})  # fmt: skip
    if args.dry_run:
        report.say("dry run: nothing written")
        return
    if args.out:
        report.result["files"] = write_csvs(Path(args.out).expanduser(), piece, order)
        report.say(f"wrote {len(order)} CSV files to {args.out}")
        return
    target, target_engine = open_database(ctx, target_url, env.secret("SUBSET_TARGET_PASSWORD"),
                                          timeout, write=True)  # fmt: skip
    write_target(target, target_engine, args.target_schema, piece, order, args.truncate)
    report.say(f"copied {piece.total():,} rows into the target")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--start", help="table to begin from")
    parser.add_argument("--where", help="SQL condition for the start rows")
    parser.add_argument("--limit", type=int, help="start rows (default 100)")
    parser.add_argument("--children", type=int, default=0,
                        help="levels of child rows to add (default 0: parents only)")  # fmt: skip
    parser.add_argument("--child-limit", type=int, default=1000,
                        help="most child rows per table per step (default 1000)")  # fmt: skip
    parser.add_argument("--schema", help="schema to follow (default SUBSET_SCHEMA or the login's)")
    parser.add_argument("--target-schema", help="schema of the tables on the target")
    parser.add_argument("--truncate", action="store_true", help="empty the target tables first")
    parser.add_argument("--out", help="write one CSV per table to this folder instead")
    parser.add_argument("--dry-run", action="store_true", help="show the slice, write nothing")


def check_offline(report: Report) -> None:
    for module in ("oracledb", "psycopg", "pymysql", "pymssql"):
        need(module)
    keys = [ForeignKey("lines", ("order_id",), "orders", ("id",)),
            ForeignKey("orders", ("customer_id",), "customers", ("id",))]  # fmt: skip
    assert load_order(["lines", "orders", "customers"], keys) == ["customers", "orders", "lines"]
    report.say("drivers and load order: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Subset: copy a small, referentially consistent slice of a database.",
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
