"""Masker.

Copies a table with personal data masked, so a test database or a file can hold realistic
rows that belong to no one. Each column gets a rule: keep, null, redact, hash (a token),
partial (keep the last digits), email, fake (a Vietnamese name, phone, address, CCCD, MST or
company), shift (move dates) or number (add noise). ``--auto`` picks rules from column names.
Masking is deterministic for a given ``MASKER_KEY``: the same input always gives the same
output, so masked keys still join across tables and runs. The source is only read.

Run it with::

    uv run masker.py --table crm.customers --auto --dry-run
    uv run masker.py --table crm.customers --auto -o customers_masked.csv
    uv run masker.py --table crm.customers --rule email=email --target-table test.customers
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
import hmac  # noqa: E402
import random  # noqa: E402
import secrets  # noqa: E402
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


RULE_KINDS = ("keep", "null", "redact", "hash", "partial", "email", "fake", "shift", "number")
FAKES = ("name", "first_name", "last_name", "phone", "email", "address", "cccd", "mst", "company")
# Column-name hints for --auto: (pattern, rule). Checked in order; the first match wins.
HINTS = (
    (r"e_?mail", "email"),
    (r"phone|mobile|tel|dien_?thoai|sdt", "fake:phone"),
    (r"cccd|cmnd|national_?id|passport|ho_?chieu|ssn", "fake:cccd"),
    (r"\bmst\b|tax_?(code|id)|ma_?so_?thue", "fake:mst"),
    (r"first_?name|\bten\b$", "fake:first_name"),
    (r"last_?name|surname|\bho\b$", "fake:last_name"),
    (r"full_?name|ho_?ten|customer_?name|\bname\b", "fake:name"),
    (r"address|dia_?chi|street", "fake:address"),
    (r"birth|dob|ngay_?sinh", "shift:180"),
    (r"account|card|iban|stk|so_?tai_?khoan", "partial:4"),
    (r"salary|luong|income", "number:15"),
)
VI_LAST = ["Nguyễn", "Trần", "Lê", "Phạm", "Hoàng", "Phan", "Vũ", "Võ", "Đặng", "Bùi", "Đỗ",
           "Hồ", "Ngô", "Dương", "Lý"]  # fmt: skip
VI_MIDDLE = ["Văn", "Thị", "Hữu", "Ngọc", "Minh", "Thanh", "Đức", "Thu", "Quốc", "Bảo"]
VI_FIRST = ["An", "Anh", "Bảo", "Chi", "Dũng", "Hà", "Hải", "Hương", "Khoa", "Lan", "Linh",
            "Long", "Mai", "Minh", "Nam", "Ngọc", "Phong", "Quân", "Thảo", "Trang", "Tuấn",
            "Vy"]  # fmt: skip
VI_STREETS = ["Lê Lợi", "Nguyễn Huệ", "Trần Hưng Đạo", "Hai Bà Trưng", "Lý Thường Kiệt",
              "Nguyễn Trãi", "Kim Mã", "Bạch Đằng"]  # fmt: skip
VI_CITIES = [("001", "Hà Nội"), ("079", "TP. Hồ Chí Minh"), ("048", "Đà Nẵng"),
             ("031", "Hải Phòng"), ("092", "Cần Thơ")]  # fmt: skip
PHONE_PREFIXES = ["032", "035", "038", "070", "077", "081", "086", "090", "091", "096", "098"]
COMPANY_WORDS = ["Phú Thịnh", "An Phát", "Hưng Long", "Minh Khang", "Tân Việt", "Sao Mai"]
MST_WEIGHTS = (31, 29, 23, 19, 17, 13, 7, 5, 3)
EXAMPLES = (
    ("uv run masker.py --table crm.customers --auto --dry-run", "see the plan and sample rows"),
    ("uv run masker.py --table crm.customers --auto -o customers_masked.csv", "to a file"),
    ("uv run masker.py --table crm.customers --rule email=email --rule phone=fake:phone "
     "--target-table test.customers --truncate", "into a test database"),
)  # fmt: skip
ERRORS = (
    ("MISSING_SETTING", 2, "MASKER_SOURCE is not set, or there is no target.",
     "Set MASKER_SOURCE, and MASKER_TARGET with --target-table or -o FILE."),
    ("BAD_RULE", 2, "A rule cannot be read or names a column the table does not have.",
     "column=rule; rules: keep null redact hash partial email fake:KIND shift number."),
    ("BAD_INPUT", 2, "A table name cannot be read, or the output file exists.",
     "Use schema.table; add --force to overwrite a file."),
    ("NO_TABLE", 2, "The target table does not exist.", "Add --create."),
    ("LOAD_FAILED", 1, "The target refused a batch; nothing was kept.", "See the message."),
    ("LOGIN_FAILED", 3, "A database refused the login.", "Check the user and the password."),
    ("UNREACHABLE", 1, "A database did not answer.", "Check host, port and firewall."),
)  # fmt: skip
_PART = r'("[^"]+"|[A-Za-z_][\w$#]*)'
TYPED_NAME = re.compile(rf"^{_PART}(\.{_PART})?$")


@dataclass(frozen=True)
class MaskRule:
    kind: str
    arg: str = ""

    def __str__(self) -> str:
        return f"{self.kind}:{self.arg}" if self.arg else self.kind


def parse_rule(text: str) -> MaskRule:
    kind, _, arg = text.strip().partition(":")
    kind = kind.lower()
    if kind not in RULE_KINDS:
        raise bad_input("BAD_RULE", f"Unknown rule {text!r}.",
                        f"Rules: {', '.join(RULE_KINDS)}.")  # fmt: skip
    if kind == "fake" and arg not in FAKES:
        raise bad_input("BAD_RULE", f"fake needs one of {', '.join(FAKES)}, not {arg!r}.")
    if kind in ("hash", "partial", "shift", "number") and arg and not arg.isdigit():
        raise bad_input("BAD_RULE", f"{kind}:{arg} needs a whole number.")
    return MaskRule(kind, arg)


def parse_rules(items: list[str]) -> dict[str, MaskRule]:
    rules = {}
    for item in items:
        column, sep, rule = item.partition("=")
        if not sep or not column.strip():
            raise bad_input("BAD_RULE", f"A rule is column=rule, not {item!r}.")
        rules[column.strip().lower()] = parse_rule(rule)
    return rules


def auto_rule(column: str) -> MaskRule | None:
    lowered = column.lower()
    for pattern, rule in HINTS:
        if re.search(pattern, lowered):
            return parse_rule(rule)
    return None


def typed_name(engine: str, name: str) -> str:
    if not TYPED_NAME.match(name):
        raise bad_input("BAD_INPUT", f"Cannot read table name {name!r}.",
                        'Use table, schema.table, or "Mixed Case" in quotes.')  # fmt: skip
    parts = re.findall(_PART, name)
    return ".".join(quote_ident(engine, p[1:-1]) if p.startswith('"') else p for p in parts)


class Masker:
    """Every output depends only on the key, the rule and the input value: equal in, equal out."""

    def __init__(self, key: bytes) -> None:
        self.key = key

    def digest(self, rule: MaskRule, value: Any) -> bytes:
        text = value.isoformat() if isinstance(value, (dt.date, dt.datetime)) else str(value)
        return hmac.new(self.key, f"{rule.kind}:{rule.arg}\x00{text}".encode(), "sha256").digest()

    def rng(self, rule: MaskRule, value: Any) -> random.Random:
        return random.Random(int.from_bytes(self.digest(rule, value), "big"))

    def apply(self, rule: MaskRule, value: Any) -> Any:
        if value is None or rule.kind == "keep":
            return value
        if rule.kind == "null":
            return None
        if rule.kind == "redact":
            return rule.arg or "***"
        if rule.kind == "hash":
            return self.digest(rule, value).hex()[: int(rule.arg or 16)]
        if rule.kind == "partial":
            text, keep = str(value), int(rule.arg or 4)
            return "*" * max(0, len(text) - keep) + text[-keep:] if keep else "*" * len(text)
        if rule.kind == "email":
            return f"u_{self.digest(rule, value).hex()[:10]}@example.com"
        if rule.kind == "shift":
            return self.shift(rule, value)
        if rule.kind == "number":
            return self.noise(rule, value)
        return self.fake(rule, value)

    def shift(self, rule: MaskRule, value: Any) -> Any:
        days = int(rule.arg or 30)
        delta = dt.timedelta(days=self.rng(rule, value).randint(-days, days) or 1)
        if isinstance(value, (dt.date, dt.datetime)):
            return value + delta
        try:
            parsed = dt.datetime.fromisoformat(str(value))
        except ValueError:
            return value  # not a date: left as it was, and counted as a warning by the caller
        moved = parsed + delta
        return moved.date().isoformat() if len(str(value)) <= 10 else moved.isoformat(sep=" ")

    def noise(self, rule: MaskRule, value: Any) -> Any:
        if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
            return value
        share = int(rule.arg or 10) / 100
        factor = 1 + self.rng(rule, value).uniform(-share, share)
        if isinstance(value, int):
            return round(value * factor)
        if isinstance(value, Decimal):
            return (value * Decimal(str(factor))).quantize(value) if value.as_tuple().exponent < 0 \
                else Decimal(round(value * Decimal(str(factor))))  # fmt: skip
        return value * factor

    def fake(self, rule: MaskRule, value: Any) -> str:
        rng = self.rng(rule, value)
        kind = rule.arg
        if kind == "first_name":
            return rng.choice(VI_FIRST)
        if kind == "last_name":
            return rng.choice(VI_LAST)
        if kind == "name":
            return f"{rng.choice(VI_LAST)} {rng.choice(VI_MIDDLE)} {rng.choice(VI_FIRST)}"
        if kind == "phone":
            return rng.choice(PHONE_PREFIXES) + f"{rng.randint(0, 9_999_999):07d}"
        if kind == "email":
            return f"user{rng.randint(10_000, 99_999_999)}@example.com"
        if kind == "address":
            city = rng.choice(VI_CITIES)[1]
            return f"{rng.randint(1, 499)} {rng.choice(VI_STREETS)}, {city}"
        if kind == "cccd":
            code = rng.choice(VI_CITIES)[0]
            return f"{code}{rng.randint(0, 3)}{rng.randint(0, 99):02d}{rng.randint(0, 999_999):06d}"
        if kind == "mst":
            while True:
                body = f"{rng.randint(1, 9)}{rng.randint(0, 99_999_999):08d}"
                check = 10 - sum(int(d) * w for d, w in zip(body, MST_WEIGHTS, strict=True)) % 11
                if check <= 9:
                    return body + str(check)
        return f"Công ty TNHH {rng.choice(COMPANY_WORDS)} {rng.randint(1, 999)}"


def plan_rules(columns: list[str], given: dict[str, MaskRule], auto: bool) -> dict[str, MaskRule]:
    lowered = {c.lower(): c for c in columns}
    unknown = [name for name in given if name not in lowered]
    if unknown:
        raise bad_input("BAD_RULE", f"The table has no column {', '.join(unknown)}.",
                        f"Its columns: {', '.join(columns)}.")  # fmt: skip
    plan = {}
    for column in columns:
        rule = given.get(column.lower()) or (auto_rule(column) if auto else None)
        plan[column] = rule or MaskRule("keep")
    return plan


def adapt(engine: str, value: Any) -> Any:
    if engine == "sqlite" and isinstance(value, (dt.date, dt.datetime, Decimal)):
        return value.isoformat(sep=" ") if isinstance(value, dt.datetime) else str(value)
    return value


def python_type(engine: str, values: list[Any]) -> str:
    sample = next((v for v in values if v is not None), "")
    longest = max((len(str(v)) for v in values if v is not None), default=1)
    if isinstance(sample, (bool, int)):
        return {"oracle": "NUMBER(19)", "mssql": "bigint", "mysql": "bigint",
                "postgres": "bigint"}.get(engine, "INTEGER")  # fmt: skip
    if isinstance(sample, (float, Decimal)):
        return {"oracle": "NUMBER", "mssql": "decimal(38,10)", "mysql": "decimal(38,10)",
                "postgres": "numeric"}.get(engine, "NUMERIC")  # fmt: skip
    if isinstance(sample, dt.datetime):
        return {"oracle": "TIMESTAMP", "mssql": "datetime2", "mysql": "datetime(6)",
                "postgres": "timestamp"}.get(engine, "TEXT")  # fmt: skip
    if isinstance(sample, dt.date):
        return "TEXT" if engine == "sqlite" else "DATE"
    size = max(50, min(4000, longest * 2))
    return {"oracle": f"VARCHAR2({size} CHAR)", "mssql": f"nvarchar({size})",
            "mysql": f"varchar({size})", "postgres": "text"}.get(engine, "TEXT")  # fmt: skip


def create_sql(engine: str, table: str, columns: list[str], rows: list[tuple]) -> str:
    parts = [f"  {quote_ident(engine, c)} {python_type(engine, [r[i] for r in rows])}"
             for i, c in enumerate(columns)]  # fmt: skip
    return f"CREATE TABLE {table} (\n" + ",\n".join(parts) + "\n)"


def table_exists(con: Any, table: str) -> bool:
    cursor = con.cursor()
    try:
        cursor.execute(f"SELECT * FROM {table} WHERE 1 = 0")
        return True
    except Exception:  # boundary: any refusal means the table is not usable as named
        with contextlib.suppress(Exception):
            con.rollback()
        return False
    finally:
        cursor.close()


def execute(con: Any, sql: str, rows: list[tuple] | None = None) -> None:
    cursor = con.cursor()
    try:
        if rows is None:
            cursor.execute(sql)
        else:
            cursor.executemany(sql, rows)
    finally:
        cursor.close()


class FileSink:
    def __init__(self, path: Path, columns: list[str], force: bool, stack: Any) -> None:
        if path.exists() and not force:
            raise bad_input("BAD_INPUT", f"{path} exists.", "Add --force to overwrite.")
        self.path, self.columns = path, columns
        self.staged = path.with_name(path.name + ".tmp")
        self.jsonl = path.suffix.lower() in (".jsonl", ".ndjson")
        self.handle = stack.enter_context(self.staged.open("w", encoding="utf-8-sig"
                                                            if not self.jsonl else "utf-8",
                                                            newline=""))  # fmt: skip
        self.writer = None if self.jsonl else csv.writer(self.handle, lineterminator="\n")
        if self.writer:
            self.writer.writerow(columns)

    def write(self, rows: list[tuple]) -> None:
        for row in rows:
            if self.writer:
                self.writer.writerow(["" if v is None else v for v in row])
            else:
                self.handle.write(json.dumps(dict(zip(self.columns, row, strict=True)),
                                             default=str, ensure_ascii=False) + "\n")  # fmt: skip

    def finish(self) -> None:
        self.handle.close()
        os.replace(self.staged, self.path)


class TableSink:
    def __init__(self, con: Any, engine: str, table: str, columns: list[str]) -> None:
        self.con, self.engine, self.table, self.columns = con, engine, table, columns
        names = ", ".join(quote_ident(engine, c) for c in columns)
        marks = ", ".join("?" for _ in columns)
        self.sql = bind(engine, f"INSERT INTO {table} ({names}) VALUES ({marks})")
        self.done = 0

    def write(self, rows: list[tuple]) -> None:
        try:
            execute(self.con, self.sql, [tuple(adapt(self.engine, v) for v in r) for r in rows])
        except Exception as exc:  # boundary: the driver's refusal, reported by row range
            first = (str(exc).strip().splitlines() or [type(exc).__name__])[0]
            raise UtilError(
                "LOAD_FAILED",
                EXIT_FAILED,
                f"Rows {self.done + 1:,}-{self.done + len(rows):,} were refused: {first[:200]}",
                "Nothing was kept; check the target column types.",
            ) from None
        self.done += len(rows)

    def finish(self) -> None:
        self.con.commit()


def show_plan(report: Report, plan: dict[str, MaskRule]) -> None:
    width = max(len(c) for c in plan)
    for column, rule in plan.items():
        report.say(f"  {column:<{width}}  {rule}")


def source_query(engine: str, table: str, where: str | None, limit: int | None) -> str:
    sql = f"SELECT * FROM {table}" + (f" WHERE {where}" if where else "")
    if limit:
        if engine == "oracle":
            sql += f" FETCH FIRST {limit} ROWS ONLY"
        elif engine == "mssql":
            sql = sql.replace("SELECT *", f"SELECT TOP {limit} *", 1)
        else:
            sql += f" LIMIT {limit}"
    return sql


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    env.require("MASKER_SOURCE")
    if not args.table:
        raise bad_input(
            "BAD_INPUT", "Give --table, the source table.", "e.g. --table crm.customers"
        )
    target_url = env.text("MASKER_TARGET")
    if not args.dry_run and not args.output and not (target_url and args.target_table):
        raise bad_input(
            "MISSING_SETTING",
            "Say where the masked copy goes.",
            "Use -o FILE, or MASKER_TARGET with --target-table.",
        )
    key_text = env.secret("MASKER_KEY")
    if not key_text:
        report.warn("MASKER_KEY is empty: tokens differ from any other run, so masked keys will "
                    "not join with tables masked separately.")  # fmt: skip
    masker = Masker(key_text.encode() if key_text else secrets.token_bytes(32))
    rules = parse_rules((args.rule or []) + env.items("MASKER_RULES"))
    timeout = env.seconds("MASKER_TIMEOUT", 15.0)
    batch = env.integer("MASKER_BATCH", 5000, low=1, high=1_000_000)
    source, engine = open_database(ctx, env.text("MASKER_SOURCE"),
                                   env.secret("MASKER_SOURCE_PASSWORD"), timeout)  # fmt: skip
    table = typed_name(engine, args.table)
    cursor = source.cursor()
    ctx.stack.callback(cursor.close)
    cursor.execute(source_query(engine, table, args.where, args.limit))
    columns = [str(d[0]) for d in cursor.description]
    plan = plan_rules(columns, rules, args.auto)
    masked_count = sum(1 for r in plan.values() if r.kind != "keep")
    report.say(f"{engine} {table}: {len(columns)} columns, {masked_count} masked")
    show_plan(report, plan)
    report.result.update({"source": engine, "table": table,
                          "rules": {c: str(r) for c, r in plan.items()}})  # fmt: skip
    order = [plan[c] for c in columns]

    def mask(row: tuple) -> tuple:
        return tuple(masker.apply(rule, value) for rule, value in zip(order, row, strict=True))

    if args.dry_run:
        sample = [mask(tuple(r)) for r in cursor.fetchmany(5)]
        report.say("sample of masked rows:")
        for row in sample:
            report.say("  " + " | ".join("" if v is None else str(v) for v in row))
        report.result.update({"sample": [dict(zip(columns, r, strict=True)) for r in sample],
                              "copied": 0})  # fmt: skip
        return
    first = [mask(tuple(r)) for r in cursor.fetchmany(batch)]
    if args.output:
        sink: Any = FileSink(Path(args.output).expanduser(), columns, args.force, ctx.stack)
    else:
        target, target_engine = open_database(ctx, target_url,
                                              env.secret("MASKER_TARGET_PASSWORD"), timeout,
                                              write=True)  # fmt: skip
        target_table = typed_name(target_engine, args.target_table)
        if not table_exists(target, target_table):
            if not args.create:
                raise bad_input("NO_TABLE", f"{target_table} does not exist on the target.",
                                "Add --create.")  # fmt: skip
            execute(target, create_sql(target_engine, target_table, columns, first))
        elif args.truncate:
            execute(target, f"DELETE FROM {target_table}")
        sink = TableSink(target, target_engine, target_table, columns)
    copied = 0
    rows = first
    try:
        while rows:
            sink.write(rows)
            copied += len(rows)
            report.say(f"  {copied:,} rows")
            rows = [mask(tuple(r)) for r in cursor.fetchmany(batch)]
        sink.finish()
    except BaseException:
        if isinstance(sink, TableSink):
            with contextlib.suppress(Exception):
                sink.con.rollback()
        raise
    report.result["copied"] = copied
    report.say(f"copied {copied:,} masked rows")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--table", help="source table, such as crm.customers")
    parser.add_argument("--rule", action="append", metavar="COLUMN=RULE",
                        help="mask a column: keep, null, redact[:TEXT], hash[:LEN], partial[:KEEP],"
                             " email, fake:KIND, shift[:DAYS], number[:PCT]")  # fmt: skip
    parser.add_argument(
        "--auto",
        action="store_true",
        help="pick rules from column names (email, phone, cccd, ten, ...)",
    )
    parser.add_argument("--where", help="copy only rows matching this SQL condition")
    parser.add_argument("--limit", type=int, help="copy at most this many rows")
    parser.add_argument("--target-table", help="table on MASKER_TARGET to fill")
    parser.add_argument("--create", action="store_true", help="create the target table if missing")
    parser.add_argument("--truncate", action="store_true", help="empty the target table first")
    parser.add_argument("-o", "--output", help="write a CSV or JSON lines file instead")
    parser.add_argument("--force", action="store_true", help="overwrite the output file")
    parser.add_argument("--dry-run", action="store_true", help="show the plan and 5 masked rows")


def check_offline(report: Report) -> None:
    for module in ("oracledb", "psycopg", "pymysql", "pymssql"):
        need(module)
    masker = Masker(b"self-test")
    rule = parse_rule("fake:phone")
    assert masker.apply(rule, "0901234567") == masker.apply(rule, "0901234567")
    report.say("drivers and masking: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Masker: copy a table with personal data masked consistently.",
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
