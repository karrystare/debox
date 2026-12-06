"""Table checksum.

Proves that a migration copied a table exactly: reads the table on the source and on the target
database, hashes every row after putting each value in one canonical text form, and compares.
The canonical form makes values that mean the same thing equal across engines (Oracle NUMBER
1.50 and PostgreSQL numeric 1.5, Oracle DATE at midnight and a PostgreSQL date, true and 1), so
Oracle can be compared with PostgreSQL, MySQL, SQL Server or SQLite. Rows are spread over
buckets by their key, so when something differs a second pass names the changed, missing and
extra rows by key. Only SELECT statements run; nothing is written.

Run it with::

    uv run tablechecksum.py
    uv run tablechecksum.py --tables sales.orders:order_id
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

import hashlib  # noqa: E402
import sqlite3  # noqa: E402
import uuid  # noqa: E402
from datetime import UTC, date, datetime, timedelta  # noqa: E402
from datetime import time as dtime  # noqa: E402
from decimal import Decimal, InvalidOperation  # noqa: E402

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
NULL = "\x00N"
SEP = "\x1f"
BATCH = 5000
DETAIL_LIMIT = 200_000  # keys kept per side in the second pass
_NAME = re.compile(r"^[A-Za-z_][\w$#]*(\.[A-Za-z_][\w$#]*){0,2}$")

EXAMPLES = (
    ("uv run tablechecksum.py", "every table in TABLECHECKSUM_TABLES"),
    ("uv run tablechecksum.py --tables sales.orders:order_id", "one table, keyed"),
    ("uv run tablechecksum.py --tables hr.emp=public.emp:emp_id --json", "renamed on the target"),
)

ERRORS = (
    ("MISSING_SETTING", 2, "Source, target or tables are not set.", "Edit .env."),
    (
        "BAD_URL",
        2,
        "A database URL is not one of the supported kinds.",
        "See the URL examples in .env.",
    ),
    ("BAD_TABLE", 2, "A table entry could not be read.", "Use table[=target_table][:key1+key2]."),
    ("FILE_NOT_FOUND", 2, "A SQLite file does not exist.", "Check the path after sqlite:///."),
    (
        "NO_TABLE",
        2,
        "A table does not exist (or this login cannot see it).",
        "Check the name and grants.",
    ),
    ("NO_KEY", 2, "A key column is missing from a table.", "The message lists the columns."),
    (
        "LOGIN_FAILED",
        3,
        "The database refused the user or password.",
        "Check the URL user and the password.",
    ),
    (
        "UNREACHABLE",
        1,
        "The database did not answer.",
        "Check host, port and firewall (try portscan).",
    ),
    ("MISMATCH", 1, "At least one table differs.", "See the named rows; compare them by key."),
)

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
class Options:
    trim: bool = False
    empty_is_null: bool = False


@dataclass(frozen=True)
class Target:
    engine: str
    host: str
    port: int
    database: str
    user: str
    password: str | None
    path: Path | None = None


@dataclass(frozen=True)
class TableSpec:
    source: str
    target: str
    keys: tuple[str, ...]


def _number(value: Decimal) -> str:
    if not value.is_finite():
        return str(value)
    text = format(value.normalize(), "f")
    return "0" if text in ("-0", "0") else text


def canonical(value: Any, options: Options) -> str:
    """One text form per meaning, the same whichever driver returned the value."""
    if value is None:
        return NULL
    if hasattr(value, "read") and callable(value.read):  # Oracle LOB
        value = value.read()
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, Decimal):
        return _number(value)
    if isinstance(value, float):
        try:
            return _number(Decimal(repr(value)))
        except InvalidOperation:
            return repr(value)
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            value = value.astimezone(UTC).replace(tzinfo=None)
        if value.time() == dtime(0):
            return value.date().isoformat()
        return value.isoformat(sep=" ", timespec="microseconds").rstrip("0").rstrip(".")
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, dtime):
        return value.isoformat(timespec="microseconds").rstrip("0").rstrip(".")
    if isinstance(value, timedelta):
        return _number(Decimal(str(value.total_seconds())))
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, uuid.UUID):
        return str(value)
    text = str(value)
    if options.trim:
        text = text.rstrip(" ")
    if options.empty_is_null and text == "":
        return NULL
    return text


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


def parse_tables(items: list[str]) -> list[TableSpec]:
    specs: list[TableSpec] = []
    for item in items:
        names, _, keys = item.partition(":")
        source, _, target = names.partition("=")
        source, target = source.strip(), (target.strip() or source.strip())
        key_list = tuple(k.strip() for k in keys.split("+") if k.strip())
        if not (_NAME.match(source) and _NAME.match(target)) or not all(
            re.fullmatch(r"[\w$#]+", k) for k in key_list
        ):
            raise bad_input("BAD_TABLE", f"Cannot read table entry {item!r}.")
        specs.append(TableSpec(source, target, key_list))
    return specs


def columns_of(con: Any, table: str) -> list[str]:
    cursor = con.cursor()
    try:
        cursor.execute(f"select * from {table} where 1 = 0")
        names = [d[0] for d in cursor.description]
        cursor.fetchall()
        return names
    finally:
        cursor.close()


def rows_of(con: Any, sql: str) -> Any:
    cursor = con.cursor()
    try:
        with contextlib.suppress(AttributeError, TypeError):
            cursor.arraysize = BATCH
        cursor.execute(sql)
        while batch := cursor.fetchmany(BATCH):
            yield from batch
    finally:
        cursor.close()


@dataclass
class Side:
    rows: int = 0
    buckets: dict[int, tuple[int, int]] = field(default_factory=dict)


def _digest(parts: list[str]) -> bytes:
    return hashlib.blake2b(
        SEP.join(parts).encode("utf-8", "surrogatepass"), digest_size=16
    ).digest()


def scan(
    con: Any,
    sql: str,
    key_at: list[int],
    options: Options,
    buckets: int,
    keep: set[int] | None = None,
) -> tuple[Side, dict[str, bytes]]:
    """Bucket sums of row hashes; with ``keep``, also key -> row hash for those buckets."""
    side = Side()
    kept: dict[str, bytes] = {}
    for row in rows_of(con, sql):
        values = [canonical(v, options) for v in row]
        row_hash = _digest(values)
        key_values = [values[i] for i in key_at] if key_at else values
        bucket = int.from_bytes(_digest(key_values)[:4], "big") % buckets
        side.rows += 1
        count, total = side.buckets.get(bucket, (0, 0))
        side.buckets[bucket] = (count + 1, (total + int.from_bytes(row_hash, "big")) % 2**128)
        if keep is not None and bucket in keep and key_at and len(kept) < DETAIL_LIMIT:
            kept[SEP.join(key_values)] = row_hash
    return side, kept


def _key_text(keys: list[str], packed: str) -> str:
    values = ["NULL" if v == NULL else v for v in packed.split(SEP)]
    return ", ".join(f"{k}={v}" for k, v in zip(keys, values, strict=True))


def compare_table(
    spec: TableSpec,
    cons: dict[str, Any],
    engines: dict[str, str],
    ignore: set[str],
    options: Options,
    buckets: int,
    show: int,
    report: Report,
) -> dict[str, Any]:
    names = {"source": spec.source, "target": spec.target}
    found = {side: columns_of(cons[side], names[side]) for side in names}
    lower = {side: {c.lower(): c for c in cols} for side, cols in found.items()}
    shared = sorted(set(lower["source"]) & set(lower["target"]) - ignore)
    for side, other in (("source", "target"), ("target", "source")):
        extra = sorted(set(lower[side]) - set(lower[other]) - ignore)
        if extra:
            report.warn(f"{spec.source}: columns only on the {side}: {', '.join(extra)}.")
    keys = [k.lower() for k in spec.keys]
    missing = [k for k in keys if k not in shared]
    if missing:
        raise bad_input(
            "NO_KEY",
            f"{spec.source}: no key column {', '.join(missing)} on both sides; "
            f"shared columns: {', '.join(shared)}.",
        )
    key_at = [shared.index(k) for k in keys]
    sqls = {
        side: "select "
        + ", ".join(quote_ident(engines[side], lower[side][c]) for c in shared)
        + f" from {names[side]}"
        for side in names
    }
    scans = {side: scan(cons[side], sqls[side], key_at, options, buckets)[0] for side in names}
    source, target = scans["source"], scans["target"]
    bad = {
        b
        for b in set(source.buckets) | set(target.buckets)
        if source.buckets.get(b) != target.buckets.get(b)
    }
    result: dict[str, Any] = {
        "source": spec.source,
        "target": spec.target,
        "key": keys,
        "columns": shared,
        "source_rows": source.rows,
        "target_rows": target.rows,
        "match": not bad,
        "buckets_differing": len(bad),
    }
    if bad and key_at:
        kept = {
            side: scan(cons[side], sqls[side], key_at, options, buckets, keep=bad)[1]
            for side in names
        }
        src, dst = kept["source"], kept["target"]
        result["changed"] = [
            _key_text(keys, k) for k in sorted(src.keys() & dst.keys()) if src[k] != dst[k]
        ][:show]
        result["missing_in_target"] = [_key_text(keys, k) for k in sorted(src.keys() - dst.keys())][
            :show
        ]
        result["extra_in_target"] = [_key_text(keys, k) for k in sorted(dst.keys() - src.keys())][
            :show
        ]
        if max(len(src), len(dst)) >= DETAIL_LIMIT:
            report.warn(f"{spec.source}: too many differing rows to name them all.")
    return result


def show_table(result: dict[str, Any], report: Report) -> None:
    status = "match" if result["match"] else "DIFFERENT"
    name = (
        result["source"]
        if result["source"] == result["target"]
        else (f"{result['source']} -> {result['target']}")
    )
    report.say(
        f"[{status}] {name}: {result['source_rows']:,} / {result['target_rows']:,} rows, "
        f"{len(result['columns'])} columns"
    )
    for label in ("changed", "missing_in_target", "extra_in_target"):
        for key in result.get(label, []):
            report.say(f"    {label.replace('_', ' ')}: {key}")


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    tables_raw = args.tables.split(",") if args.tables else env.items("TABLECHECKSUM_TABLES")
    env.require("TABLECHECKSUM_SOURCE", "TABLECHECKSUM_TARGET")
    if not tables_raw:
        raise bad_input("MISSING_SETTING", "Missing settings: TABLECHECKSUM_TABLES.", "Edit .env.")
    specs = parse_tables([t for t in tables_raw if t.strip()])
    timeout = env.seconds("TABLECHECKSUM_TIMEOUT", 15.0)
    targets = {
        side: parse_url(
            env.text(f"TABLECHECKSUM_{side.upper()}"),
            env.secret(f"TABLECHECKSUM_{side.upper()}_PASSWORD"),
        )
        for side in ("source", "target")
    }
    for target in targets.values():
        report.add_secret(target.password)
    options = Options(
        trim=env.boolean("TABLECHECKSUM_TRIM", False),
        empty_is_null=env.boolean("TABLECHECKSUM_EMPTY_IS_NULL", False),
    )
    buckets = env.integer("TABLECHECKSUM_BUCKETS", 256, 1, 1_000_000)
    show = env.integer("TABLECHECKSUM_SHOW", 20, 0, 100_000)
    ignore = {c.lower() for c in env.items("TABLECHECKSUM_IGNORE")}
    cons: dict[str, Any] = {}
    for side, target in targets.items():
        cons[side] = connect(target, timeout)
        ctx.stack.callback(cons[side].close)
    engines = {side: t.engine for side, t in targets.items()}
    report.say(f"source {engines['source']}, target {engines['target']}")
    results = []
    for spec in specs:
        result = compare_table(spec, cons, engines, ignore, options, buckets, show, report)
        results.append(result)
        show_table(result, report)
    report.result.update(
        {"source": engines["source"], "target": engines["target"], "tables": results}
    )
    differing = [r["source"] for r in results if not r["match"]]
    if differing:
        raise UtilError(
            "MISMATCH",
            EXIT_FAILED,
            f"{len(differing)} of {len(results)} tables differ: {', '.join(differing)}.",
            "See the named rows; options TRIM and EMPTY_IS_NULL cover CHAR padding and Oracle ''.",
        )


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--tables", help="table[=target_table][:key1+key2], comma-separated (TABLECHECKSUM_TABLES)"
    )


def check_offline(report: Report) -> None:
    assert canonical(Decimal("1.50"), Options()) == canonical(1.5, Options()) == "1.5"
    for module in ("oracledb", "psycopg", "pymysql", "pymssql"):
        need(module)
    report.say("canonical values: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Table checksum: prove a migrated table matches its source, row by row.",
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
