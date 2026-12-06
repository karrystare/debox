"""Fixed-width.

Turns a fixed-width extract (mainframe, core banking, old batch jobs) into CSV or Parquet. The
columns come from a small layout CSV: a name, a 1-based start, a length (or an end), and a type:
``text`` (trimmed), ``int``, ``decimal`` with implied decimals (``scale`` 2 reads ``0001234`` as
12.34), or ``date`` (``YYYYMMDD`` unless ``format`` says otherwise). Lines that are too short,
too long, or hold a value that does not fit their type go to a rejects file with their line
number, and the rest are converted. Positions count characters, which for single-byte encodings
such as cp1258 are bytes.

Run it with::

    uv run fixedwidth.py GL0512.DAT --layout gl.csv --out gl.parquet
    uv run fixedwidth.py CUST.TXT --layout cust.csv --out cust.csv --encoding cp1258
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

import codecs  # noqa: E402
import csv  # noqa: E402
import datetime as dt  # noqa: E402
import tempfile  # noqa: E402
import unicodedata  # noqa: E402
from decimal import Decimal, InvalidOperation  # noqa: E402

TYPES = ("text", "int", "decimal", "date")
SQL_TYPES = {"text": "VARCHAR", "int": "BIGINT", "date": "DATE"}
DATE_TOKENS = (("YYYY", "%Y"), ("YY", "%y"), ("MM", "%m"), ("DD", "%d"))

EXAMPLES = (
    ("uv run fixedwidth.py GL.DAT --layout gl.csv --out gl.parquet", "to Parquet"),
    ("uv run fixedwidth.py CUST.TXT --layout cust.csv --out cust.csv --encoding cp1258",
     "old Vietnamese encoding"),
    ("uv run fixedwidth.py X.DAT --layout x.csv --out x.csv --skip 1 --pad", "header, short lines"),
)  # fmt: skip

ERRORS = (
    ("MISSING_INPUT", 2, "No data file, layout or output given.", "See the examples."),
    ("FILE_NOT_FOUND", 2, "The data or layout file does not exist.", "Check the path."),
    ("BAD_LAYOUT", 2, "The layout has a missing, bad or overlapping column.", "Read the message."),
    ("BAD_SETTING", 2, "A setting cannot be used.", "Check --out and --encoding."),
    ("OUTPUT_EXISTS", 2, "The output already exists.", "Add --force to replace it."),
    ("SOME_REJECTED", 1, "Some lines went to the rejects file.", "Open it; each has its line."),
)


@dataclass(frozen=True)
class Column:
    name: str
    start: int  # 0-based
    end: int  # exclusive
    kind: str
    scale: int = 0
    date_format: str = "%Y%m%d"

    def sql_type(self) -> str:
        return f"DECIMAL(38,{self.scale})" if self.kind == "decimal" else SQL_TYPES[self.kind]


def date_pattern(text: str) -> str:
    pattern = text or "YYYYMMDD"
    for token, code in DATE_TOKENS:
        pattern = pattern.replace(token, code)
    return pattern


def layout_column(row: dict[str, str], number: int) -> Column:
    def cell(key: str) -> str:
        return (row.get(key) or "").strip()

    name = cell("name")
    where = f"layout row {number}"
    if not name:
        raise bad_input("BAD_LAYOUT", f"{where}: no name.")
    kind = (cell("type") or "text").lower()
    if kind not in TYPES:
        raise bad_input("BAD_LAYOUT", f"{where} ({name}): type must be one of {', '.join(TYPES)}.")
    try:
        start = int(cell("start"))
        end = int(cell("end")) if cell("end") else start + int(cell("length")) - 1
        scale = int(cell("scale") or 0)
    except ValueError:
        raise bad_input("BAD_LAYOUT", f"{where} ({name}): start and length (or end) must be "
                        "whole numbers.") from None  # fmt: skip
    if start < 1 or end < start or not 0 <= scale <= 18:
        raise bad_input("BAD_LAYOUT", f"{where} ({name}): start {start}, end {end}, scale {scale} "
                        "do not make a column.")  # fmt: skip
    return Column(name, start - 1, end, kind, scale, date_pattern(cell("format")))


def read_layout(path: Path) -> list[Column]:
    if not path.is_file():
        raise bad_input("FILE_NOT_FOUND", f"Layout {path} does not exist.")
    with path.open(encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    fields = [layout_column({k.strip().lower(): v for k, v in r.items() if k}, i)
              for i, r in enumerate(rows, 2)]  # fmt: skip
    if not fields:
        raise bad_input("BAD_LAYOUT", f"{path} has no columns.", "Header: name,start,length,type")
    names = [f.name for f in fields]
    if len(set(names)) != len(names):
        raise bad_input("BAD_LAYOUT", "Column names repeat in the layout.")
    ordered = sorted(fields, key=lambda f: f.start)
    for left, right in zip(ordered, ordered[1:], strict=False):
        if right.start < left.end:
            raise bad_input("BAD_LAYOUT", f"{left.name} ({left.start + 1}-{left.end}) overlaps "
                            f"{right.name} ({right.start + 1}-{right.end}).")  # fmt: skip
    return fields


def convert_value(column: Column, raw: str) -> str | None:
    text = unicodedata.normalize("NFC", raw.strip())
    if column.kind == "text":
        return text
    if not text:
        return None
    if column.kind == "date":
        if set(text) <= {"0"}:
            return None  # all-zero dates mean "no date" in most of these systems
        return dt.datetime.strptime(text, column.date_format).date().isoformat()
    sign = -1 if text.endswith("-") or text.startswith("-") else 1
    digits = text.strip("+-").strip()
    if column.kind == "int":
        if not digits.isdigit():
            raise ValueError(text)
        return str(sign * int(digits))
    try:
        number = Decimal(digits)
    except InvalidOperation:
        raise ValueError(text) from None
    if "." not in digits:
        number = number.scaleb(-column.scale)
    return str(sign * number)


def parse_line(fields: list[Column], line: str, width: int, pad: bool) -> list[str | None]:
    if len(line) > width and line[width:].strip():
        raise ValueError(f"line is {len(line)} characters, the layout ends at {width}")
    if len(line) < width:
        if not pad:
            raise ValueError(f"line is {len(line)} characters, the layout needs {width}")
        line = line.ljust(width)
    values = []
    for column in fields:
        try:
            values.append(convert_value(column, line[column.start : column.end]))
        except ValueError:
            raise ValueError(f"{column.name}: {line[column.start : column.end]!r} is not a "
                             f"{column.kind}") from None  # fmt: skip
    return values


def stage(out: Path) -> Path:
    fd, name = tempfile.mkstemp(dir=out.parent, prefix=f".{out.stem}-", suffix=out.suffix)
    os.close(fd)
    return Path(name)


def to_parquet(fields: list[Column], csv_path: Path, out: Path) -> None:
    duckdb = need("duckdb")
    columns = ", ".join(f"'{f.name.replace(chr(39), chr(39) * 2)}': '{f.sql_type()}'"
                        for f in fields)  # fmt: skip
    con = duckdb.connect()
    try:
        source = str(csv_path).replace("'", "''")
        target = str(out).replace("'", "''")
        con.execute(
            f"COPY (SELECT * FROM read_csv('{source}', header=true, columns={{{columns}}}, "
            f"delimiter=',', quote='\"')) TO '{target}' (FORMAT parquet)"
        )
    finally:
        con.close()


def settings(ctx: Ctx) -> tuple[Path, Path, Path, Path, str]:
    env, args = ctx.env, ctx.args
    data = args.file or env.text("FIXEDWIDTH_FILE")
    layout = args.layout or env.text("FIXEDWIDTH_LAYOUT")
    target = args.out or env.text("FIXEDWIDTH_OUT")
    if not data or not layout or not target:
        raise bad_input("MISSING_INPUT", "Name the data file, --layout and --out.",
                        "uv run fixedwidth.py DATA --layout layout.csv --out data.csv")  # fmt: skip
    out = Path(target).expanduser()
    if out.suffix.lower() not in (".csv", ".parquet"):
        raise bad_input("BAD_SETTING", "--out must end in .csv or .parquet.")
    rejects = Path(args.rejects or env.text("FIXEDWIDTH_REJECTS") or f"{out}.rejects.txt")
    encoding = args.encoding or env.text("FIXEDWIDTH_ENCODING") or "utf-8"
    try:
        codecs.lookup(encoding)
    except LookupError:
        raise bad_input("BAD_SETTING", f"Unknown encoding {encoding!r}.") from None
    source = Path(data).expanduser()
    if not source.is_file():
        raise bad_input("FILE_NOT_FOUND", f"{source} does not exist.")
    for path in (out, rejects):
        if path.exists() and not args.force:
            raise bad_input("OUTPUT_EXISTS", f"{path} already exists.", "Add --force.")
    return source, Path(layout).expanduser(), out, rejects, encoding


def work(ctx: Ctx) -> None:
    args, report = ctx.args, ctx.report
    source, layout, out, rejects, encoding = settings(ctx)
    fields = read_layout(layout)
    width = max(f.end for f in fields)
    skip = args.skip or ctx.env.integer("FIXEDWIDTH_SKIP", 0, 0, 1000)
    out.parent.mkdir(parents=True, exist_ok=True)
    rows_path = stage(out.with_suffix(".csv"))
    ctx.stack.callback(rows_path.unlink, missing_ok=True)
    rejects_path = stage(rejects)
    ctx.stack.callback(rejects_path.unlink, missing_ok=True)
    good = bad = 0
    with (
        source.open(encoding=encoding, errors="replace", newline="") as lines,
        rows_path.open("w", encoding="utf-8", newline="") as rows_file,
        rejects_path.open("w", encoding="utf-8", newline="") as rejects_file,
    ):
        writer = csv.writer(rows_file)
        writer.writerow([f.name for f in fields])
        for number, raw in enumerate(lines, 1):
            line = raw.rstrip("\r\n")
            if number <= skip or not line.strip():
                continue
            try:
                writer.writerow(parse_line(fields, line, width, args.pad))
                good += 1
            except ValueError as exc:
                bad += 1
                rejects_file.write(f"{number}\t{exc}\t{line}\n")
    if out.suffix.lower() == ".parquet":
        staged = stage(out)
        ctx.stack.callback(staged.unlink, missing_ok=True)
        staged.unlink()  # DuckDB's COPY wants to create the file itself
        to_parquet(fields, rows_path, staged)
        os.replace(staged, out)
    else:
        os.replace(rows_path, out)
    if bad:
        os.replace(rejects_path, rejects)
    report.result.update({"file": str(source), "output": str(out), "columns": len(fields),
                          "rows": good, "rejected": bad,
                          "rejects": str(rejects) if bad else None})  # fmt: skip
    report.say(f"{source} -> {out}: {good:,} rows, {len(fields)} columns")
    if bad:
        raise UtilError("SOME_REJECTED", EXIT_FAILED,
                        f"{bad:,} lines rejected, written to {rejects}.",
                        "Each line there starts with its line number and the reason.")  # fmt: skip


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", nargs="?", help="the fixed-width file (FIXEDWIDTH_FILE)")
    parser.add_argument("--layout", help="layout CSV: name,start,length|end,type,scale,format")
    parser.add_argument("--out", help="output .csv or .parquet (FIXEDWIDTH_OUT)")
    parser.add_argument("--rejects", help="rejects file (default: <out>.rejects.txt)")
    parser.add_argument("--encoding", help="input encoding, e.g. cp1258 (default utf-8)")
    parser.add_argument("--skip", type=int, help="header lines to skip")
    parser.add_argument("--pad", action="store_true", help="accept short lines, padded")
    parser.add_argument("--force", action="store_true", help="replace existing outputs")


def check_offline(report: Report) -> None:
    duckdb = need("duckdb")
    column = Column("amt", 0, 7, "decimal", 2)
    assert convert_value(column, "0001234") == "12.34"
    report.say(f"duckdb {duckdb.__version__}: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Fixed-width: a fixed-width extract to CSV or Parquet.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
