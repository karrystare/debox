"""PII scan.

Looks at every column of a CSV, Parquet, JSON or Excel file and says which ones hold personal
data: e-mail addresses, Vietnamese mobile numbers, CCCD (12-digit citizen ID) and CMND (9-digit
old ID) numbers, tax codes (MST, with their check digit), and payment card numbers (with the
Luhn check), plus columns whose names say so (ho_ten, dia_chi, ngay_sinh...). Examples are
masked, so the report can go to a ticket. Use it before sharing an extract or loading it into a
less protected environment.

Run it with::

    uv run piiscan.py customers.csv
    uv run piiscan.py 'extract/*.parquet' --sample 5000 --json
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
import gzip  # noqa: E402
import shutil  # noqa: E402
import tempfile  # noqa: E402
import unicodedata  # noqa: E402

# --- data reader: CSV, Parquet, JSON and Excel into DuckDB (same shape in every data utility) ---
CSV_SUFFIXES = (".csv", ".tsv", ".txt", ".psv", ".dat")
JSON_SUFFIXES = (".json", ".jsonl", ".ndjson")
EXCEL_SUFFIXES = (".xlsx", ".xlsm")
PARQUET_SUFFIXES = (".parquet", ".pq")
FORMATS = ("csv", "parquet", "json", "excel")


def kind_of(path: str, forced: str | None = None) -> str:
    if forced:
        return forced
    name = path.lower().removesuffix(".gz").removesuffix(".zst")
    suffix = "." + name.rsplit(".", 1)[-1] if "." in name else ""
    if suffix in PARQUET_SUFFIXES:
        return "parquet"
    if suffix in JSON_SUFFIXES:
        return "json"
    if suffix in EXCEL_SUFFIXES:
        return "excel"
    if suffix in (".avro", ".orc", ".xls"):
        raise bad_input("UNSUPPORTED_FORMAT", f"{suffix} files are not read; convert them first.")
    return "csv"


def scratch(ctx: Ctx) -> Path:
    folder = Path(tempfile.mkdtemp(prefix=f"{SCRIPT_NAME}-"))
    ctx.stack.callback(shutil.rmtree, folder, True)
    return folder


def excel_to_csv(path: Path, sheet: str | None, folder: Path) -> Path:
    openpyxl = need("openpyxl")
    book = openpyxl.load_workbook(path, read_only=True, data_only=True)
    try:
        chosen = sheet or book.sheetnames[0]
        if chosen not in book.sheetnames:
            raise bad_input(
                "NO_SHEET", f"No sheet {chosen!r}; it has {', '.join(book.sheetnames)}."
            )
        target = folder / f"{path.stem}.csv"
        with target.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            width = 0
            for row in book[chosen].iter_rows(values_only=True):
                width = width or len(row)  # read-only mode drops empty trailing cells: pad back
                cells = ["" if v is None else v for v in row]
                writer.writerow(cells + [""] * (width - len(cells)))
        return target
    finally:
        book.close()


def to_utf8(path: Path, encoding: str, folder: Path) -> Path:
    """DuckDB reads UTF-8 CSV; Python knows every codec (cp1258, latin-1, utf-16...)."""
    try:
        codecs.lookup(encoding)
    except LookupError:
        raise bad_input("BAD_SETTING", f"Unknown encoding {encoding!r}.") from None
    target = folder / path.name.removesuffix(".gz")
    opener = gzip.open if path.suffix == ".gz" else open
    with (
        opener(path, "rt", encoding=encoding, errors="replace", newline="") as src,
        target.open("w", encoding="utf-8", newline="") as dst,
    ):
        for line in src:  # cp1258 keeps tones as combining marks: compose them (NFC)
            dst.write(unicodedata.normalize("NFC", line))
    return target


def open_source(
    ctx: Ctx,
    con: Any,
    target: str,
    *,
    fmt: str | None = None,
    sheet: str | None = None,
    encoding: str | None = None,
    delimiter: str | None = None,
) -> Any:
    """A DuckDB relation over a file or a quoted glob."""  # fmt: skip
    path = Path(target).expanduser()
    is_glob = any(ch in target for ch in "*?[")
    if not is_glob and not path.is_file():
        raise bad_input("FILE_NOT_FOUND", f"{target} does not exist or is not a file.")
    kind = kind_of(target, fmt)
    source = str(path)
    try:
        if kind == "excel":
            sheet_csv = excel_to_csv(path, sheet, scratch(ctx))
            return con.read_csv(str(sheet_csv), delimiter=",", header=True, quotechar='"')
        if kind == "parquet":
            return con.read_parquet(source)
        if kind == "json":
            return con.read_json(source)
        if encoding and encoding.lower().replace("-", "").replace("_", "") not in (
            "utf8",
            "utf8sig",
        ):
            if is_glob:
                raise bad_input("BAD_SETTING", "--encoding works on one file, not a glob.")
            source = str(to_utf8(path, encoding, scratch(ctx)))
        options = {"delimiter": delimiter} if delimiter else {}
        return con.read_csv(source, **options)
    except UtilError:
        raise
    except Exception as exc:  # noqa: BLE001 - DuckDB errors become one clear message
        first = (str(exc).splitlines() or [type(exc).__name__])[0]
        if "No files found" in first:
            raise bad_input("FILE_NOT_FOUND", f"{target} matches no file.") from None
        raise bad_input(
            "UNREADABLE",
            f"Could not read {target} as {kind}: {first[:300]}",
            "Check the extension or --format; for old CSV exports try --encoding cp1258.",
        ) from None


def query(con: Any, sql: str, params: list[Any] | None = None) -> list[tuple]:
    """Run on its own cursor and read every row (DuckDB 2 refuses unfinished results)."""
    cursor = con.cursor()
    try:
        return cursor.execute(sql, params or []).fetchall()
    finally:
        cursor.close()


def quote_name(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def add_reader_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--format", choices=FORMATS, help="override the file extension")
    parser.add_argument("--sheet", help="Excel sheet (default the first)")
    parser.add_argument("--encoding", help="CSV encoding, e.g. cp1258, latin-1, utf-16")
    parser.add_argument("--delimiter", help="CSV delimiter when the guess is wrong, e.g. ';'")


def source_from_args(ctx: Ctx, con: Any, target: str) -> Any:
    a = ctx.args
    return open_source(ctx, con, target, fmt=a.format, sheet=a.sheet, encoding=a.encoding,
                       delimiter=a.delimiter)  # fmt: skip


# --- data reader: end ---


EMAIL = re.compile(r"^[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
PHONE = re.compile(r"^(?:\+?84|0)(?:3|5|7|8|9)\d{8}$")
MST_WEIGHTS = (31, 29, 23, 19, 17, 13, 7, 5, 3)
NAME_HINTS = (
    (r"e?mail", "email"),
    (r"phone|mobile|sdt|so_?dien_?thoai|dien_?thoai|tel\b", "phone"),
    (r"cccd|cmnd|cmt|id_?card|national_?id|passport|ho_?chieu", "national id"),
    (r"ho_?ten|full_?name|ten_?khach|customer_?name", "person name"),
    (r"dia_?chi|address|addr\b", "address"),
    (r"ngay_?sinh|dob|birth", "date of birth"),
    (r"\bmst\b|ma_?so_?thue|tax", "tax code"),
    (r"card|the_?tin_?dung|pan\b", "card"),
    (r"stk|so_?tai_?khoan|account_?n(o|um)|iban", "bank account"),
)

EXAMPLES = (
    ("uv run piiscan.py customers.csv", "every column"),
    ("uv run piiscan.py extract.parquet --sample 5000", "look at 5,000 rows"),
    ("uv run piiscan.py book.xlsx --sheet KH --threshold 0.3", "flag at 30% matches"),
    ("uv run piiscan.py data.csv --json > pii.json", "as JSON for a ticket"),
)

ERRORS = (
    ("MISSING_INPUT", 2, "No file given.", "uv run piiscan.py <file>"),
    ("FILE_NOT_FOUND", 2, "The file (or glob) matches nothing.", "Check the path; quote globs."),
    ("UNREADABLE", 2, "The file could not be parsed.", "Try --format or --encoding."),
    ("UNSUPPORTED_FORMAT", 2, "Avro, ORC and .xls are not read.", "Convert the file first."),
    ("NO_SHEET", 2, "No sheet with that name.", "The message lists the sheets."),
    ("BAD_SETTING", 2, "A setting cannot be used.", "Check --sample and --threshold."),
    ("FOUND", 1, "Columns with personal data were found.", "Mask or drop them before sharing."),
)


def digits(value: str) -> str:
    return re.sub(r"[\s.\-()]", "", value)


def luhn(number: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def mst_ok(value: str) -> bool:
    """Vietnamese tax code: 10 digits (or 10-3 for branches) with a mod-11 check digit."""
    match = re.fullmatch(r"(\d{10})(?:-\d{3})?", value)
    if not match:
        return False
    body = match.group(1)
    check = 10 - sum(int(d) * w for d, w in zip(body[:9], MST_WEIGHTS, strict=True)) % 11
    return check < 10 and check == int(body[9])


def cccd_ok(value: str) -> bool:
    """12 digits: province (001-096), century and sex (0-9), year, then a serial."""
    return len(value) == 12 and value.isdigit() and 1 <= int(value[:3]) <= 96


def kinds(value: str) -> list[str]:
    text = value.strip()
    found = []
    if EMAIL.match(text):
        found.append("email")
    plain = digits(text)
    if not plain.lstrip("+").isdigit():
        return found
    if PHONE.match(plain):
        found.append("phone")
    if cccd_ok(plain):
        found.append("cccd")
    if len(plain) == 9 and text.isdigit():
        found.append("cmnd")
    if mst_ok(text):
        found.append("tax code")
    if 13 <= len(plain) <= 19 and luhn(plain):
        found.append("card")
    return found


def mask(value: str) -> str:
    text = value.strip()
    if "@" in text:
        user, _, domain = text.partition("@")
        return f"{user[:1]}***@{domain}"
    return text[:2] + "*" * max(len(text) - 4, 1) + text[-2:] if len(text) > 4 else "****"


def hint(name: str) -> str | None:
    lowered = name.lower()
    return next((label for pattern, label in NAME_HINTS if re.search(pattern, lowered)), None)


def scan_column(values: list[str], threshold: float) -> dict[str, Any]:
    counts: dict[str, int] = {}
    examples: dict[str, str] = {}
    for value in values:
        for kind in kinds(value):
            counts[kind] = counts.get(kind, 0) + 1
            examples.setdefault(kind, mask(value))
    total = len(values)
    found = {
        k: {"ratio": round(n / total, 3), "example": examples[k]}
        for k, n in sorted(counts.items(), key=lambda kv: -kv[1])
        if total and n / total >= threshold
    }
    if "cccd" in found or "phone" in found:
        found.pop("cmnd", None)  # 9-digit IDs are weaker evidence than the rest
    return found


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    target = args.file or env.text("PIISCAN_FILE")
    if not target:
        raise bad_input("MISSING_INPUT", "Name a file.", "uv run piiscan.py <file>")
    sample = args.sample or env.integer("PIISCAN_SAMPLE", 2000, 1, 10_000_000)
    threshold = args.threshold
    if threshold is None:
        try:
            threshold = float(env.text("PIISCAN_THRESHOLD") or 0.5)
        except ValueError:
            raise bad_input("BAD_SETTING", "PIISCAN_THRESHOLD must be a number.") from None
    if not 0 < threshold <= 1:
        raise bad_input("BAD_SETTING", "--threshold must be above 0 and at most 1.")
    duckdb = need("duckdb")
    con = duckdb.connect()
    ctx.stack.callback(con.close)
    rel = source_from_args(ctx, con, target)
    rel.create_view("src")
    rows = query(con, "SELECT count(*) FROM src")[0][0]
    shown = min(sample, rows)
    report.say(f"{target}: {rows:,} rows, {len(rel.columns)} columns, sampling {shown:,}")
    report.say("")
    columns = []
    for name in rel.columns:
        c = quote_name(name)
        sql = f"SELECT CAST({c} AS VARCHAR) FROM src WHERE {c} IS NOT NULL LIMIT {int(sample)}"
        values = [v for (v,) in query(con, sql) if v and v.strip()]
        found = scan_column(values, threshold)
        by_name = hint(name)
        if not found and not by_name:
            continue
        columns.append({"column": name, "kinds": found, "name_hint": by_name})
        detail = ", ".join(
            f"{k} {int(v['ratio'] * 100)}% e.g. {v['example']}" for k, v in found.items()
        )
        why = detail or f"name suggests {by_name}"
        report.say(f"[pii] {name}: {why}")
    report.result.update({"file": target, "rows": rows, "sampled": min(sample, rows),
                          "threshold": threshold, "columns": columns})  # fmt: skip
    if not columns:
        report.say("no column looks like personal data")
        return
    raise UtilError(
        "FOUND",
        EXIT_FAILED,
        f"{len(columns)} of {len(rel.columns)} columns look like personal data.",
        "Mask or drop them before sharing (masker.py, or SELECT without them in fileql.py).",
    )


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", nargs="?", help="the file or a quoted glob (PIISCAN_FILE)")
    parser.add_argument("--sample", type=int, help="rows to look at per column (default 2000)")
    parser.add_argument("--threshold", type=float, help="share of values that must match (0.5)")
    add_reader_arguments(parser)


def check_offline(report: Report) -> None:
    duckdb = need("duckdb")
    need("openpyxl")
    assert kinds("an@corp.vn") == ["email"] and luhn("4111111111111111")
    assert query(duckdb.connect(), "SELECT 42") == [(42,)]
    report.say(f"duckdb {duckdb.__version__}: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "PII scan: columns that look like personal data.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
