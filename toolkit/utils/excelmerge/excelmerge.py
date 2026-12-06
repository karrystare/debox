"""Excel merge and split.

``merge`` puts several workbooks (and CSV files) into one: each sheet as its own sheet, or
with ``--stack`` all rows in one sheet, columns matched by header name and an optional column
saying where each row came from. ``split`` does the reverse: one workbook per sheet, or one
sheet (or file, with ``--files``) per value of a column. Values are copied, not formatting or
formulas; formula cells keep the result Excel last saved.

Run it with::

    uv run excelmerge.py merge jan.xlsx feb.xlsx mar.xlsx -o q1.xlsx
    uv run excelmerge.py merge branches/*.xlsx --stack --source-column -o all.xlsx
    uv run excelmerge.py split all.xlsx --column Region -o by-region.xlsx
    uv run excelmerge.py split all.xlsx --column Region --files -o regions/
    uv run excelmerge.py split book.xlsx --sheets -o sheets/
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

SHEET_BAD = re.compile(r"[\[\]:*?/\\]")
FILE_BAD = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
MAX_PARTS = 500
EXAMPLES = (
    ("uv run excelmerge.py merge jan.xlsx feb.xlsx -o both.xlsx", "each sheet kept as a sheet"),
    ("uv run excelmerge.py merge a.xlsx b.csv --stack --source-column -o all.xlsx",
     "all rows in one sheet"),
    ("uv run excelmerge.py split all.xlsx --column Region -o by-region.xlsx",
     "one sheet per value"),
    ("uv run excelmerge.py split book.xlsx --sheets -o sheets/", "one workbook per sheet"),
)  # fmt: skip
ERRORS = (
    ("BAD_INPUT", 2, "No action, a missing or unreadable file, an unknown sheet or column, or "
     "the output exists.", "Give merge or split, the files and -o; --force overwrites."),
)  # fmt: skip


@dataclass
class Table:
    origin: str
    header: list[str]
    rows: list[list[Any]]


def sheet_title(text: str, taken: set[str]) -> str:
    base = SHEET_BAD.sub("_", str(text)).strip("'") or "Sheet"
    title, n = base[:31], 2
    while title.lower() in taken:
        suffix = f" ({n})"
        title, n = base[: 31 - len(suffix)] + suffix, n + 1
    taken.add(title.lower())
    return title


def file_stem(text: str) -> str:
    stem = FILE_BAD.sub("_", str(text)).strip(" .") or "blank"
    return stem[:100]


def open_book(path: Path) -> Any:
    openpyxl = need("openpyxl")
    if not path.is_file():
        raise bad_input("BAD_INPUT", f"{path} not found.")
    try:
        return openpyxl.load_workbook(path, read_only=True, data_only=True)
    except Exception as exc:  # openpyxl raises many types for a bad file; report and stop
        raise bad_input(
            "BAD_INPUT",
            f"{path.name} is not a readable workbook ({type(exc).__name__}).",
            "Save it as .xlsx and try again.",
        ) from None


def trimmed(rows: list[list[Any]]) -> list[list[Any]]:
    """Drop trailing empty rows and columns, which Excel often leaves in the used range."""
    while rows and all(v is None or v == "" for v in rows[-1]):
        rows.pop()
    width = max((i + 1 for r in rows for i, v in enumerate(r) if v not in (None, "")), default=0)
    return [list(r[:width]) + [None] * (width - len(r)) for r in rows]


def read_tables(path: Path, sheet: str | None) -> list[Table]:
    if path.suffix.lower() in (".csv", ".txt"):
        if not path.is_file():
            raise bad_input("BAD_INPUT", f"{path} not found.")
        with path.open(encoding="utf-8-sig", newline="") as handle:
            rows = trimmed([list(r) for r in csv.reader(handle)])
        return [Table(path.stem, [str(c) for c in rows[0]] if rows else [], rows[1:])]
    book = open_book(path)
    try:
        names = book.sheetnames
        if sheet and sheet not in names:
            raise bad_input("BAD_INPUT", f"{path.name} has no sheet {sheet!r}.",
                            "Sheets: " + ", ".join(names))  # fmt: skip
        tables = []
        for name in [sheet] if sheet else names:
            rows = trimmed([list(r) for r in book[name].iter_rows(values_only=True)])
            header = ["" if c is None else str(c).strip() for c in rows[0]] if rows else []
            tables.append(Table(f"{path.stem}-{name}", header, rows[1:]))
        return tables
    finally:
        book.close()


def new_book() -> Any:
    book = need("openpyxl").Workbook(write_only=True)
    return book


def save(book: Any, path: Path, force: bool) -> None:
    if path.exists() and not force:
        raise bad_input("BAD_INPUT", f"{path} exists.", "Add --force to overwrite.")
    path.parent.mkdir(parents=True, exist_ok=True)
    staged = path.with_name(path.name + ".tmp.xlsx")
    book.save(staged)
    os.replace(staged, path)


def stack(tables: list[Table], source_column: str) -> Table:
    header: list[str] = []
    for table in tables:
        header += [h for h in table.header if h not in header]
    rows = []
    for table in tables:
        index = {h: i for i, h in enumerate(table.header)}
        for row in table.rows:
            values = [row[index[h]] if h in index and index[h] < len(row) else None
                      for h in header]  # fmt: skip
            rows.append(([table.origin] if source_column else []) + values)
    return Table("stacked", ([source_column] if source_column else []) + header, rows)


def do_merge(ctx: Ctx, paths: list[Path], output: Path) -> None:
    args, report = ctx.args, ctx.report
    tables = [t for p in paths for t in read_tables(p, args.sheet)]
    book = new_book()
    if args.stack:
        source = ""
        if args.source_column:
            source = ctx.env.text("EXCELMERGE_SOURCE_COLUMN") or "source"
        headers = {tuple(t.header) for t in tables if t.rows or t.header}
        if len(headers) > 1:
            report.warn(f"The inputs have {len(headers)} different headers; columns were "
                        "matched by name and missing ones left empty.")  # fmt: skip
        merged = stack(tables, source)
        page = book.create_sheet(sheet_title("merged", set()))
        page.append(merged.header)
        for row in merged.rows:
            page.append(row)
        report.say(f"Stacked {len(merged.rows)} rows from {len(tables)} sheet(s), "
                   f"{len(merged.header)} columns.")  # fmt: skip
        report.result.update({"rows": len(merged.rows), "columns": merged.header})
    else:
        taken: set[str] = set()
        sheets = []
        for table in tables:
            title = sheet_title(table.origin, taken)
            page = book.create_sheet(title)
            if table.header:
                page.append(table.header)
            for row in table.rows:
                page.append(row)
            sheets.append({"sheet": title, "rows": len(table.rows)})
            report.say(f"  {title}: {len(table.rows)} rows")
        report.result["sheets"] = sheets
    save(book, output, args.force)
    report.say(f"wrote {output}")
    report.result.update({"inputs": [str(p) for p in paths], "output": str(output)})


def do_split(ctx: Ctx, path: Path, output: Path) -> None:
    args, report = ctx.args, ctx.report
    if args.sheets:
        tables = read_tables(path, None)
        if output.exists() and not output.is_dir():
            raise bad_input("BAD_INPUT", f"{output} is a file; --sheets writes into a folder.")
        written = []
        for table in tables:
            name = table.origin.removeprefix(f"{path.stem}-")
            target = output / f"{file_stem(name)}.xlsx"
            book = new_book()
            page = book.create_sheet(sheet_title(name, set()))
            page.append(table.header)
            for row in table.rows:
                page.append(row)
            save(book, target, args.force)
            written.append({"sheet": name, "file": str(target), "rows": len(table.rows)})
            report.say(f"  {target}: {len(table.rows)} rows")
        report.result["files"] = written
        return
    if not args.column:
        raise bad_input("BAD_INPUT", "split needs --column NAME or --sheets.")
    tables = read_tables(path, args.sheet)
    table = tables[0]
    if args.column not in table.header:
        raise bad_input("BAD_INPUT", f"No column {args.column!r} in {table.origin}.",
                        "Columns: " + ", ".join(h for h in table.header if h))  # fmt: skip
    if len(tables) > 1:
        report.warn("Split the first sheet only; pick another with --sheet.")
    col = table.header.index(args.column)
    groups: dict[str, list[list[Any]]] = {}
    for row in table.rows:
        value = row[col] if col < len(row) else None
        key = "blank" if value in (None, "") else str(value).strip()
        groups.setdefault(key, []).append(row)
    if len(groups) > MAX_PARTS:
        raise bad_input("BAD_INPUT", f"{args.column} has {len(groups)} values; the limit is "
                        f"{MAX_PARTS}.", "Split by a column with fewer values.")  # fmt: skip
    parts = []
    if args.files:
        if output.exists() and not output.is_dir():
            raise bad_input("BAD_INPUT", f"{output} is a file; --files writes into a folder.")
        for key, rows in groups.items():
            target = output / f"{file_stem(key)}.xlsx"
            book = new_book()
            page = book.create_sheet(sheet_title(key, set()))
            page.append(table.header)
            for row in rows:
                page.append(row)
            save(book, target, args.force)
            parts.append({"value": key, "file": str(target), "rows": len(rows)})
            report.say(f"  {target}: {len(rows)} rows")
    else:
        book, taken = new_book(), set()
        for key, rows in groups.items():
            title = sheet_title(key, taken)
            page = book.create_sheet(title)
            page.append(table.header)
            for row in rows:
                page.append(row)
            parts.append({"value": key, "sheet": title, "rows": len(rows)})
            report.say(f"  {title}: {len(rows)} rows")
        save(book, output, args.force)
        report.say(f"wrote {output}")
    report.result.update({"column": args.column, "parts": parts, "output": str(output)})


def work(ctx: Ctx) -> None:
    args = ctx.args
    if args.action not in ("merge", "split"):
        raise bad_input("BAD_INPUT", "Say merge or split first.",
                        "e.g. excelmerge.py merge a.xlsx b.xlsx -o both.xlsx")  # fmt: skip
    if not args.output:
        raise bad_input("BAD_INPUT", "Give the output with -o.")
    paths = [Path(p).expanduser() for p in args.inputs]
    output = Path(args.output).expanduser()
    if args.action == "merge":
        if not paths:
            raise bad_input("BAD_INPUT", "Give the workbooks to merge.")
        if any(p.resolve() == output.resolve() for p in paths):
            raise bad_input("BAD_INPUT", "The output cannot be one of the inputs.")
        do_merge(ctx, paths, output)
    else:
        if len(paths) != 1:
            raise bad_input("BAD_INPUT", "split takes exactly one workbook.")
        do_split(ctx, paths[0], output)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("action", nargs="?", help="merge or split")
    parser.add_argument("inputs", nargs="*", help="workbooks (.xlsx) or CSV files")
    parser.add_argument("-o", "--output", help="output workbook, or folder for --files/--sheets")
    parser.add_argument("--sheet", help="use only this sheet of each input")
    parser.add_argument("--stack", action="store_true", help="merge rows into one sheet")
    parser.add_argument(
        "--source-column",
        action="store_true",
        help="with --stack, add a column naming each row's file and sheet",
    )
    parser.add_argument("--column", help="split by the values of this column")
    parser.add_argument("--files", action="store_true", help="split into one file per value")
    parser.add_argument("--sheets", action="store_true", help="split into one file per sheet")
    parser.add_argument("--force", action="store_true", help="overwrite outputs")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Excelmerge: merge workbooks into one, or split one by sheet or column value.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
