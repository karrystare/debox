"""CSV doctor.

Finds out why a CSV will not load: its encoding (and whether it starts with a byte order mark),
delimiter, quote character, line endings, NUL bytes, empty or repeated column names, and every
row whose number of fields differs from the header, with its line number. With ``--fix`` it
writes a repaired copy next to the file: UTF-8, ``\\n`` line endings, the same delimiter,
unique column names, NUL bytes removed and the broken rows moved to a separate rejects file.
The original file is never changed.

Run it with::

    uv run csvdoctor.py export.csv
    uv run csvdoctor.py export.csv --fix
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
import io  # noqa: E402

BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF8, "utf-8"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)
DELIMITERS = ",;\t|"
SNIFF_BYTES = 64 * 1024

EXAMPLES = (
    ("uv run csvdoctor.py export.csv", "diagnose: encoding, delimiter, broken rows"),
    ("uv run csvdoctor.py export.csv --fix", "write export.fixed.csv and export.rejects.csv"),
    (
        "uv run csvdoctor.py old.csv --encoding cp1258 --fix --bom",
        "Vietnamese Windows file, for Excel",
    ),
    ("uv run csvdoctor.py data.txt --delimiter '|' --json", "force the delimiter, JSON out"),
)

ERRORS = (
    ("MISSING_INPUT", 2, "No file given.", "uv run csvdoctor.py <file> (or CSVDOCTOR_FILE)"),
    ("FILE_NOT_FOUND", 2, "The file does not exist.", "Check the path."),
    ("EMPTY_FILE", 2, "The file is empty.", "Check the export finished."),
    ("BAD_SETTING", 2, "Unknown encoding, or a delimiter that is not one character.", ""),
    ("EXISTS", 2, "The repaired copy already exists.", "Add --force to replace it."),
    (
        "PROBLEMS_FOUND",
        1,
        "Broken rows, NUL bytes, mixed line endings or bad column names were found.",
        "Run again with --fix for a repaired copy.",
    ),
)


@dataclass
class Decoded:
    text: str
    encoding: str
    bom: bool
    note: str = ""


def decode(raw: bytes, forced: str | None, fallback: str) -> Decoded:
    for name in filter(None, (forced, fallback)):
        try:
            codecs.lookup(name)
        except LookupError:
            raise bad_input("BAD_SETTING", f"Unknown encoding {name!r}.") from None
    for bom, name in BOMS:
        if raw.startswith(bom):
            body = raw[len(bom) :] if name == "utf-8" else raw
            return Decoded(body.decode(forced or name, errors="replace"), forced or name, True)
    if forced:
        return Decoded(raw.decode(forced, errors="replace"), forced, False)
    try:
        return Decoded(raw.decode("utf-8"), "utf-8", False)
    except UnicodeDecodeError as exc:
        note = f"not UTF-8 (byte {exc.start}); read as {fallback}"
        return Decoded(raw.decode(fallback, errors="replace"), fallback, False, note)


def line_endings(text: str) -> dict[str, int]:
    crlf = text.count("\r\n")
    return {"crlf": crlf, "lf": text.count("\n") - crlf, "cr": text.count("\r") - crlf}


def sniff(sample: str, forced: str | None) -> tuple[str, str]:
    if forced:
        delimiter = "\t" if forced.lower() in ("tab", "\\t") else forced
        if len(delimiter) != 1:
            raise bad_input("BAD_SETTING", "The delimiter must be one character (or tab).")
        return delimiter, '"'
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=DELIMITERS)
        return dialect.delimiter, dialect.quotechar or '"'
    except csv.Error:
        first = sample.split("\n", 1)[0]
        return max(DELIMITERS, key=first.count), '"'


def clean_header(names: list[str]) -> tuple[list[str], list[str]]:
    """Unique, non-empty column names, and what was changed."""
    seen: dict[str, int] = {}
    fixed: list[str] = []
    notes: list[str] = []
    for index, raw in enumerate(names, start=1):
        name = raw.strip() or f"column_{index}"
        if not raw.strip():
            notes.append(f"column {index} has no name; called it {name}")
        base, count = name, seen.get(name.lower(), 0)
        if count:
            name = f"{base}_{count + 1}"
            notes.append(f"column {index} repeats {base!r}; called it {name}")
        seen[base.lower()] = count + 1
        fixed.append(name)
    return fixed, notes


def write_atomic(target: Path, rows: list[list[str]], delimiter: str, encoding: str) -> None:
    """Write next to the target, then rename: a reader never sees half a file."""
    staging = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    try:
        with staging.open("w", encoding=encoding, newline="") as handle:
            csv.writer(handle, delimiter=delimiter, lineterminator="\n").writerows(rows)
        os.replace(staging, target)
    except BaseException:
        with contextlib.suppress(OSError):
            staging.unlink()
        raise


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    name = args.file or env.text("CSVDOCTOR_FILE")
    if not name:
        raise bad_input("MISSING_INPUT", "Name a CSV file.", "uv run csvdoctor.py <file>")
    forced = args.encoding or env.get("CSVDOCTOR_ENCODING")
    fallback = env.text("CSVDOCTOR_FALLBACK", "cp1252")
    path = Path(name).expanduser()
    if forced:
        decode(b"", forced, fallback)  # an unknown codec is an input error before the file
    if not path.is_file():
        raise bad_input("FILE_NOT_FOUND", f"{name} does not exist.")
    raw = path.read_bytes()
    if not raw:
        raise bad_input("EMPTY_FILE", f"{name} is empty.")
    decoded = decode(raw, forced, fallback)
    nul = decoded.text.count("\x00")
    text = decoded.text.replace("\x00", "")
    endings = line_endings(text)
    delimiter, quote = sniff(text[:SNIFF_BYTES], args.delimiter or env.get("CSVDOCTOR_DELIMITER"))
    show_limit = env.integer("CSVDOCTOR_SHOW", 20, 0, 100_000)

    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter, quotechar=quote)
    header = next(reader, [])
    columns, header_notes = clean_header(header)
    good: list[list[str]] = []
    broken: list[dict[str, Any]] = []
    rejects: list[list[str]] = []
    blank = 0
    line = reader.line_num
    for row in reader:
        start, line = line + 1, reader.line_num
        if not row or row == [""]:
            blank += 1
        elif len(row) == len(columns):
            good.append(row)
        else:
            broken.append({"line": start, "fields": len(row), "expected": len(columns)})
            rejects.append([str(start), str(len(row)), delimiter.join(row)])

    mixed = sum(1 for n in endings.values() if n) > 1
    result: dict[str, Any] = {
        "file": name,
        "encoding": decoded.encoding,
        "bom": decoded.bom,
        "delimiter": delimiter,
        "quote": quote,
        "line_endings": endings,
        "nul_bytes": nul,
        "columns": header,
        "rows": len(good) + len(broken),
        "blank_lines": blank,
        "broken": broken[:show_limit],
        "broken_total": len(broken),
    }
    report.result.update(result)
    if decoded.note:
        report.warn(decoded.note)
    for note in header_notes:
        report.warn(note)

    shown = "tab" if delimiter == "\t" else delimiter
    report.say(f"{name}: {result['rows']:,} rows, {len(header)} columns")
    report.say(f"  encoding   {decoded.encoding}{' with BOM' if decoded.bom else ''}")
    report.say(f"  delimiter  {shown!r}, quote {quote!r}")
    report.say("  endings    " + ", ".join(f"{k} {v:,}" for k, v in endings.items() if v))
    if nul:
        report.say(f"  NUL bytes  {nul:,}")
    if blank:
        report.say(f"  blank      {blank:,} lines")
    for item in broken[:show_limit]:
        report.say(f"  line {item['line']}: {item['fields']} fields, expected {item['expected']}")
    if len(broken) > show_limit:
        report.say(f"  ... and {len(broken) - show_limit:,} more broken rows")

    problems = bool(broken or nul or mixed or header_notes)
    if args.fix:
        out = Path(args.out).expanduser() if args.out else path.parent
        if not out.is_dir():
            raise bad_input("FILE_NOT_FOUND", f"--out {out} is not a folder.")
        fixed = out / f"{path.stem}.fixed.csv"
        rejected = out / f"{path.stem}.rejects.csv"
        for target in (fixed, rejected) if rejects else (fixed,):
            if target.exists() and not args.force:
                raise bad_input("EXISTS", f"{target} already exists.", "Add --force to replace it.")
        encoding = "utf-8-sig" if args.bom else "utf-8"
        write_atomic(fixed, [columns, *good], delimiter, encoding)
        report.result["fixed"] = str(fixed)
        report.result["rejected"] = len(rejects)
        report.say("")
        report.say(f"wrote {fixed} ({len(good):,} rows, UTF-8{' with BOM' if args.bom else ''})")
        if rejects:
            write_atomic(rejected, [["line", "fields", "row"], *rejects], ",", "utf-8")
            report.result["rejects"] = str(rejected)
            report.say(f"wrote {rejected} ({len(rejects):,} broken rows)")
    elif problems:
        raise UtilError(
            "PROBLEMS_FOUND",
            EXIT_FAILED,
            f"{len(broken):,} broken rows, {nul:,} NUL bytes"
            + (", mixed line endings" if mixed else "")
            + (", bad column names" if header_notes else "")
            + ".",
            "Run again with --fix for a repaired copy.",
        )


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", nargs="?", help="the CSV file (CSVDOCTOR_FILE)")
    parser.add_argument("--encoding", help="read with this codec instead of detecting it")
    parser.add_argument("--delimiter", help="the delimiter, or 'tab' (default: detect)")
    parser.add_argument("--fix", action="store_true", help="write <name>.fixed.csv and rejects")
    parser.add_argument("--out", help="folder for the repaired files (default: next to the file)")
    parser.add_argument("--bom", action="store_true", help="write UTF-8 with a BOM (for Excel)")
    parser.add_argument("--force", action="store_true", help="replace existing repaired files")


def check_offline(report: Report) -> None:
    assert decode("a;b\n".encode("utf-8-sig"), None, "cp1252").bom
    assert sniff("a;b\n1;2\n", None)[0] == ";"
    report.say("detection: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "CSV doctor: why a CSV will not load, and a repaired copy.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
