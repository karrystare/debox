"""Spark log.

Reads a Spark event log (the file the history server reads, from ``spark.eventLog.dir``)
and summarises the run: the application, its jobs, stages and executors, the slowest
stages, stages whose slowest task takes far longer than the median (skew), spill and
shuffle sizes, and every failure with its reason. Reads plain, ``.gz``, ``.bz2`` and
``.zstd`` logs and rolling-log folders (``eventlog_v2_...``). Works offline, and never prints
Spark settings outside a short safe list, because properties can hold passwords.

Run it with::

    uv run sparklog.py app-20241206101500-0001
    uv run sparklog.py eventlog_v2_local-1733480000000 --top 10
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

import bz2  # noqa: E402
import gzip  # noqa: E402
import statistics  # noqa: E402
from collections import Counter  # noqa: E402

SAFE_SETTINGS = (
    "spark.master", "spark.submit.deployMode", "spark.executor.instances",
    "spark.executor.memory", "spark.executor.cores", "spark.driver.memory",
    "spark.dynamicAllocation.enabled", "spark.sql.shuffle.partitions",
    "spark.sql.adaptive.enabled", "spark.default.parallelism", "spark.serializer",
)  # fmt: skip
UNREADABLE = (".lz4", ".snappy", ".lzf")
MIN_SKEW_MS = 1000  # a 300 ms task next to 50 ms ones is noise, not skew
MIN_SKEW_TASKS = 5

EXAMPLES = (
    ("uv run sparklog.py app-20241206101500-0001", "summary of one event log"),
    ("uv run sparklog.py eventlog_v2_local-1733480000000", "a rolling event log folder"),
    ("uv run sparklog.py app.zstd --top 10 --skew 5", "more stages, stricter skew"),
)

ERRORS = (
    ("FILE_NOT_FOUND", 2, "The event log does not exist.", "Check the path."),
    ("BAD_LOG", 2, "The file is not a Spark event log.", "Point at a file in spark.eventLog.dir."),
    (
        "UNSUPPORTED_CODEC",
        2,
        "lz4, snappy and lzf logs cannot be read.",
        "Set spark.eventLog.compression.codec=zstd, or read it in the history server.",
    ),
)


@dataclass
class Task:
    stage: tuple[int, int]
    task_id: int
    duration: int
    executor: str
    host: str
    failed: bool
    reason: str
    run_ms: int = 0
    gc_ms: int = 0
    input: int = 0
    shuffle_read: int = 0
    shuffle_write: int = 0
    spill_memory: int = 0
    spill_disk: int = 0


@dataclass
class Stage:
    key: tuple[int, int]
    name: str = ""
    tasks: int = 0
    submitted: int | None = None
    completed: int | None = None
    failure: str = ""

    @property
    def duration(self) -> int:
        known = self.submitted is not None and self.completed is not None
        return (self.completed or 0) - (self.submitted or 0) if known else 0

    @property
    def label(self) -> str:
        return f"{self.key[0]}.{self.key[1]}"


@dataclass
class Run:
    app: dict[str, Any] = field(default_factory=dict)
    version: str = ""
    started: int | None = None
    ended: int | None = None
    settings: dict[str, str] = field(default_factory=dict)
    jobs: dict[int, str] = field(default_factory=dict)
    job_failures: dict[int, str] = field(default_factory=dict)
    stages: dict[tuple[int, int], Stage] = field(default_factory=dict)
    tasks: list[Task] = field(default_factory=list)
    executors: set[str] = field(default_factory=set)
    lost: dict[str, str] = field(default_factory=dict)
    events: int = 0


# --- reading ---


def log_files(path: Path) -> list[Path]:
    if not path.exists():
        raise bad_input("FILE_NOT_FOUND", f"{path} does not exist.")
    if path.is_file():
        return [path]
    parts = [p for p in path.iterdir() if p.is_file() and p.name.startswith("events_")]
    if not parts:
        raise bad_input("BAD_LOG", f"{path} is a folder without events_* files.",
                        "Point at an event log file or an eventlog_v2_* folder.")  # fmt: skip

    def index(part: Path) -> int:
        match = re.match(r"events_(\d+)_", part.name)
        return int(match.group(1)) if match else 0

    return sorted(parts, key=index)


def open_log(path: Path) -> Any:
    name = path.name.removesuffix(".inprogress").lower()
    if name.endswith(UNREADABLE):
        raise bad_input("UNSUPPORTED_CODEC", f"{path.name} uses a Spark-only compression "
                        "format.", "Set spark.eventLog.compression.codec=zstd, or open the "
                        "run in the Spark history server.")  # fmt: skip
    if name.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    if name.endswith(".bz2"):
        return bz2.open(path, "rt", encoding="utf-8", errors="replace")
    if name.endswith((".zstd", ".zst")):
        import io  # noqa: PLC0415 - only for zstd

        zstd = need("zstandard")
        raw = path.open("rb")
        reader = zstd.ZstdDecompressor().stream_reader(raw, read_across_frames=True,
                                                       closefd=True)  # fmt: skip
        return io.TextIOWrapper(reader, encoding="utf-8", errors="replace")
    return path.open("r", encoding="utf-8", errors="replace")


def events(paths: list[Path], report: Report) -> Any:
    bad = 0
    for path in paths:
        with open_log(path) as handle:
            try:
                lines = list(handle)
            except (OSError, EOFError) as exc:  # a cut-off compressed file
                report.warn(f"{path.name} ends early ({type(exc).__name__}); read what was there.")
                continue
        for number, line in enumerate(lines, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except ValueError:
                if number == len(lines):
                    report.warn(f"{path.name}: the last line is cut off (the application may "
                                "still be running); it was skipped.")  # fmt: skip
                else:
                    bad += 1
                continue
            if isinstance(event, dict) and "Event" in event:
                yield event
    if bad:
        report.warn(f"{bad} lines were not JSON and were skipped.")


# --- collecting ---


def num(value: Any) -> int:
    return int(value) if isinstance(value, int | float) else 0


def first_line(text: Any) -> str:
    return str(text or "").strip().splitlines()[0][:300] if str(text or "").strip() else ""


def task_reason(end: dict[str, Any]) -> str:
    reason = str(end.get("Reason", "Success"))
    if reason == "Success":
        return ""
    detail = end.get("Description") or end.get("Message") or end.get("Loss Reason") or ""
    name = end.get("Class Name") or ""
    text = " ".join(part for part in (reason, name, first_line(detail)) if part)
    return text or reason


def add_task(run_: Run, event: dict[str, Any]) -> None:
    info = event.get("Task Info") or {}
    metrics = event.get("Task Metrics") or {}
    read = metrics.get("Shuffle Read Metrics") or {}
    write = metrics.get("Shuffle Write Metrics") or {}
    end = event.get("Task End Reason") or {}
    reason = task_reason(end)
    if info.get("Killed") and not reason:
        reason = "killed"
    run_.tasks.append(Task(
        stage=(num(event.get("Stage ID")), num(event.get("Stage Attempt ID"))),
        task_id=num(info.get("Task ID")),
        duration=max(0, num(info.get("Finish Time")) - num(info.get("Launch Time"))),
        executor=str(info.get("Executor ID", "?")), host=str(info.get("Host", "?")),
        failed=bool(info.get("Failed")) or bool(reason), reason=reason,
        run_ms=num(metrics.get("Executor Run Time")), gc_ms=num(metrics.get("JVM GC Time")),
        input=num((metrics.get("Input Metrics") or {}).get("Bytes Read")),
        shuffle_read=num(read.get("Remote Bytes Read")) + num(read.get("Local Bytes Read")),
        shuffle_write=num(write.get("Shuffle Bytes Written")),
        spill_memory=num(metrics.get("Memory Bytes Spilled")),
        spill_disk=num(metrics.get("Disk Bytes Spilled")),
    ))  # fmt: skip


def add_stage(run_: Run, info: dict[str, Any]) -> None:
    key = (num(info.get("Stage ID")), num(info.get("Stage Attempt ID")))
    stage = run_.stages.setdefault(key, Stage(key))
    stage.name = str(info.get("Stage Name") or stage.name)
    stage.tasks = num(info.get("Number of Tasks")) or stage.tasks
    stage.submitted = info.get("Submission Time") or stage.submitted
    stage.completed = info.get("Completion Time") or stage.completed
    stage.failure = first_line(info.get("Failure Reason")) or stage.failure


def collect(stream: Any) -> Run:
    run_ = Run()
    for event in stream:
        run_.events += 1
        kind = event["Event"]
        if kind == "SparkListenerLogStart":
            run_.version = str(event.get("Spark Version", ""))
        elif kind == "SparkListenerApplicationStart":
            run_.app = {"name": event.get("App Name"), "id": event.get("App ID"),
                        "user": event.get("User")}  # fmt: skip
            run_.started = event.get("Timestamp")
        elif kind == "SparkListenerApplicationEnd":
            run_.ended = event.get("Timestamp")
        elif kind == "SparkListenerEnvironmentUpdate":
            props = event.get("Spark Properties") or {}
            pairs = props.items() if isinstance(props, dict) else (tuple(p) for p in props)
            run_.settings = {k: str(v) for k, v in pairs if k in SAFE_SETTINGS}
        elif kind == "SparkListenerJobStart":
            run_.jobs[num(event.get("Job ID"))] = "running"
        elif kind == "SparkListenerJobEnd":
            result = event.get("Job Result") or {}
            job = num(event.get("Job ID"))
            run_.jobs[job] = str(result.get("Result", "?"))
            if result.get("Result") == "JobFailed":
                run_.job_failures[job] = first_line((result.get("Exception") or {}).get("Message"))
        elif kind in ("SparkListenerStageSubmitted", "SparkListenerStageCompleted"):
            add_stage(run_, event.get("Stage Info") or {})
        elif kind == "SparkListenerTaskEnd":
            add_task(run_, event)
        elif kind == "SparkListenerExecutorAdded":
            run_.executors.add(str(event.get("Executor ID")))
        elif kind == "SparkListenerExecutorRemoved":
            run_.lost[str(event.get("Executor ID"))] = first_line(event.get("Removed Reason"))
    return run_


# --- summary ---


def size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def secs(ms: float) -> str:
    return f"{ms / 1000:.1f} s" if ms < 120_000 else f"{ms / 60_000:.1f} min"


def stage_totals(tasks: list[Task]) -> dict[str, int]:
    return {name: sum(getattr(t, name) for t in tasks) for name in
            ("input", "shuffle_read", "shuffle_write", "spill_memory", "spill_disk")}  # fmt: skip


def skewed(run_: Run, factor: float) -> list[dict[str, Any]]:
    by_stage: dict[tuple[int, int], list[Task]] = {}
    for task in run_.tasks:
        if not task.failed:
            by_stage.setdefault(task.stage, []).append(task)
    found = []
    for key, tasks in by_stage.items():
        if len(tasks) < MIN_SKEW_TASKS:
            continue
        median = statistics.median(t.duration for t in tasks)
        slowest = max(tasks, key=lambda t: t.duration)
        if slowest.duration >= MIN_SKEW_MS and slowest.duration >= factor * max(median, 1):
            found.append({
                "stage": f"{key[0]}.{key[1]}", "max_ms": slowest.duration, "median_ms": median,
                "ratio": round(slowest.duration / max(median, 1), 1), "task": slowest.task_id,
                "executor": slowest.executor, "host": slowest.host,
                "shuffle_read": slowest.shuffle_read,
                "median_shuffle_read": statistics.median(t.shuffle_read for t in tasks),
            })  # fmt: skip
    return sorted(found, key=lambda s: -s["ratio"])


def failures(run_: Run) -> list[str]:
    lines = [f"job {job}: {msg or 'failed'}" for job, msg in sorted(run_.job_failures.items())]
    lines += [f"stage {s.label}: {s.failure}" for s in run_.stages.values() if s.failure]
    grouped = Counter((f"{t.stage[0]}.{t.stage[1]}", t.reason) for t in run_.tasks if t.failed)
    for (stage, reason), count in grouped.items():
        times = f"{count} tasks" if count > 1 else "1 task"
        lines.append(f"{times} in stage {stage}: {reason or 'failed'}")
    lines += [f"executor {ex} lost: {why or 'no reason given'}" for ex, why in run_.lost.items()]
    return lines


def summarise(run_: Run, top: int, factor: float, report: Report) -> None:
    app = run_.app
    known = run_.started is not None and run_.ended is not None
    duration = (run_.ended or 0) - (run_.started or 0) if known else None
    failed_jobs = sum(1 for r in run_.jobs.values() if r == "JobFailed")
    failed_tasks = sum(1 for t in run_.tasks if t.failed)
    totals = stage_totals(run_.tasks)
    run_ms = sum(t.run_ms for t in run_.tasks)
    gc_share = round(100 * sum(t.gc_ms for t in run_.tasks) / run_ms, 1) if run_ms else 0.0
    report.say(f"App {app.get('name', '?')} ({app.get('id', '?')})"
               + (f", Spark {run_.version}" if run_.version else "")
               + (f", user {app['user']}" if app.get("user") else ""))  # fmt: skip
    state = secs(duration) if duration is not None else "no end event (still running or killed)"
    report.say(f"  ran {state}; {len(run_.jobs)} jobs ({failed_jobs} failed), "
               f"{len(run_.stages)} stages, {len(run_.tasks)} tasks ({failed_tasks} failed), "
               f"{len(run_.executors)} executors ({len(run_.lost)} removed)")  # fmt: skip
    report.say(f"  input {size(totals['input'])}, shuffle read {size(totals['shuffle_read'])}, "
               f"shuffle write {size(totals['shuffle_write'])}, spill memory "
               f"{size(totals['spill_memory'])} / disk {size(totals['spill_disk'])}, "
               f"GC {gc_share}% of task time")  # fmt: skip
    if duration is None:
        report.warn("No application end event: the run was still going or was killed.")
    slow = sorted(run_.stages.values(), key=lambda s: -s.duration)[:top]
    stage_rows = []
    if slow:
        report.say(f"Slowest {len(slow)} stages:")
    for stage in slow:
        sums = stage_totals([t for t in run_.tasks if t.stage == stage.key])
        stage_rows.append({"stage": stage.label, "name": stage.name, "duration_ms": stage.duration,
                           "tasks": stage.tasks, **sums, "failure": stage.failure})  # fmt: skip
        spill = sums["spill_memory"] + sums["spill_disk"]
        report.say(f"  {stage.label:<7} {secs(stage.duration):>9}  {stage.tasks:>6} tasks  "
                   f"shuffle {size(sums['shuffle_read'])} in / {size(sums['shuffle_write'])} out"
                   + (f"  spill {size(spill)}" if spill else "") + f"  {stage.name}")  # fmt: skip
    skew = skewed(run_, factor)
    if skew:
        report.say(f"Skewed stages (slowest task {factor:g}x the median or more):")
    for row in skew:
        report.say(f"  {row['stage']}: slowest {secs(row['max_ms'])} vs median "
                   f"{secs(row['median_ms'])} ({row['ratio']}x), task {row['task']} on executor "
                   f"{row['executor']} ({row['host']}), shuffle read {size(row['shuffle_read'])} "
                   f"vs median {size(row['median_shuffle_read'])}")  # fmt: skip
    problems = failures(run_)
    if problems:
        report.say("Failures:")
    for line in problems:
        report.say(f"  {line}")
    if run_.settings:
        report.say("Settings: " + ", ".join(f"{k}={v}" for k, v in sorted(run_.settings.items())))
    report.result.update({
        "app": app, "spark_version": run_.version, "duration_ms": duration,
        "jobs": len(run_.jobs), "failed_jobs": failed_jobs, "stages": len(run_.stages),
        "tasks": len(run_.tasks), "failed_tasks": failed_tasks,
        "executors": len(run_.executors), "removed_executors": len(run_.lost),
        "totals": totals, "gc_percent": gc_share, "slowest_stages": stage_rows,
        "skewed_stages": skew, "failures": problems, "settings": run_.settings,
    })  # fmt: skip


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    if not args.log:
        raise bad_input("MISSING_INPUT", "Name the event log file or folder.")
    top = args.top or env.integer("SPARKLOG_TOP", 5, 1, 1000)
    factor = args.skew or float(env.text("SPARKLOG_SKEW") or 3)
    if factor <= 1:
        raise bad_input("BAD_SETTING", "The skew factor must be above 1.")
    run_ = collect(events(log_files(Path(args.log).expanduser()), report))
    if not run_.events:
        raise bad_input("BAD_LOG", f"{args.log} has no Spark events.",
                        "Point at a file in spark.eventLog.dir.")  # fmt: skip
    summarise(run_, top, factor, report)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("log", nargs="?", help="event log file or eventlog_v2_* folder")
    parser.add_argument("--top", type=int, help="how many slow stages to list (default 5)")
    parser.add_argument("--skew", type=float, help="skew factor: slowest / median (default 3)")


def check_offline(report: Report) -> None:
    sample = [{"Event": "SparkListenerApplicationStart", "App Name": "t", "Timestamp": 0},
              {"Event": "SparkListenerApplicationEnd", "Timestamp": 1000}]  # fmt: skip
    run_ = collect(iter(sample))
    assert run_.app["name"] == "t" and run_.ended == 1000
    need("zstandard").ZstdDecompressor()
    report.say("event parsing and zstd: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Spark log: summarise a Spark event log (stages, skew, spill, shuffle, failures).",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
