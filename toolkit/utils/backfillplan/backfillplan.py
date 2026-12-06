"""Backfill plan.

Turns a date range into windows (hours, days, weeks, months, quarters or years) for a
backfill or a batch re-run, and prints them as a list, as CSV or as a ready-to-run bash,
PowerShell or cmd script built from your command template. Windows line up with the calendar
(weeks start on Monday) and the first and last are cut to the range. It only prints: nothing
is run.

An end given as a date (``2024-01-31``) or a month (``2024-03``) is included; an end with a
time (``2024-02-01T00:00``) is where the range stops. Run it with::

    uv run backfillplan.py 2024-01-01 2024-01-31
    uv run backfillplan.py 2024-01 2024-06 --by month \\
        --template "spark-submit load.py --from {start} --to {last}" --as bash > backfill.sh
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
import io  # noqa: E402
import string  # noqa: E402

UNITS = ("hour", "day", "week", "month", "quarter", "year")
FORMATS = ("list", "csv", "bash", "powershell", "cmd")
PARTITION = {"hour": "%Y-%m-%dT%H", "day": "%Y-%m-%d", "week": "%G-W%V", "month": "%Y-%m",
             "year": "%Y"}  # fmt: skip
FIELDS = ("start", "end", "last", "partition", "index", "count")

EXAMPLES = (
    ("uv run backfillplan.py 2024-01-01 2024-01-31", "31 daily windows"),
    ("uv run backfillplan.py 2024-01 2024-06 --by month --as csv", "six months as CSV"),
    (
        'uv run backfillplan.py 2024-01-01 2024-03-31 --by week --template "job.sh {start} {end}" '
        "--as bash",
        "a bash script, one job per week",
    ),
    (
        "uv run backfillplan.py 2024-05-01T00:00 2024-05-02T00:00 --by hour --every 6 --reverse",
        "6-hour windows, newest first",
    ),
)

ERRORS = (
    ("BAD_DATE", 2, "A date is not ISO (2024-01-31, 2024-01 or 2024-01-31T06:00).", "Fix it."),
    ("BAD_RANGE", 2, "The end is not after the start.", "Swap them."),
    ("TOO_MANY_WINDOWS", 2, "The plan has more windows than --max-windows.", "Use a bigger --by."),
    ("BAD_TEMPLATE", 2, "The template names an unknown placeholder.", "Use {start}, {end}, ..."),
    ("MISSING_TEMPLATE", 2, "A script format needs --template.", "Add --template."),
)


@dataclass(frozen=True)
class Point:
    moment: dt.datetime
    has_time: bool


@dataclass(frozen=True)
class Window:
    index: int
    start: dt.datetime
    end: dt.datetime
    partial: bool


class Stamp:
    """A datetime that formats with ``fmt`` by default and with ``{name:%Y%m%d}`` on request."""

    def __init__(self, moment: dt.datetime, fmt: str) -> None:
        self.moment, self.fmt = moment, fmt

    def __format__(self, spec: str) -> str:
        return self.moment.strftime(spec or self.fmt)

    def __str__(self) -> str:
        return format(self)


def parse_point(text: str, *, end: bool) -> Point:
    value = text.strip()
    try:
        if re.fullmatch(r"\d{4}-\d{2}", value):
            first = dt.datetime.strptime(value + "-01", "%Y-%m-%d")
            return Point(add(first, "month", 1) if end else first, False)
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            day = dt.datetime.strptime(value, "%Y-%m-%d")
            return Point(day + dt.timedelta(days=1) if end else day, False)
        return Point(dt.datetime.fromisoformat(value), True)
    except ValueError:
        raise bad_input("BAD_DATE", f"{text!r} is not a date like 2024-01-31, 2024-01 or "
                        "2024-01-31T06:00.") from None  # fmt: skip


def add(moment: dt.datetime, unit: str, n: int) -> dt.datetime:
    if unit == "hour":
        return moment + dt.timedelta(hours=n)
    if unit in ("day", "week"):
        return moment + dt.timedelta(days=n * (7 if unit == "week" else 1))
    months = n * {"month": 1, "quarter": 3, "year": 12}[unit]
    year, month = divmod(moment.month - 1 + months, 12)
    return moment.replace(year=moment.year + year, month=month + 1)  # day is 1 after floor()


def floor(moment: dt.datetime, unit: str) -> dt.datetime:
    hour = moment.replace(minute=0, second=0, microsecond=0)
    if unit == "hour":
        return hour
    day = hour.replace(hour=0)
    if unit == "day":
        return day
    if unit == "week":
        return day - dt.timedelta(days=day.weekday())
    month = day.replace(day=1)
    if unit == "month":
        return month
    if unit == "quarter":
        return month.replace(month=(month.month - 1) // 3 * 3 + 1)
    return month.replace(month=1)


def windows(start: dt.datetime, end: dt.datetime, unit: str, every: int, *, align: bool,
            limit: int) -> list[Window]:  # fmt: skip
    if unit in ("month", "quarter", "year") and not align and start.day != 1:
        raise bad_input("BAD_DATE", f"--no-align with --by {unit} needs a start on day 1.")
    found: list[Window] = []
    current = floor(start, unit) if align else start
    while current < end:
        following = add(current, unit, every)
        if len(found) == limit:
            raise bad_input("TOO_MANY_WINDOWS", f"The plan has more than {limit} windows.",
                            "Use a bigger --by or --every, or raise --max-windows.")  # fmt: skip
        found.append(Window(len(found) + 1, max(current, start), min(following, end),
                            current < start or following > end))  # fmt: skip
        current = following
    return found


def partition(moment: dt.datetime, unit: str) -> str:
    if unit == "quarter":
        return f"{moment.year}-Q{(moment.month - 1) // 3 + 1}"
    return moment.strftime(PARTITION[unit])


def check_template(template: str) -> None:
    for _, name, _, _ in string.Formatter().parse(template):
        if name is not None and name not in FIELDS:
            raise bad_input("BAD_TEMPLATE", f"Unknown placeholder {{{name}}}.",
                            "Use " + ", ".join(f"{{{f}}}" for f in FIELDS) + ".")  # fmt: skip


@dataclass(frozen=True)
class Plan:
    unit: str
    fmt: str
    dates_only: bool
    windows: list[Window]

    def values(self, window: Window) -> dict[str, Any]:
        step = dt.timedelta(days=1) if self.dates_only else dt.timedelta(seconds=1)
        return {"start": Stamp(window.start, self.fmt), "end": Stamp(window.end, self.fmt),
                "last": Stamp(window.end - step, self.fmt),
                "partition": partition(window.start, self.unit), "index": window.index,
                "count": len(self.windows)}  # fmt: skip


def command(template: str, values: dict[str, Any]) -> str:
    try:
        return template.format(**values)
    except (ValueError, IndexError, KeyError) as exc:
        raise bad_input("BAD_TEMPLATE", f"The template cannot be filled: {exc}.") from None


def script(plan: Plan, template: str, shell: str) -> list[str]:
    head = {
        "bash": ["#!/usr/bin/env bash", "set -euo pipefail"],
        "powershell": ["$ErrorActionPreference = 'Stop'"],
        "cmd": ["@echo off"],
    }[shell]
    note = "rem" if shell == "cmd" else "#"
    lines = [*head, f"{note} {len(plan.windows)} windows, generated by backfillplan"]
    for window in plan.windows:
        values = plan.values(window)
        step = f"[{window.index}/{len(plan.windows)}] {values['start']} .. {values['end']}"
        run_line = command(template, values)
        if shell == "bash":
            lines += [f"echo '{step}'", run_line]
        elif shell == "powershell":
            lines += [f"Write-Output '{step}'", run_line,
                      "if ($LASTEXITCODE) { exit $LASTEXITCODE }"]  # fmt: skip
        else:
            lines += [f"echo {step}", f"{run_line} || exit /b 1"]
    return lines


def table(plan: Plan, template: str | None, as_csv: bool) -> list[str]:
    if as_csv:
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(["index", "start", "end", "last", "partition", "partial",
                         *(["command"] if template else [])])  # fmt: skip
        for window in plan.windows:
            v = plan.values(window)
            writer.writerow(
                [
                    window.index,
                    v["start"],
                    v["end"],
                    v["last"],
                    v["partition"],
                    int(window.partial),
                    *([command(template, v)] if template else []),
                ]
            )
        return buffer.getvalue().splitlines()
    rows = []
    for window in plan.windows:
        v = plan.values(window)
        mark = "  (partial)" if window.partial else ""
        rows.append(
            command(template, v)
            if template
            else f"{window.index:>5}  {v['start']}  {v['end']}  {v['partition']}{mark}"
        )
    return rows


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    if not args.start or not args.end:
        raise bad_input("BAD_DATE", "Give a start and an end date.", "e.g. 2024-01-01 2024-01-31")
    unit = args.by or env.choice("BACKFILLPLAN_BY", UNITS, "day")
    start, end = parse_point(args.start, end=False), parse_point(args.end, end=True)
    if (start.moment.tzinfo is None) != (end.moment.tzinfo is None):
        raise bad_input("BAD_DATE", "Give a UTC offset on both dates or on neither.")
    if end.moment <= start.moment:
        raise bad_input("BAD_RANGE", f"The end {args.end} is not after the start {args.start}.")
    if args.every < 1:
        raise bad_input("BAD_INPUT", "--every must be 1 or more.")
    limit = args.max_windows or env.integer("BACKFILLPLAN_MAX_WINDOWS", 10000, 1, 10**7)
    found = windows(start.moment, end.moment, unit, args.every, align=not args.no_align,
                    limit=limit)  # fmt: skip
    if args.reverse:
        found.reverse()
    dates_only = unit != "hour" and not start.has_time and not end.has_time
    fmt = args.date_format or ("%Y-%m-%d" if dates_only else "%Y-%m-%dT%H:%M:%S")
    plan = Plan(unit, fmt, dates_only, found)
    if args.template:
        check_template(args.template)
    shell = args.as_format if args.as_format in ("bash", "powershell", "cmd") else None
    if shell and not args.template:
        raise bad_input("MISSING_TEMPLATE", f"--as {shell} needs --template.",
                        'e.g. --template "run_job.sh {start} {end}"')  # fmt: skip
    size = f"{args.every} {unit}s" if args.every > 1 else f"1 {unit}"
    if args.as_format == "list" and not args.template:
        report.say(f"{len(found)} windows of {size}, {Stamp(start.moment, fmt)} "
                   f"up to {Stamp(end.moment, fmt)} (end not included)")  # fmt: skip
    lines = (
        script(plan, args.template, shell)
        if shell
        else table(plan, args.template, args.as_format == "csv")
    )
    for line in lines:
        report.say(line)
    report.result.update(
        {
            "unit": unit,
            "every": args.every,
            "count": len(found),
            "start": start.moment.isoformat(),
            "end": end.moment.isoformat(),
            "windows": [record(plan, w, args.template) for w in found],
        }
    )


def record(plan: Plan, window: Window, template: str | None) -> dict[str, Any]:
    values = plan.values(window)
    row = {name: str(values[name]) for name in ("start", "end", "last", "partition")}
    row.update({"index": window.index, "partial": window.partial})
    if template:
        row["command"] = command(template, values)
    return row


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "start", nargs="?", help="first date: 2024-01-01, 2024-01 or 2024-01-01T06:00"
    )
    parser.add_argument("end", nargs="?", help="last date (included) or a time (not included)")
    parser.add_argument("--by", choices=UNITS, help="window size (default BACKFILLPLAN_BY or day)")
    parser.add_argument("--every", type=int, default=1, metavar="N", help="N units per window")
    parser.add_argument(
        "--template",
        help="command per window, with {start} {end} {last} "
        "{partition} {index} {count}; {start:%%Y%%m%%d} for another format",
    )
    parser.add_argument(
        "--as",
        dest="as_format",
        choices=FORMATS,
        default="list",
        help="list (default), csv, or a bash, powershell or cmd script",
    )
    parser.add_argument("--date-format", help="strftime format for the dates (default ISO)")
    parser.add_argument("--reverse", action="store_true", help="newest window first")
    parser.add_argument(
        "--no-align",
        action="store_true",
        help="start windows at the start date, not on calendar boundaries",
    )
    parser.add_argument("--max-windows", type=int, help="refuse bigger plans (default 10000)")


def check_offline(report: Report) -> None:
    found = windows(
        dt.datetime(2024, 1, 10), dt.datetime(2024, 4, 1), "month", 1, align=True, limit=10
    )
    assert [w.start.month for w in found] == [1, 2, 3] and found[0].partial
    report.say("month windows: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Backfill plan: a date range as windows, a CSV or a shell script.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
