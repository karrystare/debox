"""Cron explain.

Reads a cron string (five fields, or a macro such as ``@daily``) and says it in words, then
lists its next run times in a time zone. Day of month and day of week combine the way Vixie
cron and most Unix crons do: when both are restricted, either one is enough. Times that a
daylight-saving jump skips are left out and named. Works offline.

Run it with::

    uv run cronexplain.py "0 9 * * 1-5"
    uv run cronexplain.py "*/15 0-6 * * *" --tz Europe/Berlin --count 10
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

import datetime as dt  # noqa: E402
import zoneinfo  # noqa: E402

MACROS = {
    "@yearly": "0 0 1 1 *",
    "@annually": "0 0 1 1 *",
    "@monthly": "0 0 1 * *",
    "@weekly": "0 0 * * 0",
    "@daily": "0 0 * * *",
    "@midnight": "0 0 * * *",
    "@hourly": "0 * * * *",
}
MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
DAYS = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")
MONTH_WORDS = ("January", "February", "March", "April", "May", "June", "July", "August",
               "September", "October", "November", "December")  # fmt: skip
DAY_WORDS = ("Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday")
SEARCH_YEARS = 10  # long enough for 29 February on a given weekday rule to come round

EXAMPLES = (
    ('uv run cronexplain.py "0 9 * * 1-5"', "words and the next 5 runs here"),
    ('uv run cronexplain.py "30 2 * * *" --tz Europe/Berlin', "in another time zone"),
    ('uv run cronexplain.py "@monthly" --count 12 --from 2027-01-01', "from a given date"),
)

ERRORS = (
    ("BAD_CRON", 2, "The cron string is not five valid fields.", "See the message."),
    ("UNKNOWN_ZONE", 2, "The time zone name is unknown.", "Use an IANA name like Asia/Saigon."),
    ("BAD_TIME", 2, "--from is not an ISO date or time.", "Use 2027-01-01 or 2027-01-01T09:00."),
    ("NEVER_RUNS", 1, "The string matches no date.", "Check the day and month fields."),
)


@dataclass(frozen=True)
class Spec:
    name: str
    low: int
    high: int
    names: tuple[str, ...] = ()
    words: tuple[str, ...] = ()
    first_name: int = 0  # the number of the first name: 1 for months, 0 for days


SPECS = (
    Spec("minute", 0, 59),
    Spec("hour", 0, 23),
    Spec("day of month", 1, 31),
    Spec("month", 1, 12, MONTHS, MONTH_WORDS, 1),
    Spec("day of week", 0, 7, DAYS, DAY_WORDS, 0),
)


@dataclass(frozen=True)
class Cron:
    text: str
    raw: tuple[str, ...]
    values: tuple[frozenset[int], ...]

    @property
    def any_day(self) -> bool:
        """Vixie cron: if either day field starts with ``*``, both must match (AND)."""
        return self.raw[2].startswith("*") or self.raw[4].startswith("*")

    def day_matches(self, day: dt.date) -> bool:
        if day.month not in self.values[3]:
            return False
        by_date = day.day in self.values[2]
        by_weekday = day.isoweekday() % 7 in self.values[4]
        return by_date and by_weekday if self.any_day else by_date or by_weekday


def bad_cron(message: str) -> UtilError:
    return bad_input("BAD_CRON", message, 'Five fields: minute hour day-of-month month '
                     'day-of-week, e.g. "0 9 * * 1-5".')  # fmt: skip


def number(text: str, spec: Spec) -> int:
    word = text.lower()
    if word in spec.names:
        return spec.names.index(word) + spec.first_name
    if not text.isdigit():
        raise bad_cron(
            f"{spec.name}: {text!r} is not a number"
            + (f" or a name like {spec.names[0].upper()}" if spec.names else "")
            + "."
        )
    value = int(text)
    if not spec.low <= value <= spec.high:
        raise bad_cron(f"{spec.name}: {value} is outside {spec.low}-{spec.high}.")
    return value


def parse_field(text: str, spec: Spec) -> frozenset[int]:
    values: set[int] = set()
    for part in text.split(","):
        base, slash, step_text = part.partition("/")
        if not base or (slash and (not step_text.isdigit() or int(step_text) == 0)):
            raise bad_cron(f"{spec.name}: {part!r} is not a value, range or step.")
        step = int(step_text) if slash else 1
        if base in ("*", "?"):
            low, high = spec.low, spec.high if spec.name != "day of week" else 6
        elif "-" in base:
            first, _, last = base.partition("-")
            low, high = number(first, spec), number(last, spec)
            if low > high:
                raise bad_cron(f"{spec.name}: the range {base} runs backwards; "
                               "split it, e.g. 22-23,0-2.")  # fmt: skip
        else:
            low = number(base, spec)
            high = spec.high if slash else low
        values.update(range(low, high + 1, step))
    if spec.name == "day of week" and 7 in values:
        values = (values - {7}) | {0}
    return frozenset(values)


def split_zone(text: str) -> tuple[str, str | None]:
    """``CRON_TZ=UTC 0 9 * * *`` -> ("0 9 * * *", "UTC")."""
    match = re.match(r"^\s*(?:CRON_TZ|TZ)=(\S+)\s+(.*)$", text)
    return (match.group(2), match.group(1)) if match else (text, None)


def parse(text: str) -> Cron:
    body = MACROS.get(text.strip().lower(), text.strip())
    if body.lower() == "@reboot":
        raise bad_cron("@reboot runs once at start-up; it has no schedule to explain.")
    raw = tuple(body.split())
    if len(raw) in (6, 7):
        raise bad_cron(f"{len(raw)} fields look like Quartz or Spring, with seconds first; "
                       "drop the seconds (and year) field.")  # fmt: skip
    if len(raw) != 5:
        raise bad_cron(f"Expected five fields, found {len(raw)}.")
    values = tuple(parse_field(part, spec) for part, spec in zip(raw, SPECS, strict=True))
    return Cron(text.strip(), raw, values)


# --- words ---


def label(value: int, spec: Spec) -> str:
    if spec.words:
        return spec.words[(value - spec.first_name) % len(spec.words)]
    return str(value)


def join(items: list[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def ordinal(n: int) -> str:
    suffix = "th" if 10 <= n % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    return f"{n}{suffix}"


def part_words(part: str, spec: Spec, unit: str) -> str:
    base, slash, step = part.partition("/")
    if base in ("*", "?"):
        span = f"every {unit}" if not slash else f"every {step} {unit}s"
        return span if not slash or step != "1" else f"every {unit}"
    if "-" in base:
        first, _, last = base.partition("-")
        span = f"{label(number(first, spec), spec)} through {label(number(last, spec), spec)}"
        return f"every {step} {unit}s from {span}" if slash else span
    start = label(number(base, spec), spec)
    return f"every {step} {unit}s from {start}" if slash else start


def field_words(text: str, spec: Spec, unit: str) -> str:
    return join([part_words(part, spec, unit) for part in text.split(",")])


def simple(text: str) -> bool:
    return bool(re.fullmatch(r"[0-9]+(,[0-9]+)*", text))


def time_words(cron: Cron) -> str:
    minute, hour = cron.raw[0], cron.raw[1]
    if simple(minute) and simple(hour):
        times = [f"{h:02d}:{m:02d}" for h in sorted(cron.values[1]) for m in sorted(cron.values[0])]
        if len(times) <= 6:
            return "At " + join(times)
    repeating = minute == "*" or minute.startswith("*/")
    if minute == "*":
        minutes = "Every minute"
    elif minute.startswith("*/"):
        minutes = f"Every {minute[2:]} minutes"
    else:
        minutes = f"At minute {field_words(minute, SPECS[0], 'minute')}"
    if hour == "*":
        return minutes if repeating else minutes + " past every hour"
    hours = field_words(hour, SPECS[1], "hour")
    if not hours.startswith("every"):
        hours = ("hours " if len(cron.values[1]) > 1 else "hour ") + hours
    return minutes + (f", during {hours}" if repeating else f" past {hours}")


def day_words(cron: Cron) -> str:
    dom, month, dow = cron.raw[2], cron.raw[3], cron.raw[4]
    parts = []
    on_date = f"on day {field_words(dom, SPECS[2], 'day')} of the month"
    on_day = f"on {field_words(dow, SPECS[4], 'day')}"
    if dom != "*" and dow != "*":
        parts.append(
            f"{on_date} or {on_day}" if not cron.any_day else f"{on_date} if it is {on_day[3:]}"
        )
    elif dom != "*":
        parts.append(on_date)
    elif dow != "*":
        parts.append(on_day)
    if month != "*":
        parts.append(f"in {field_words(month, SPECS[3], 'month')}")
    return ", ".join(parts)


def words(cron: Cron) -> str:
    days = day_words(cron)
    return time_words(cron) + (", " + days if days else "") + "."


# --- next runs ---


def local_zone(report: Report) -> dt.tzinfo:
    name = os.environ.get("TZ", "").lstrip(":")
    if not name:
        with contextlib.suppress(OSError):
            target = str(Path("/etc/localtime").resolve())
            if "zoneinfo/" in target:
                name = target.split("zoneinfo/", 1)[1]
    if name:
        with contextlib.suppress(zoneinfo.ZoneInfoNotFoundError, ValueError):
            return zoneinfo.ZoneInfo(name)
    here = dt.datetime.now().astimezone().tzinfo
    report.warn("Could not name this computer's time zone; using its current offset, which "
                "does not follow daylight saving. Pass --tz for exact times.")  # fmt: skip
    return here or dt.UTC


def zone(name: str) -> dt.tzinfo:
    try:
        return zoneinfo.ZoneInfo(name)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError):
        raise bad_input("UNKNOWN_ZONE", f"Unknown time zone {name!r}.",
                        "Use an IANA name such as Europe/Berlin or UTC.") from None  # fmt: skip


def exists(moment: dt.datetime) -> bool:
    """False for a wall-clock time a daylight-saving jump skips."""
    back = moment.astimezone(dt.UTC).astimezone(moment.tzinfo)
    return back.replace(tzinfo=None) == moment.replace(tzinfo=None)


def next_runs(
    cron: Cron, start: dt.datetime, count: int
) -> tuple[list[dt.datetime], list[dt.datetime]]:
    """The next ``count`` runs after ``start`` and the wall-clock times skipped on the way."""
    runs: list[dt.datetime] = []
    skipped: list[dt.datetime] = []
    tz = start.tzinfo
    day = start.date()
    last = day + dt.timedelta(days=366 * SEARCH_YEARS)
    while day <= last and len(runs) < count:
        if cron.day_matches(day):
            for hour in sorted(cron.values[1]):
                for minute in sorted(cron.values[0]):
                    moment = dt.datetime(day.year, day.month, day.day, hour, minute, tzinfo=tz)
                    if moment <= start:
                        continue
                    if not exists(moment):
                        skipped.append(moment)
                        continue
                    runs.append(moment)
                    if len(runs) == count:
                        return runs, skipped
        day += dt.timedelta(days=1)
    return runs, skipped


def start_time(text: str | None, tz: dt.tzinfo) -> dt.datetime:
    if not text:
        return dt.datetime.now(tz).replace(second=0, microsecond=0)
    try:
        moment = dt.datetime.fromisoformat(text)
    except ValueError:
        raise bad_input("BAD_TIME", f"--from {text!r} is not an ISO date or time.",
                        "Use 2027-01-01 or 2027-01-01T09:00.") from None  # fmt: skip
    # The first run may be at the start minute itself, so start just before it.
    moment = moment.replace(tzinfo=tz) if moment.tzinfo is None else moment.astimezone(tz)
    return moment - dt.timedelta(microseconds=1)


def zone_name(tz: dt.tzinfo) -> str:
    return getattr(tz, "key", None) or dt.datetime.now(tz).tzname() or "local"


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    if not args.cron:
        raise bad_cron("Give a cron string.")
    text, inline_zone = split_zone(" ".join(args.cron))
    cron = parse(text)
    name = args.tz or inline_zone or env.get("CRONEXPLAIN_TZ")
    tz = zone(name) if name else local_zone(report)
    count = args.count or env.integer("CRONEXPLAIN_COUNT", 5, 1, 1000)
    runs, skipped = next_runs(cron, start_time(args.start, tz), count)
    sentence = words(cron)
    report.say(" ".join(cron.raw) + (f"  ({cron.text})" if cron.text.startswith("@") else ""))
    report.say(sentence)
    report.result.update(
        {
            "cron": " ".join(cron.raw),
            "words": sentence,
            "timezone": zone_name(tz),
            "next": [run.isoformat() for run in runs],
            "skipped": [moment.replace(tzinfo=None).isoformat() for moment in skipped],
            "fields": {
                spec.name: sorted(values) for spec, values in zip(SPECS, cron.values, strict=True)
            },
        }
    )
    if not runs:
        raise UtilError("NEVER_RUNS", EXIT_FAILED, f"{' '.join(cron.raw)} matches no date in "
                        f"the next {SEARCH_YEARS} years.", "Check the day and month fields, "
                        "e.g. 31 in a 30-day month.")  # fmt: skip
    report.say(f"Next {len(runs)} runs ({zone_name(tz)}):")
    for run in runs:
        report.say(f"  {run:%Y-%m-%d %a %H:%M} {offset(run)}")
    for moment in skipped:
        report.say(f"  skipped {moment:%Y-%m-%d %H:%M}: the clocks jump past it (daylight saving)")


def offset(moment: dt.datetime) -> str:
    text = moment.strftime("%z")
    return f"{text[:3]}:{text[3:]}" if text else ""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("cron", nargs="*", help='the cron string, quoted: "0 9 * * 1-5"')
    parser.add_argument("--tz", help="time zone for the run times (default CRONEXPLAIN_TZ or "
                        "this computer's)")  # fmt: skip
    parser.add_argument("--count", type=int, help="how many next runs (default 5)")
    parser.add_argument("--from", dest="start", metavar="TIME",
                        help="list runs from this ISO date or time (default now)")  # fmt: skip


def check_offline(report: Report) -> None:
    cron = parse("0 9 * * 1-5")
    start = dt.datetime(2027, 1, 1, tzinfo=zoneinfo.ZoneInfo("Europe/Berlin"))
    runs, _ = next_runs(cron, start, 1)
    assert runs[0].isoformat() == "2027-01-01T09:00:00+01:00", runs
    report.say(f"{cron.text}: {words(cron)} ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Cron explain: a cron string in words and its next run times.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
