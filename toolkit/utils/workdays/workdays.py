"""Working days.

Counts working days between two dates, adds or subtracts N working days, or checks one day,
for Vietnam. Public holidays come from the Labour Code: Tết Dương lịch, five days of Tết
Nguyên Đán (the last day of the lunar year and mùng 1 to 4), Giỗ Tổ Hùng Vương (10/3 lunar),
30/4, 1/5, Quốc khánh (2/9 and an adjacent day) and, from 2026, Ngày Văn hóa Việt Nam (24/11).
A holiday on a weekly day off moves to the next working day. The government's yearly swaps
go in ``WORKDAYS_EXTRA_OFF`` and ``WORKDAYS_EXTRA_WORK``.

Run it with::

    uv run workdays.py 2026-02-01 2026-02-28
    uv run workdays.py --from 2026-12-06 --add 10
    uv run workdays.py --from 2026-03-02 --add -5
    uv run workdays.py --is 2026-04-27
    uv run workdays.py --list 2026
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

# --- lunar block (copied from vnlunar; Ho Ngoc Duc's algorithm, UTC+7): begin ---
TZ_VN = 7.0
LUNATION = 29.530588853
JD_1900 = 2415021.076998695


def jd_from_date(day: int, month: int, year: int) -> int:
    a = (14 - month) // 12
    y = year + 4800 - a
    m = month + 12 * a - 3
    jd = day + (153 * m + 2) // 5 + 365 * y + y // 4 - y // 100 + y // 400 - 32045
    if jd < 2299161:  # Julian calendar before 15 October 1582
        jd = day + (153 * m + 2) // 5 + 365 * y + y // 4 - 32083
    return jd


def jd_to_date(jd: int) -> dt.date:
    if jd > 2299160:
        a = jd + 32044
        b = (4 * a + 3) // 146097
        c = a - (b * 146097) // 4
    else:
        b, c = 0, jd + 32082
    d = (4 * c + 3) // 1461
    e = c - (1461 * d) // 4
    m = (5 * e + 2) // 153
    return dt.date(b * 100 + d - 4800 + m // 10, m + 3 - 12 * (m // 10), e - (153 * m + 2) // 5 + 1)


def new_moon(k: int) -> float:
    """Julian day of the k-th new moon after 1 January 1900."""
    t = k / 1236.85
    t2, t3 = t * t, t * t * t
    dr = math.pi / 180
    jd1 = 2415020.75933 + 29.53058868 * k + 0.0001178 * t2 - 0.000000155 * t3
    jd1 += 0.00033 * math.sin((166.56 + 132.87 * t - 0.009173 * t2) * dr)
    m = 359.2242 + 29.10535608 * k - 0.0000333 * t2 - 0.00000347 * t3
    mpr = 306.0253 + 385.81691806 * k + 0.0107306 * t2 + 0.00001236 * t3
    f = 21.2964 + 390.67050646 * k - 0.0016528 * t2 - 0.00000239 * t3
    c1 = (0.1734 - 0.000393 * t) * math.sin(m * dr) + 0.0021 * math.sin(2 * dr * m)
    c1 = c1 - 0.4068 * math.sin(mpr * dr) + 0.0161 * math.sin(dr * 2 * mpr)
    c1 = c1 - 0.0004 * math.sin(dr * 3 * mpr)
    c1 = c1 + 0.0104 * math.sin(dr * 2 * f) - 0.0051 * math.sin(dr * (m + mpr))
    c1 = c1 - 0.0074 * math.sin(dr * (m - mpr)) + 0.0004 * math.sin(dr * (2 * f + m))
    c1 = c1 - 0.0004 * math.sin(dr * (2 * f - m)) - 0.0006 * math.sin(dr * (2 * f + mpr))
    c1 = c1 + 0.0010 * math.sin(dr * (2 * f - mpr)) + 0.0005 * math.sin(dr * (2 * mpr + m))
    if t < -11:
        delta = 0.001 + 0.000839 * t + 0.0002261 * t2 - 0.00000845 * t3 - 0.000000081 * t * t3
    else:
        delta = -0.000278 + 0.000265 * t + 0.000262 * t2
    return jd1 + c1 - delta


def new_moon_day(k: int) -> int:
    return math.floor(new_moon(k) + 0.5 + TZ_VN / 24)


def sun_longitude_sector(day_number: int) -> int:
    """Which of the 12 thirty-degree sectors the sun is in at local midnight (0-11)."""
    t = (day_number - 0.5 - TZ_VN / 24 - 2451545.0) / 36525
    t2 = t * t
    dr = math.pi / 180
    m = 357.52910 + 35999.05030 * t - 0.0001559 * t2 - 0.00000048 * t * t2
    l0 = 280.46645 + 36000.76983 * t + 0.0003032 * t2
    dl = (1.914600 - 0.004817 * t - 0.000014 * t2) * math.sin(dr * m)
    dl += (0.019993 - 0.000101 * t) * math.sin(dr * 2 * m) + 0.000290 * math.sin(dr * 3 * m)
    longitude = (l0 + dl) * dr
    longitude -= math.pi * 2 * math.floor(longitude / (math.pi * 2))
    return math.floor(longitude / math.pi * 6)


def lunar_month_11(year: int) -> int:
    k = math.floor((jd_from_date(31, 12, year) - 2415021) / LUNATION)
    start = new_moon_day(k)
    if sun_longitude_sector(start) >= 9:
        start = new_moon_day(k - 1)
    return start


def leap_month_offset(a11: int) -> int:
    k = math.floor((a11 - JD_1900) / LUNATION + 0.5)
    i = 1
    arc = sun_longitude_sector(new_moon_day(k + i))
    while True:
        last = arc
        i += 1
        arc = sun_longitude_sector(new_moon_day(k + i))
        if arc == last or i >= 14:
            return i - 1


@dataclass(frozen=True)
class LunarDate:
    day: int
    month: int
    year: int
    leap: bool


def solar_to_lunar(date: dt.date) -> LunarDate:
    day_number = jd_from_date(date.day, date.month, date.year)
    k = math.floor((day_number - JD_1900) / LUNATION)
    month_start = new_moon_day(k + 1)
    if month_start > day_number:
        month_start = new_moon_day(k)
    a11 = lunar_month_11(date.year)
    b11 = a11
    if a11 >= month_start:
        year = date.year
        a11 = lunar_month_11(date.year - 1)
    else:
        year = date.year + 1
        b11 = lunar_month_11(date.year + 1)
    day = day_number - month_start + 1
    diff = math.floor((month_start - a11) / 29)
    leap = False
    month = diff + 11
    if b11 - a11 > 365:
        leap_diff = leap_month_offset(a11)
        if diff >= leap_diff:
            month = diff + 10
            leap = diff == leap_diff
    if month > 12:
        month -= 12
    if month >= 11 and diff < 4:
        year -= 1
    return LunarDate(day, month, year, leap)


def lunar_to_solar(day: int, month: int, year: int, leap: bool = False) -> dt.date | None:
    """The solar date, or None when that lunar date does not exist (a leap month that year
    lacks, or day 30 of a 29-day month)."""
    if month < 11:
        a11, b11 = lunar_month_11(year - 1), lunar_month_11(year)
    else:
        a11, b11 = lunar_month_11(year), lunar_month_11(year + 1)
    k = math.floor(0.5 + (a11 - JD_1900) / LUNATION)
    offset = month - 11
    if offset < 0:
        offset += 12
    if b11 - a11 > 365:
        leap_offset = leap_month_offset(a11)
        leap_month = leap_offset - 2
        if leap_month < 0:
            leap_month += 12
        if leap and month != leap_month:
            return None
        if leap or offset >= leap_offset:
            offset += 1
    elif leap:
        return None
    month_start = new_moon_day(k + offset)
    result = jd_to_date(month_start + day - 1)
    if day > 29 and solar_to_lunar(result).day != day:
        return None
    return result


def last_day_of_lunar_year(year: int) -> dt.date:
    """The day before Tết of ``year + 1`` (30 or 29 tháng Chạp)."""
    tet = lunar_to_solar(1, 1, year + 1)
    assert tet is not None
    return tet - dt.timedelta(days=1)


# --- lunar block: end ---


DAY_NAMES = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
MAX_SPAN_DAYS = 366 * 50
EXAMPLES = (
    ("uv run workdays.py 2026-02-01 2026-02-28", "working days in a range, with the days off"),
    ("uv run workdays.py --from 2026-12-06 --add 10", "the date 10 working days later"),
    ("uv run workdays.py --from 2026-03-02 --add -5", "5 working days earlier"),
    ("uv run workdays.py --is 2026-04-27", "is it a working day, and if not why"),
    ("uv run workdays.py --list 2026", "every day off in a year"),
)
ERRORS = (
    ("BAD_INPUT", 2, "A date cannot be read, the range is backwards or over 50 years, or no "
     "action was given.", "Dates as 2026-02-17; give FROM TO, --from with --add, --is or --list."),
    ("BAD_SETTING", 2, "A WORKDAYS_ setting cannot be read.", "See the comments in .env."),
)  # fmt: skip


def national_day_partner(year: int) -> dt.date:
    """The day next to 2/9 that is off too: the one that joins the break to a weekend."""
    national = dt.date(year, 9, 2)
    if national.weekday() == 3:  # Thursday: Friday makes a four-day break
        return national + dt.timedelta(days=1)
    return national - dt.timedelta(days=1)


def statutory(year: int) -> dict[dt.date, str]:
    days = {dt.date(year, 1, 1): "Tết Dương lịch", dt.date(year, 4, 30): "Giải phóng miền Nam",
            dt.date(year, 5, 1): "Quốc tế Lao động", dt.date(year, 9, 2): "Quốc khánh",
            national_day_partner(year): "Quốc khánh (ngày liền kề)"}  # fmt: skip
    if year >= 2026:
        days[dt.date(year, 11, 24)] = "Ngày Văn hóa Việt Nam"
    tet = lunar_to_solar(1, 1, year)
    assert tet is not None
    days[tet - dt.timedelta(days=1)] = "Tết Nguyên Đán (cuối năm)"
    for offset in range(4):
        days[tet + dt.timedelta(days=offset)] = f"Tết Nguyên Đán (mùng {offset + 1})"
    hung = lunar_to_solar(10, 3, year)
    assert hung is not None
    days[hung] = "Giỗ Tổ Hùng Vương"
    return days


@dataclass
class Calendar:
    weekend: set[int]
    extra_off: set[dt.date]
    extra_work: set[dt.date]
    holidays_on: bool
    cache: dict[int, dict[dt.date, str]] = field(default_factory=dict)

    def days_off(self, year: int) -> dict[dt.date, str]:
        """Every day off that is not a plain weekend day, with its reason."""
        if year in self.cache:
            return self.cache[year]
        off: dict[dt.date, str] = {}
        if self.holidays_on:
            holidays = statutory(year)
            off.update(holidays)
            for day in sorted(holidays):
                if day.weekday() in self.weekend:
                    # Labour Code: a holiday on a weekly day off is taken on the next working day.
                    moved = day + dt.timedelta(days=1)
                    while moved.weekday() in self.weekend or moved in off:
                        moved += dt.timedelta(days=1)
                    off[moved] = f"nghỉ bù {holidays[day]}"
        for day in self.extra_off:
            if day.year == year:
                off.setdefault(day, "WORKDAYS_EXTRA_OFF")
        self.cache[year] = off
        return off

    def reason_off(self, day: dt.date) -> str | None:
        if day in self.extra_work:
            return None
        named = self.days_off(day.year).get(day)
        if named:
            return named
        if day.weekday() in self.weekend:
            return "cuối tuần"
        return None


def parse_date(text: str) -> dt.date:
    for fmt in ("%Y-%m-%d", "%d/%m/%Y"):
        with contextlib.suppress(ValueError):
            return dt.datetime.strptime(text.strip(), fmt).date()
    raise bad_input("BAD_INPUT", f"Cannot read the date {text!r}.", "Use 2026-02-17 or 17/2/2026.")


def parse_dates(items: list[str], key: str) -> set[dt.date]:
    dates = set()
    for item in items:
        try:
            dates.add(dt.date.fromisoformat(item.strip()))
        except ValueError:
            raise bad_input("BAD_SETTING", f"{key}: {item!r} is not a date like 2026-02-14.") \
                from None  # fmt: skip
    return dates


def calendar_from(ctx: Ctx) -> Calendar:
    env = ctx.env
    names = env.items("WORKDAYS_WEEKEND") or ["sat", "sun"]
    unknown = [n for n in names if n.lower()[:3] not in DAY_NAMES]
    if unknown:
        raise bad_input("BAD_SETTING", f"WORKDAYS_WEEKEND: unknown day {unknown[0]!r}.",
                        "Use mon, tue, wed, thu, fri, sat, sun.")  # fmt: skip
    return Calendar(
        weekend={DAY_NAMES.index(n.lower()[:3]) for n in names},
        extra_off=parse_dates(env.items("WORKDAYS_EXTRA_OFF"), "WORKDAYS_EXTRA_OFF"),
        extra_work=parse_dates(env.items("WORKDAYS_EXTRA_WORK"), "WORKDAYS_EXTRA_WORK"),
        holidays_on=not env.boolean("WORKDAYS_NO_HOLIDAYS", False),
    )


def count(cal: Calendar, start: dt.date, end: dt.date, report: Report) -> None:
    if end < start:
        raise bad_input("BAD_INPUT", "The end date is before the start date.")
    if (end - start).days > MAX_SPAN_DAYS:
        raise bad_input("BAD_INPUT", "The range is over 50 years.")
    working, off = 0, []
    day = start
    while day <= end:
        reason = cal.reason_off(day)
        if reason is None:
            working += 1
        elif reason != "cuối tuần":
            off.append({"date": day.isoformat(), "reason": reason})
        day += dt.timedelta(days=1)
    total = (end - start).days + 1
    report.say(f"{start} to {end}: {working} working days of {total} (both ends included)")
    for item in off:
        report.say(f"  {item['date']}  {item['reason']}")
    report.result.update({"from": start.isoformat(), "to": end.isoformat(), "days": total,
                          "working_days": working, "holidays": off})  # fmt: skip


def add(cal: Calendar, start: dt.date, steps: int, report: Report) -> None:
    if abs(steps) > 366 * 30:
        raise bad_input("BAD_INPUT", "--add is limited to about 30 years of working days.")
    direction = 1 if steps >= 0 else -1
    day, left = start, abs(steps)
    while left:
        day += dt.timedelta(days=direction)
        if cal.reason_off(day) is None:
            left -= 1
    report.say(f"{start} {'+' if steps >= 0 else '-'} {abs(steps)} working days = {day} "
               f"({DAY_NAMES[day.weekday()]})")  # fmt: skip
    report.result.update({"from": start.isoformat(), "add": steps, "date": day.isoformat()})


def check(cal: Calendar, day: dt.date, report: Report) -> None:
    reason = cal.reason_off(day)
    report.say(f"{day} ({DAY_NAMES[day.weekday()]}): " +
               ("working day" if reason is None else f"day off, {reason}"))  # fmt: skip
    report.result.update({"date": day.isoformat(), "working": reason is None, "reason": reason})


def list_year(cal: Calendar, year: int, report: Report) -> None:
    off = {d: r for d, r in cal.days_off(year).items() if d not in cal.extra_work}
    for day in sorted(off):
        report.say(f"{day}  {DAY_NAMES[day.weekday()]}  {off[day]}")
    report.result.update({"year": year, "days_off": [{"date": d.isoformat(), "reason": off[d]}
                                                     for d in sorted(off)]})  # fmt: skip


def work(ctx: Ctx) -> None:
    args, report = ctx.args, ctx.report
    cal = calendar_from(ctx)
    if args.list is not None:
        if not 1900 <= args.list <= 2199:
            raise bad_input("BAD_INPUT", "--list takes a year from 1900 to 2199.")
        list_year(cal, args.list, report)
    elif args.is_day:
        check(cal, parse_date(args.is_day), report)
    elif args.add is not None:
        add(cal, parse_date(args.start) if args.start else dt.date.today(), args.add, report)
    elif args.dates and len(args.dates) == 2:
        count(cal, parse_date(args.dates[0]), parse_date(args.dates[1]), report)
    else:
        raise bad_input("BAD_INPUT", "Give FROM TO, --add N, --is DATE or --list YEAR.",
                        "e.g. workdays.py 2026-02-01 2026-02-28")  # fmt: skip
    if cal.holidays_on and not cal.extra_off:
        report.warn("Only the Labour Code's days are used; add the government's swapped days "
                    "for a year with WORKDAYS_EXTRA_OFF and WORKDAYS_EXTRA_WORK.")  # fmt: skip


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("dates", nargs="*", help="FROM TO: count working days in between")
    parser.add_argument("--from", dest="start", help="start date for --add (default today)")
    parser.add_argument("--add", type=int, help="add this many working days (negative goes back)")
    parser.add_argument("--is", dest="is_day", metavar="DATE", help="check one day")
    parser.add_argument("--list", type=int, metavar="YEAR", help="list the days off in a year")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Working days: count and add working days with Vietnam's holidays.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
