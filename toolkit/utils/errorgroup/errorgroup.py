"""Error groups.

Turns thousands of error lines into a short list of patterns. Numbers, ids, UUIDs, hex,
IP addresses, e-mail addresses, quoted values and timestamps are replaced by placeholders, so
"order 4711 failed for 10.0.0.7" and "order 4712 failed for 10.0.0.9" become one pattern.
Each pattern has its count, first and last seen, the files it came from and one full example
(stack trace included). By default it groups errors and worse; ``--level warn`` adds
warnings. Standard library only.

Run it with::

    uv run errorgroup.py /var/log/app --since 24h
    uv run errorgroup.py "app.log*.gz" --level warn --top 30 --json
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
# --- log block (copied in loggrep, timeline and errorgroup; keep alike) ---
# Reads plain, .gz, .bz2 and .xz logs (or - for stdin), finds each line's timestamp and level,
# and joins continuation lines (stack traces) to the record they belong to.
import bz2  # noqa: E402
import datetime as dt  # noqa: E402
import glob  # noqa: E402
import gzip  # noqa: E402
import lzma  # noqa: E402
import zoneinfo  # noqa: E402

MONTHS = {
    m: i
    for i, m in enumerate(
        ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1
    )
}
STAMPS = (
    # 2026-12-06T02:50:39.123Z, 2026-12-06 02:50:39,123 +07:00, 20261206T025039Z
    re.compile(
        r"(?P<y>\d{4})-?(?P<mo>\d{2})-?(?P<d>\d{2})[T ](?P<h>\d{2}):?(?P<mi>\d{2}):?"
        r"(?P<s>\d{2})(?:[.,](?P<f>\d{1,9}))?\s?(?P<z>Z|[+-]\d{2}:?\d{2})?"
    ),
    # [06/Dec/2026:02:50:39 +0000] (Apache, nginx)
    re.compile(
        r"(?P<d>\d{2})/(?P<mon>[A-Za-z]{3})/(?P<y>\d{4}):(?P<h>\d{2}):(?P<mi>\d{2}):"
        r"(?P<s>\d{2})(?:\s(?P<z>[+-]\d{4}))?"
    ),
    # Dec  6 02:50:39 (syslog, no year)
    re.compile(
        r"(?P<mon>[A-Z][a-z]{2})\s{1,2}(?P<d>\d{1,2}) (?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})"
    ),
)
LEVELS = {"trace": 0, "debug": 1, "info": 2, "notice": 2, "warn": 3, "warning": 3, "error": 4,
          "err": 4, "severe": 4, "fatal": 5, "critical": 5, "crit": 5, "alert": 5, "emerg": 5,
          "panic": 5}  # fmt: skip
LEVEL_WORD = re.compile(r"\b(TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|ERR|SEVERE|FATAL|"
                        r"CRITICAL|CRIT|ALERT|EMERG|PANIC)\b", re.IGNORECASE)  # fmt: skip
JSON_TIME_KEYS = ("@timestamp", "timestamp", "time", "ts", "t", "date")
JSON_LEVEL_KEYS = ("level", "severity", "lvl", "loglevel", "log.level")
SEARCH_CHARS = 64  # a timestamp must start within this many characters of the line start


@dataclass
class Record:
    time: dt.datetime | None
    level: str
    lines: list[str]
    source: str = ""

    @property
    def text(self) -> str:
        return "\n".join(self.lines)

    @property
    def rank(self) -> int:
        return LEVELS.get(self.level, -1)


def log_paths(items: Sequence[str]) -> list[str]:
    """Files, folders (every file in them) and globs; - is stdin. Sorted, no duplicates."""
    found: list[str] = []
    for item in items:
        if item == "-":
            found.append(item)
            continue
        path = Path(item).expanduser()
        if path.is_dir():
            found += sorted(str(p) for p in path.iterdir() if p.is_file())
        elif path.is_file():
            found.append(str(path))
        else:
            matches = sorted(p for p in glob.glob(str(path), recursive=True) if Path(p).is_file())
            if not matches:
                raise bad_input("NO_FILE", f"{item!r} matches no file.", "Check the path or glob.")
            found += matches
    return list(dict.fromkeys(found))


def open_text(name: str) -> Any:
    if name == "-":
        return sys.stdin
    lower = name.lower()
    opener = (gzip.open if lower.endswith(".gz") else bz2.open if lower.endswith(".bz2")
              else lzma.open if lower.endswith((".xz", ".lzma")) else open)  # fmt: skip
    return opener(name, "rt", encoding="utf-8", errors="replace", newline="")


def zone(text: str | None, default: dt.tzinfo) -> dt.tzinfo:
    if not text:
        return default
    if text == "Z":
        return dt.UTC
    sign = -1 if text[0] == "-" else 1
    digits = text[1:].replace(":", "")
    return dt.timezone(sign * dt.timedelta(hours=int(digits[:2]), minutes=int(digits[2:4])))


def stamp_in(line: str, local: dt.tzinfo, year: int) -> dt.datetime | None:
    """The timestamp at (or near) the start of a line, as an aware time; None if there is none."""
    head = line[: SEARCH_CHARS + 40]
    if head.startswith("{"):
        return json_stamp(line, local)
    for pattern in STAMPS:
        match = pattern.search(head)
        if not match or match.start() > SEARCH_CHARS:
            continue
        parts = match.groupdict()
        try:
            month = int(parts["mo"]) if parts.get("mo") else MONTHS[parts["mon"].lower()]
            fraction = (parts.get("f") or "0")[:6].ljust(6, "0")
            return dt.datetime(int(parts.get("y") or year), month, int(parts["d"]),
                               int(parts["h"]), int(parts["mi"]), int(parts["s"]), int(fraction),
                               tzinfo=zone(parts.get("z"), local))  # fmt: skip
        except (KeyError, ValueError):
            continue
    return None


def json_stamp(line: str, local: dt.tzinfo) -> dt.datetime | None:
    try:
        data = json.loads(line)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    for key in JSON_TIME_KEYS:
        value = data.get(key)
        if isinstance(value, (int, float)) and value > 0:
            seconds = value / 1000 if value > 1e11 else value  # millis or seconds
            return dt.datetime.fromtimestamp(seconds, dt.UTC)
        if isinstance(value, str):
            found = stamp_in(value, local, dt.date.today().year)
            if found:
                return found
    return None


def level_in(line: str) -> str:
    if line.startswith("{"):
        with contextlib.suppress(ValueError, AttributeError):
            data = json.loads(line)
            for key in JSON_LEVEL_KEYS:
                if isinstance(data.get(key), str):
                    return data[key].lower()
    match = LEVEL_WORD.search(line[:160])
    return match.group(1).lower() if match else ""


def records(name: str, local: dt.tzinfo, label: str = "") -> Any:
    """Records of one log: a line with a timestamp starts one; lines without join it."""
    year = dt.date.today().year
    current: Record | None = None
    with open_text(name) as handle:
        for raw in handle:
            line = raw.rstrip("\r\n")
            if not line:
                continue
            when = stamp_in(line, local, year)
            if when is None and current is not None:
                current.lines.append(line)
                continue
            if current is not None:
                yield current
            current = Record(when, level_in(line), [line], label or name)
    if current is not None:
        yield current


def parse_when(text: str, local: dt.tzinfo, now: dt.datetime) -> dt.datetime:
    """An ISO time (2026-12-06 02:00, local unless it says Z or +hh:mm) or 'ago' (90m, 2h, 1d)."""
    text = text.strip()
    match = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(s|m|h|d)", text, re.IGNORECASE)
    if match:
        unit = {"s": 1, "m": 60, "h": 3600, "d": 86400}[match.group(2).lower()]
        return now - dt.timedelta(seconds=float(match.group(1)) * unit)
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        text += " 00:00:00"
    elif re.fullmatch(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}", text):
        text += ":00"
    found = stamp_in(text, local, now.year)
    if found is None:
        raise bad_input("BAD_TIME", f"{text!r} is not a time like 2026-12-06 02:00 or 2h (ago).")
    return found


def local_zone(env: Env, key: str) -> dt.tzinfo:
    name = env.get(key)
    if not name:
        return dt.datetime.now().astimezone().tzinfo or dt.UTC
    if re.fullmatch(r"Z|[+-]\d{2}:?\d{2}", name):
        return zone(name, dt.UTC)
    try:
        return zoneinfo.ZoneInfo(name)
    except (ValueError, KeyError, OSError):
        raise bad_input(
            "BAD_SETTING", f"{key} is not a time zone like Asia/Saigon or +07:00."
        ) from None


# --- log block: end ---

EXAMPLES = (
    ("uv run errorgroup.py /var/log/app --since 24h", "error patterns of the last day"),
    ('uv run errorgroup.py "app.log*.gz" --level warn --top 30', "warnings too, top 30"),
    ("uv run errorgroup.py app.log --all -e Timeout", "every line matching Timeout, grouped"),
)
ERRORS = (
    ("NO_FILE", 2, "A path matches no file.", "Check the path or glob."),
    ("BAD_TIME", 2, "--since or --until is not a time.", "Use 2026-12-06 02:00 or 24h."),
    ("NO_MATCH", 1, "No error lines were found.", "Try --level warn or --all."),
)
LEVEL_NAMES = ("trace", "debug", "info", "warn", "error", "fatal")
# Order matters: the specific shapes first, plain numbers last.
MASKS = (
    (
        re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"),
        "<time>",
    ),
    (
        re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I),
        "<uuid>",
    ),
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"), "<email>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"), "<ip>"),
    (re.compile(r"\b0x[0-9a-f]+\b|\b[0-9a-f]{12,}\b", re.I), "<hex>"),
    (re.compile(r"'[^']*'|\"[^\"]*\""), "<str>"),
    (re.compile(r"(?<![A-Za-z])\d+(?:\.\d+)?"), "<n>"),
)


def pattern_of(line: str) -> str:
    """The first line with its timestamp and level dropped and variable parts masked."""
    text = line.strip()
    if text.startswith("{"):
        with contextlib.suppress(ValueError, AttributeError):
            data = json.loads(text)
            text = str(data.get("msg") or data.get("message") or data.get("error") or text)
    for regex, mask in MASKS:
        text = regex.sub(mask, text)
    text = LEVEL_WORD.sub("", text, count=1)
    text = re.sub(r"^(?:[\s:|-]|\[?<time>\]?)+", "", text)
    return re.sub(r"\s+", " ", text).strip()[:300]


def exception_of(record: Record) -> str:
    """The last 'SomeError: ...' line of a stack trace, which usually names the cause."""
    found = ""
    for line in record.lines[1:]:
        if re.match(r"\s*(?:Caused by: )?[\w.$]+(?:Error|Exception|Fault)\b", line):
            found = line.strip()
    return found


@dataclass
class Group:
    pattern: str
    count: int = 0
    first: dt.datetime | None = None
    last: dt.datetime | None = None
    files: set[str] = field(default_factory=set)
    example: str = ""
    cause: str = ""

    def add(self, record: Record) -> None:
        self.count += 1
        self.files.add(record.source)
        if record.time is not None:
            self.first = record.time if self.first is None else min(self.first, record.time)
            self.last = record.time if self.last is None else max(self.last, record.time)
        if not self.example:
            self.example = "\n".join(record.lines[:40])
            self.cause = exception_of(record)


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    if not args.paths:
        raise bad_input("NO_FILE", "Give the logs to read.", "e.g. uv run errorgroup.py app.log")
    paths = log_paths(args.paths)
    local = local_zone(env, "ERRORGROUP_TZ")
    now = dt.datetime.now(dt.UTC)
    since = parse_when(args.since, local, now) if args.since else None
    until = parse_when(args.until, local, now) if args.until else None
    rank = -1 if args.all else LEVELS[args.level]
    wanted = [re.compile(p, re.IGNORECASE) for p in args.regex]
    groups: dict[str, Group] = {}
    scanned = 0
    for path in paths:
        for record in records(path, local, Path(path).name if path != "-" else "stdin"):
            scanned += 1
            if record.time is not None and (
                (since and record.time < since) or (until and record.time > until)
            ):
                continue
            if rank >= 0 and record.rank < rank:
                continue
            if wanted and not all(p.search(record.text) for p in wanted):
                continue
            key = pattern_of(record.lines[0])
            if args.by_cause and (cause := exception_of(record)):
                key = pattern_of(cause)
            groups.setdefault(key, Group(key)).add(record)
    ranked = sorted(groups.values(), key=lambda g: (-g.count, g.pattern))
    total = sum(g.count for g in ranked)
    report.say(
        f"{total} records in {len(ranked)} patterns ({scanned} records read, {len(paths)} files)"
    )
    for group in ranked[: args.top]:
        span = (
            f"{group.first:%m-%d %H:%M} .. {group.last:%m-%d %H:%M}"
            if group.first and group.last
            else "no time"
        )
        report.say(f"{group.count:>7}  {span}  {scrub(group.pattern, report.secrets)}")
        if group.cause and args.by_cause is False:
            report.say(f"{'':>9}cause: {scrub(group.cause, report.secrets)[:200]}")
    if len(ranked) > args.top:
        report.say(f"... {len(ranked) - args.top} more patterns (--top)")
    report.result.update(
        {
            "files": len(paths),
            "records": scanned,
            "matched": total,
            "patterns": [
                {
                    "pattern": scrub(g.pattern, report.secrets),
                    "count": g.count,
                    "first": g.first.isoformat() if g.first else None,
                    "last": g.last.isoformat() if g.last else None,
                    "files": sorted(g.files),
                    "cause": scrub(g.cause, report.secrets),
                    "example": scrub(g.example, report.secrets),
                }
                for g in ranked[: args.top]
            ],
        }
    )
    if not total:
        raise UtilError("NO_MATCH", EXIT_FAILED, f"No matching lines in {scanned} records.",
                        "Try --level warn, or --all with -e.")  # fmt: skip


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("paths", nargs="*", help="log files, folders or globs (- for stdin)")
    parser.add_argument(
        "--level", choices=LEVEL_NAMES, default="error", help="this level and worse (error)"
    )
    parser.add_argument("--all", action="store_true", help="every record, whatever its level")
    parser.add_argument(
        "-e", "--regex", action="append", default=[], help="must match (repeatable)"
    )
    parser.add_argument("--since", default="", help="from this time, or this long ago (24h)")
    parser.add_argument("--until", default="", help="up to this time, or this long ago")
    parser.add_argument(
        "--by-cause",
        action="store_true",
        help="group stack traces by their last exception line instead",
    )
    parser.add_argument("--top", type=int, default=20, help="patterns to list (20)")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Error groups: similar error lines grouped into patterns with counts.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
