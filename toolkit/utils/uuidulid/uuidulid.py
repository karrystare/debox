"""UUID and ULID generator and decoder.

Generates UUIDs of every version in RFC 9562 (1, 3, 4, 5, 6, 7 and 8, plus the nil and max
values) and ULIDs, one or many at a time, and decodes any of them: version, variant, the time
inside time-based ones (v1, v6, v7, ULID) in UTC and local time, and the clock sequence and
node of v1 and v6. Version 6, 7 and 8 and ULIDs are written here, because Python 3.12's
`uuid` module lacks them; v7 and ULIDs made in one run are strictly increasing.

Run it with::

    uv run uuidulid.py                      # one random UUID (v4)
    uv run uuidulid.py gen --v 7 --count 5
    uv run uuidulid.py decode 01JEB6Z4B1M5R0J3T2V4K6N8PQ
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

import secrets as _random  # noqa: E402
import uuid  # noqa: E402
from datetime import UTC, datetime, timedelta  # noqa: E402

VERSIONS = ("1", "3", "4", "5", "6", "7", "8", "nil", "max", "ulid")
NAMESPACES = {
    "dns": uuid.NAMESPACE_DNS,
    "url": uuid.NAMESPACE_URL,
    "oid": uuid.NAMESPACE_OID,
    "x500": uuid.NAMESPACE_X500,
}
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
GREGORIAN = datetime(1582, 10, 15, tzinfo=UTC)
MAX_COUNT = 100_000

EXAMPLES = (
    ("uv run uuidulid.py", "one random UUID (v4)"),
    ("uv run uuidulid.py gen --v 7 --count 5", "five time-ordered UUIDs"),
    ("uv run uuidulid.py gen --v 5 --namespace dns --name example.com", "name-based, repeatable"),
    ("uv run uuidulid.py gen --v ulid --count 3", "ULIDs"),
    ("uv run uuidulid.py decode <uuid-or-ulid> ...", "version, time, node"),
    ("cat ids.txt | uv run uuidulid.py decode -", "decode one per line"),
)

ERRORS = (
    (
        "BAD_VALUE",
        2,
        "A value is neither a UUID nor a ULID.",
        "UUIDs have 32 hex digits; ULIDs have 26 Crockford base32 letters.",
    ),
    (
        "MISSING_NAME",
        2,
        "Versions 3 and 5 need --name (and --namespace).",
        "e.g. --namespace dns --name example.com",
    ),
)


class Clock:
    """Strictly increasing v7 UUIDs and ULIDs within one run."""

    def __init__(self) -> None:
        self.last_ms = -1
        self.last_rand = 0

    def next(self, bits: int) -> tuple[int, int]:
        ms = time.time_ns() // 1_000_000
        if ms <= self.last_ms:
            ms = self.last_ms
            rand = self.last_rand + 1
            if rand >= 1 << bits:  # overflow: borrow the next millisecond
                ms, rand = ms + 1, _random.randbits(bits - 1)
        else:
            rand = _random.randbits(bits - 1)  # leave room to count up
        self.last_ms, self.last_rand = ms, rand
        return ms, rand


def _with_version(value: int, version: int) -> uuid.UUID:
    value &= ~(0xF << 76)
    value |= version << 76
    value &= ~(0x3 << 62)
    value |= 0x2 << 62  # RFC variant 10
    return uuid.UUID(int=value)


def uuid6() -> uuid.UUID:
    u1 = uuid.uuid1()
    ts = u1.time  # 60 bits of 100 ns since 1582-10-15
    value = (ts >> 12) << 80 | (ts & 0xFFF) << 64 | (u1.int & ((1 << 64) - 1))
    return _with_version(value, 6)


def uuid7(clock: Clock) -> uuid.UUID:
    ms, rand = clock.next(74)
    rand_a, rand_b = rand >> 62, rand & ((1 << 62) - 1)
    return _with_version(ms << 80 | rand_a << 64 | rand_b, 7)


def uuid8() -> uuid.UUID:
    """Version 8 is for custom layouts; this one fills the free bits with random data."""
    return _with_version(_random.randbits(128), 8)


def ulid(clock: Clock) -> str:
    ms, rand = clock.next(80)
    value = ms << 80 | rand
    return "".join(CROCKFORD[(value >> shift) & 31] for shift in range(125, -1, -5))


def ulid_to_int(text: str) -> int:
    value = 0
    for ch in text.upper().replace("I", "1").replace("L", "1").replace("O", "0"):
        index = CROCKFORD.find(ch)
        if index < 0:
            raise ValueError(ch)
        value = value << 5 | index
    if value >> 128:
        raise ValueError("too large")
    return value


def _time(dt: datetime) -> dict[str, str]:
    return {
        "utc": dt.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "local": dt.astimezone().isoformat(timespec="milliseconds"),
    }


def decode(raw: str) -> dict[str, Any]:
    text = raw.strip().strip("{}")
    text = re.sub(r"^urn:uuid:", "", text, flags=re.IGNORECASE)
    if len(text) == 26 and re.fullmatch(r"[0-9A-Za-z]+", text):
        try:
            value = ulid_to_int(text)
        except ValueError:
            raise bad_input("BAD_VALUE", f"{raw!r} is not a valid ULID.") from None
        ms = value >> 80
        return {
            "input": raw,
            "type": "ulid",
            "time": _time(datetime.fromtimestamp(ms / 1000, UTC)),
            "as_uuid": str(uuid.UUID(int=value)),
        }
    try:
        value = uuid.UUID(text)
    except ValueError:
        raise bad_input("BAD_VALUE", f"{raw!r} is neither a UUID nor a ULID.") from None
    row: dict[str, Any] = {"input": raw, "type": "uuid", "uuid": str(value)}
    if value.int == 0:
        return {**row, "version": "nil"}
    if value.int == (1 << 128) - 1:
        return {**row, "version": "max"}
    variant = {
        uuid.RFC_4122: "RFC 9562",
        uuid.RESERVED_NCS: "NCS (reserved)",
        uuid.RESERVED_MICROSOFT: "Microsoft GUID (reserved)",
        uuid.RESERVED_FUTURE: "reserved",
    }[value.variant]
    version = (value.int >> 76) & 0xF
    row.update({"version": version, "variant": variant})
    if value.variant != uuid.RFC_4122:
        return row
    if version in (1, 6):
        v6_time = (value.int >> 80) << 12 | (value.int >> 64) & 0xFFF
        ts = value.time if version == 1 else v6_time
        row["time"] = _time(GREGORIAN + timedelta(microseconds=ts // 10))
        row["clock_seq"] = value.clock_seq
        node = value.node
        row["node"] = ":".join(f"{(node >> s) & 0xFF:02x}" for s in range(40, -1, -8))
        row["node_is_mac"] = not (node >> 40) & 1
    elif version == 7:
        row["time"] = _time(datetime.fromtimestamp((value.int >> 80) / 1000, UTC))
    elif version in (3, 5):
        row["note"] = "name-based (MD5)" if version == 3 else "name-based (SHA-1)"
    elif version == 4:
        row["note"] = "random"
    elif version == 8:
        row["note"] = "custom layout (vendor-specific)"
    return row


def generate(version: str, args: argparse.Namespace, clock: Clock) -> str:
    if version == "ulid":
        return ulid(clock)
    if version in ("3", "5"):
        if not args.name:
            raise bad_input("MISSING_NAME", "Versions 3 and 5 need --name.")
        raw = (args.namespace or "dns").lower()
        try:
            namespace = NAMESPACES.get(raw) or uuid.UUID(raw)
        except ValueError:
            raise bad_input(
                "BAD_VALUE", f"--namespace {raw!r} is not dns, url, oid, x500 or a UUID."
            ) from None
        value = (uuid.uuid3 if version == "3" else uuid.uuid5)(namespace, args.name)
    else:
        value = {
            "1": uuid.uuid1,
            "4": uuid.uuid4,
            "6": uuid6,
            "7": lambda: uuid7(clock),
            "8": uuid8,
            "nil": lambda: uuid.UUID(int=0),
            "max": lambda: uuid.UUID(int=(1 << 128) - 1),
        }[version]()
    text = str(value).upper() if args.upper else str(value)
    return "{" + text + "}" if args.braces else text


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    command = args.command or "gen"
    if command == "decode":
        values = list(args.values)
        if values == ["-"] or (not values and not sys.stdin.isatty()):
            values = [line for line in sys.stdin.read().split() if line.strip()]
        if not values:
            raise bad_input("MISSING_INPUT", "Name a UUID or ULID to decode, or '-' for stdin.")
        rows = [decode(v) for v in values]
        report.result["decoded"] = rows
        for row in rows:
            parts = [f"{row['input']}: {row['type']}"]
            if "version" in row:
                parts.append(
                    f"v{row['version']}" if isinstance(row["version"], int) else row["version"]
                )
            if "variant" in row:
                parts.append(row["variant"])
            if "time" in row:
                parts.append(f"time {row['time']['utc']} ({row['time']['local']})")
            if "node" in row:
                parts.append(f"node {row['node']}{'' if row['node_is_mac'] else ' (random)'}")
            if "note" in row:
                parts.append(row["note"])
            if "as_uuid" in row:
                parts.append(f"as UUID {row['as_uuid']}")
            report.say(", ".join(parts))
        return
    if args.values:
        raise bad_input("BAD_VALUE", "gen takes no values; did you mean decode?")
    version = (args.v or env.choice("UUID_DEFAULT_VERSION", VERSIONS, "4")).lower()
    if version not in VERSIONS:
        raise bad_input("BAD_VALUE", f"--v must be one of {', '.join(VERSIONS)}.")
    count = args.count if args.count is not None else 1
    if not 1 <= count <= MAX_COUNT:
        raise bad_input("BAD_VALUE", f"--count must be 1 to {MAX_COUNT}.")
    clock = Clock()
    values = [generate(version, args, clock) for _ in range(count)]
    report.result.update({"version": version, "values": values})
    if not report.json_mode and not report.quiet:
        sys.stdout.write("\n".join(values) + "\n")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "command", nargs="?", choices=("gen", "decode"), help="gen (default) or decode"
    )
    parser.add_argument("values", nargs="*", help="decode: UUIDs or ULIDs, or - for stdin")
    parser.add_argument(
        "--v", help=f"version: {', '.join(VERSIONS)} (UUID_DEFAULT_VERSION, default 4)"
    )
    parser.add_argument("--count", type=int, help="how many (default 1)")
    parser.add_argument("--namespace", help="v3/v5: dns, url, oid, x500 or a UUID (default dns)")
    parser.add_argument("--name", help="v3/v5: the name to hash")
    parser.add_argument("--upper", action="store_true", help="upper-case hex")
    parser.add_argument("--braces", action="store_true", help="{...} like Windows GUIDs")


def check_offline(report: Report) -> None:
    clock = Clock()
    assert decode(str(uuid7(clock)))["version"] == 7 and decode(ulid(clock))["type"] == "ulid"
    report.say("generate and decode: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "UUID and ULID generator and decoder (RFC 9562 versions 1-8, nil, max, ULID).",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
