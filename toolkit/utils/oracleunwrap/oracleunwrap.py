"""Oracle PL/SQL unwrap.

Turns PL/SQL that was obfuscated with Oracle's `wrap` utility or `DBMS_DDL.WRAP` (the 10g and
later format) back into readable source, so you can recover your own code when the original
files are lost. It reads `.plb`/`.sql` files or folders, or reads the wrapped objects straight
from `ALL_SOURCE` in a database, and writes one runnable `CREATE OR REPLACE` script per
object. The older 9i format is recognised and reported, not decoded.

Use it only on code you own or are allowed to read: wrapping is how vendors protect theirs.

Run it with::

    uv run oracleunwrap.py pkg_body.plb
    uv run oracleunwrap.py ./wrapped/ --out ./source/
    uv run oracleunwrap.py --db             # objects in UNWRAP_OBJECTS, from ALL_SOURCE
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

import base64  # noqa: E402
import binascii  # noqa: E402
import zlib  # noqa: E402

# The byte substitution Oracle applies before base64 (10g and later), as published by
# Pete Finnigan and David Litchfield. Byte b of the decoded payload maps to TABLE[b].
TABLE = bytes(
    (
        0x3D,
        0x65,
        0x85,
        0xB3,
        0x18,
        0xDB,
        0xE2,
        0x87,
        0xF1,
        0x52,
        0xAB,
        0x63,
        0x4B,
        0xB5,
        0xA0,
        0x5F,
        0x7D,
        0x68,
        0x7B,
        0x9B,
        0x24,
        0xC2,
        0x28,
        0x67,
        0x8A,
        0xDE,
        0xA4,
        0x26,
        0x1E,
        0x03,
        0xEB,
        0x17,
        0x6F,
        0x34,
        0x3E,
        0x7A,
        0x3F,
        0xD2,
        0xA9,
        0x6A,
        0x0F,
        0xE9,
        0x35,
        0x56,
        0x1F,
        0xB1,
        0x4D,
        0x10,
        0x78,
        0xD9,
        0x75,
        0xF6,
        0xBC,
        0x41,
        0x04,
        0x81,
        0x61,
        0x06,
        0xF9,
        0xAD,
        0xD6,
        0xD5,
        0x29,
        0x7E,
        0x86,
        0x9E,
        0x79,
        0xE5,
        0x05,
        0xBA,
        0x84,
        0xCC,
        0x6E,
        0x27,
        0x8E,
        0xB0,
        0x5D,
        0xA8,
        0xF3,
        0x9F,
        0xD0,
        0xA2,
        0x71,
        0xB8,
        0x58,
        0xDD,
        0x2C,
        0x38,
        0x99,
        0x4C,
        0x48,
        0x07,
        0x55,
        0xE4,
        0x53,
        0x8C,
        0x46,
        0xB6,
        0x2D,
        0xA5,
        0xAF,
        0x32,
        0x22,
        0x40,
        0xDC,
        0x50,
        0xC3,
        0xA1,
        0x25,
        0x8B,
        0x9C,
        0x16,
        0x60,
        0x5C,
        0xCF,
        0xFD,
        0x0C,
        0x98,
        0x1C,
        0xD4,
        0x37,
        0x6D,
        0x3C,
        0x3A,
        0x30,
        0xE8,
        0x6C,
        0x31,
        0x47,
        0xF5,
        0x33,
        0xDA,
        0x43,
        0xC8,
        0xE3,
        0x5E,
        0x19,
        0x94,
        0xEC,
        0xE6,
        0xA3,
        0x95,
        0x14,
        0xE0,
        0x9D,
        0x64,
        0xFA,
        0x59,
        0x15,
        0xC5,
        0x2F,
        0xCA,
        0xBB,
        0x0B,
        0xDF,
        0xF2,
        0x97,
        0xBF,
        0x0A,
        0x76,
        0xB4,
        0x49,
        0x44,
        0x5A,
        0x1D,
        0xF0,
        0x00,
        0x96,
        0x21,
        0x80,
        0x7F,
        0x1A,
        0x82,
        0x39,
        0x4F,
        0xC1,
        0xA7,
        0xD7,
        0x0D,
        0xD1,
        0xD8,
        0xFF,
        0x13,
        0x93,
        0x70,
        0xEE,
        0x5B,
        0xEF,
        0xBE,
        0x09,
        0xB9,
        0x77,
        0x72,
        0xE7,
        0xB2,
        0x54,
        0xB7,
        0x2A,
        0xC7,
        0x73,
        0x90,
        0x66,
        0x20,
        0x0E,
        0x51,
        0xED,
        0xF8,
        0x7C,
        0x8F,
        0x2E,
        0xF4,
        0x12,
        0xC6,
        0x2B,
        0x83,
        0xCD,
        0xAC,
        0xCB,
        0x3B,
        0xC4,
        0x4E,
        0xC0,
        0x69,
        0x36,
        0x62,
        0x02,
        0xAE,
        0x88,
        0xFC,
        0xAA,
        0x42,
        0x08,
        0xA6,
        0x45,
        0x57,
        0xD3,
        0x9A,
        0xBD,
        0xE1,
        0x23,
        0x8D,
        0x92,
        0x4A,
        0x11,
        0x89,
        0x74,
        0x6B,
        0x91,
        0xFB,
        0xFE,
        0xC9,
        0x01,
        0xEA,
        0x1B,
        0xF7,
        0xCE,
    )
)

_HEADER = re.compile(
    r"^[ \t]*(?:create\s+(?:or\s+replace\s+)?(?:(?:editionable|noneditionable)\s+)?)?"
    r"(?P<kind>package\s+body|type\s+body|package|procedure|function|type|trigger|library)"
    r"\s+(?P<name>(?:\"[^\"]+\"|[\w$#]+)(?:\s*\.\s*(?:\"[^\"]+\"|[\w$#]+))?)"
    r"(?:\s+\S.*?)?\s+wrapped\s*$",
    re.IGNORECASE | re.MULTILINE,
)
_BLOCK = re.compile(
    r"^a000000[ \t]*\n[0-9a-f]+[ \t]*\n(?:abcd[ \t]*\n){15}[0-9a-f]+[ \t]*\n"
    r"(?P<lengths>[0-9a-f]+ [0-9a-f]+)[ \t]*\n(?P<body>(?:[A-Za-z0-9+/=]+[ \t]*\n?)+)",
    re.IGNORECASE | re.MULTILINE,
)
_OLD = re.compile(r"^a000000[ \t]*\n1\s*\n", re.MULTILINE)
SUFFIXES = (".plb", ".pls", ".sql", ".pkb", ".pks", ".prc", ".fnc", ".trg", ".typ", ".tpb", ".txt")

EXAMPLES = (
    ("uv run oracleunwrap.py pkg_body.plb", "write pkg_body.sql next to it"),
    ("uv run oracleunwrap.py ./wrapped --out ./src", "every wrapped file in a folder"),
    ("uv run oracleunwrap.py pkg.plb --stdout", "print the source instead of writing files"),
    ("uv run oracleunwrap.py --db", "UNWRAP_OBJECTS from the database (ALL_SOURCE)"),
)

ERRORS = (
    (
        "NOT_WRAPPED",
        1,
        "The file or object holds no wrapped PL/SQL.",
        "Check the file; it may be plain source already.",
    ),
    (
        "OLD_FORMAT",
        1,
        "The code was wrapped by Oracle 9i or older, a format this tool does not decode.",
        "Re-wrap is not possible; find the source elsewhere.",
    ),
    (
        "CORRUPT",
        1,
        "The wrapped text is damaged (base64 or compressed data is broken).",
        "Copy the whole file again, with no lines cut.",
    ),
    ("EXISTS", 1, "The output file already exists.", "Add --force to replace it, or pick --out."),
    (
        "MISSING_INPUT",
        2,
        "No file, folder or --db given.",
        "Name a file or folder, or use --db with UNWRAP_OBJECTS.",
    ),
    (
        "NOT_FOUND",
        1,
        "An object in UNWRAP_OBJECTS was not found in ALL_SOURCE.",
        "Check the owner and name; the account must be able to see the source.",
    ),
    (
        "LOGIN_FAILED",
        3,
        "The database refused the login.",
        "Check UNWRAP_USER and UNWRAP_PASSWORD.",
    ),
    (
        "DB_UNREACHABLE",
        1,
        "The database did not answer.",
        "Check UNWRAP_DSN, the listener and the firewall (the listener utility helps).",
    ),
)
RULES: tuple[Rule, ...] = (
    (
        r"ORA-01017|ORA-28000|ORA-01045",
        "LOGIN_FAILED",
        EXIT_REFUSED,
        "The database refused the login.",
        "Check UNWRAP_USER and UNWRAP_PASSWORD.",
    ),
    (
        r"ORA-12541|ORA-12170|DPY-6005|DPY-6000|timed out|refused",
        "DB_UNREACHABLE",
        EXIT_FAILED,
        "The database did not answer.",
        "Check UNWRAP_DSN.",
    ),
    (
        r"ORA-12514|ORA-12505|ORA-12154",
        "BAD_SERVICE",
        EXIT_INPUT,
        "The service name or SID is unknown.",
        "Check UNWRAP_DSN.",
    ),
)


@dataclass
class Unwrapped:
    kind: str
    name: str
    source: str


def unwrap_block(body: str) -> str:
    """The base64 payload of one wrapped unit -> its source text."""
    try:
        raw = base64.b64decode("".join(body.split()), validate=True)
    except (binascii.Error, ValueError):
        raise UtilError("CORRUPT", EXIT_FAILED, "The base64 text is broken.") from None
    if len(raw) <= 20:
        raise UtilError("CORRUPT", EXIT_FAILED, "The wrapped payload is too short.")
    mapped = bytes(TABLE[b] for b in raw[20:])  # the first 20 bytes are a SHA-1 hash
    try:
        data = zlib.decompress(mapped)
    except zlib.error:
        raise UtilError("CORRUPT", EXIT_FAILED, "The compressed data is broken.") from None
    data = data.rstrip(b"\0")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def unwrap_text(text: str) -> list[Unwrapped]:
    """Every wrapped unit in ``text``, in order."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    found: list[Unwrapped] = []
    headers = list(_HEADER.finditer(text))
    for block in _BLOCK.finditer(text):
        before = [h for h in headers if h.end() <= block.start()]
        kind, name = ("unit", f"unit{len(found) + 1}")
        if before:
            kind = " ".join(before[-1].group("kind").upper().split())
            name = re.sub(r"\s+", "", before[-1].group("name"))
        source = unwrap_block(block.group("body"))
        found.append(Unwrapped(kind, name, source))
    if not found:
        if _OLD.search(text) or (re.search(r"\bwrapped\b", text, re.I) and "a000000" in text):
            raise UtilError(
                "OLD_FORMAT",
                EXIT_FAILED,
                "This is wrapped in the Oracle 9i (or older) format, which this tool does not "
                "decode.",
            )
        raise UtilError("NOT_WRAPPED", EXIT_FAILED, "No wrapped PL/SQL found.")
    return found


def as_script(unit: Unwrapped) -> str:
    body = unit.source.strip("\n")
    if not re.match(r"\s*create\b", body, re.IGNORECASE):
        body = "CREATE OR REPLACE " + body.lstrip()
    return body.rstrip() + "\n/\n"


def _file_name(unit: Unwrapped) -> str:
    name = re.sub(r"[^\w.$#-]+", "_", unit.name.replace('"', ""))
    return f"{name}.{unit.kind.lower().replace(' ', '_')}.sql"


def inputs(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        path = Path(raw).expanduser()
        if path.is_dir():
            files += sorted(
                p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in SUFFIXES
            )
        elif path.is_file():
            files.append(path)
        else:
            raise bad_input("FILE_NOT_FOUND", f"{raw} does not exist.")
    return files


def write(
    report: Report, units: list[Unwrapped], out: Path, *, force: bool, single: str | None
) -> list[dict]:
    rows = []
    for unit in units:
        target = out / (single if single and len(units) == 1 else _file_name(unit))
        row = {
            "kind": unit.kind,
            "name": unit.name,
            "lines": unit.source.count("\n") + 1,
            "file": str(target),
        }
        if target.exists() and not force:
            row["error"] = "EXISTS"
            report.say(f"[skip] {unit.kind} {unit.name}: {target} exists (add --force)")
        else:
            out.mkdir(parents=True, exist_ok=True)
            target.write_text(as_script(unit), encoding="utf-8")
            report.say(f"[ok] {unit.kind} {unit.name}: {row['lines']} lines -> {target}")
        rows.append(row)
    return rows


def from_files(ctx: Ctx, files: list[Path], out: Path | None) -> list[dict]:
    report, args = ctx.report, ctx.args
    rows: list[dict] = []
    for path in files:
        try:
            text = path.read_bytes().decode("utf-8", "replace")
            units = unwrap_text(text)
        except UtilError as exc:
            report.say(f"[{exc.code.lower()}] {path}: {exc.message}")
            rows.append({"input": str(path), "error": exc.code})
            continue
        if args.stdout:
            for unit in units:
                report.say(as_script(unit))
            rows += [{"input": str(path), "kind": u.kind, "name": u.name} for u in units]
            continue
        single = (
            f"{path.stem}.sql" if path.suffix.lower() != ".sql" else f"{path.stem}.unwrapped.sql"
        )
        for row in write(report, units, out or path.parent, force=args.force, single=single):
            rows.append({"input": str(path), **row})
    return rows


def _split_object(item: str) -> tuple[str, str, str | None]:
    """OWNER.NAME[:TYPE] -> (OWNER, NAME, TYPE or None)."""
    match = re.fullmatch(r"\s*([\w$#]+)\.([\w$#*]+)\s*(?::\s*([A-Za-z ]+))?\s*", item)
    if not match:
        raise bad_input("BAD_SETTING", f"UNWRAP_OBJECTS: write {item!r} as OWNER.NAME or OWNER.*")
    kind = match.group(3).strip().upper() if match.group(3) else None
    return match.group(1).upper(), match.group(2).upper(), kind


def from_database(ctx: Ctx, out: Path, driver: Any = None) -> list[dict]:
    env, report, args = ctx.env, ctx.report, ctx.args
    env.require("UNWRAP_DSN", "UNWRAP_USER", "UNWRAP_OBJECTS")
    wanted = [_split_object(i) for i in env.items("UNWRAP_OBJECTS")]
    password = env.secret("UNWRAP_PASSWORD") or ""
    oracledb = driver or need("oracledb")
    conn = oracledb.connect(
        user=env.text("UNWRAP_USER"), password=password, dsn=env.text("UNWRAP_DSN")
    )
    ctx.stack.callback(conn.close)
    cursor = conn.cursor()
    rows: list[dict] = []
    for owner, name, kind in wanted:
        if name == "*":
            cursor.execute(
                "select distinct name, type from all_source where owner = :1 and line = 1 "
                "and lower(text) like '%wrapped%' order by name, type",
                [owner],
            )
            targets = [(owner, n, t) for n, t in cursor.fetchall()]
        else:
            targets = [(owner, name, kind)]
        for o, n, t in targets:
            sql = "select type, text from all_source where owner = :1 and name = :2"
            params = [o, n]
            if t:
                sql += " and type = :3"
                params.append(t)
            cursor.execute(sql + " order by type, line", params)
            by_type: dict[str, list[str]] = {}
            for typ, text in cursor.fetchall():
                by_type.setdefault(typ, []).append(text or "")
            if not by_type:
                report.say(f"[not_found] {o}.{n}: not in ALL_SOURCE (or not visible)")
                rows.append({"name": f"{o}.{n}", "error": "NOT_FOUND"})
                continue
            for typ, lines in by_type.items():
                try:
                    units = unwrap_text("".join(lines))
                except UtilError as exc:
                    report.say(f"[{exc.code.lower()}] {o}.{n} ({typ}): {exc.message}")
                    rows.append({"name": f"{o}.{n}", "type": typ, "error": exc.code})
                    continue
                for unit in units:
                    unit.name = f"{o}.{n}" if "." not in unit.name else unit.name
                    unit.kind = typ
                if args.stdout:
                    for unit in units:
                        report.say(as_script(unit))
                    rows += [{"name": u.name, "kind": u.kind} for u in units]
                else:
                    rows += write(report, units, out, force=args.force, single=None)
    return rows


def work(ctx: Ctx, driver: Any = None) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    out_arg = args.out or env.get("UNWRAP_OUT")
    out = Path(out_arg).expanduser() if out_arg else None
    paths = args.inputs or env.items("UNWRAP_IN")
    if args.db:
        rows = from_database(ctx, out or Path.cwd() / "unwrapped", driver)
    elif paths:
        files = inputs(paths)
        if not files:
            raise bad_input("MISSING_INPUT", "No .plb, .sql or similar files found there.")
        rows = from_files(ctx, files, out)
    else:
        raise bad_input(
            "MISSING_INPUT",
            "Name a wrapped file or folder, or use --db.",
            "uv run oracleunwrap.py file.plb  (or set UNWRAP_IN)",
        )
    failed = [r for r in rows if "error" in r]
    report.result.update(
        {"objects": rows, "unwrapped": len(rows) - len(failed), "failed": len(failed)}
    )
    report.say(f"{len(rows) - len(failed)} unwrapped, {len(failed)} failed")
    if failed:
        codes = sorted({r["error"] for r in failed})
        raise UtilError(
            codes[0] if len(codes) == 1 else "SOME_FAILED",
            EXIT_FAILED,
            f"{len(failed)} of {len(rows)} could not be unwrapped ({', '.join(codes)}).",
            "See the lines above; --force replaces existing files.",
        )


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("inputs", nargs="*", help="wrapped files or folders (UNWRAP_IN)")
    parser.add_argument("--db", action="store_true", help="read UNWRAP_OBJECTS from the database")
    parser.add_argument("--out", help="folder for the .sql files (UNWRAP_OUT)")
    parser.add_argument("--force", action="store_true", help="replace existing .sql files")
    parser.add_argument("--stdout", action="store_true", help="print the source, write nothing")


def check_offline(report: Report) -> None:
    sample = (
        "a000000\n1\n"
        + "abcd\n" * 15
        + "7\n1 2\n"
        + base64.b64encode(
            bytes(20)
            + bytes(TABLE.index(b) for b in zlib.compress(b"PROCEDURE p IS BEGIN NULL; END;\0"))
        ).decode()
        + "\n"
    )
    assert unwrap_text(sample)[0].source.startswith("PROCEDURE p")
    report.say("unwrap of a built-in sample: ok")


def main(
    argv: list[str] | None = None,
    environ: MutableMapping[str, str] | None = None,
    *,
    driver: Any = None,
) -> int:
    return run(
        "Oracle PL/SQL unwrap: turn wrapped (10g+) code back into source.",
        lambda ctx: work(ctx, driver),
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
        self_check=check_offline,
        rules=RULES,
    )


if __name__ == "__main__":
    sys.exit(main())
