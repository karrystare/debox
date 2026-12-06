"""Bulk rename.

Renames many files at once and shows the plan before it touches anything: nothing changes
without ``--apply``. Names come from a regular expression and replacement, a template with
numbers and dates, or a CSV map of old and new names. It refuses collisions and names Windows
cannot hold, renames in two steps so swaps work, and writes an undo map you can feed back
with ``--map``.

Run it with::

    uv run bulkrename.py photos --pattern "IMG_(\\d+)" --to "trip-\\1"
    uv run bulkrename.py scans --glob "*.pdf" --to "{mtime}-{n:03}{ext}" --apply
    uv run bulkrename.py docs --ascii --spaces - --case lower --apply
    uv run bulkrename.py docs --map renames.csv --apply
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
import fnmatch  # noqa: E402
import unicodedata  # noqa: E402
import uuid  # noqa: E402

WINDOWS_BAD = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
                    *(f"LPT{i}" for i in range(1, 10))}  # fmt: skip
EXAMPLES = (
    (
        'uv run bulkrename.py photos --pattern "IMG_(\\d+)" --to "trip-\\1"',
        "preview a regex rename",
    ),
    (
        'uv run bulkrename.py scans --glob "*.pdf" --to "{mtime}-{n:03}{ext}" --apply',
        "number files by date",
    ),
    (
        "uv run bulkrename.py docs --ascii --spaces - --case lower --apply",
        "plain, lower-case, dashed names",
    ),
    ("uv run bulkrename.py docs --map renames.csv --apply", "old,new pairs from a CSV"),
)
ERRORS = (
    ("BAD_INPUT", 2, "No folder, no rule, a bad pattern or template, or a bad map.",
     "Give a folder and --to, --map, --case, --ascii or --spaces."),
    ("COLLISION", 1, "Two files would get one name, or a new name is taken or not allowed.",
     "Nothing was renamed; change the rule and preview again."),
)  # fmt: skip


@dataclass
class Plan:
    source: Path
    target: Path


def fold_ascii(text: str) -> str:
    text = text.replace("đ", "d").replace("Đ", "D")
    return "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))


def name_problem(name: str) -> str:
    if not name or name in (".", ".."):
        return "is empty"
    if WINDOWS_BAD.search(name):
        return "has a character Windows does not allow"
    if name[-1] in " .":
        return "ends with a space or dot"
    if name.split(".")[0].upper() in WINDOWS_RESERVED:
        return "is a reserved Windows name"
    return ""


def list_files(folder: Path, pattern: str, recursive: bool) -> list[Path]:
    walker = folder.rglob("*") if recursive else folder.iterdir()
    files = [p for p in walker if p.is_file() and fnmatch.fnmatch(p.name, pattern or "*")]
    return sorted(files, key=lambda p: (str(p.parent).lower(), p.name.lower()))


def fill(template: str, path: Path, number: int) -> str:
    stamp = dt.datetime.fromtimestamp(path.stat().st_mtime)
    values = {"n": number, "name": path.name, "stem": path.stem, "ext": path.suffix,
              "parent": path.parent.name, "mtime": stamp.strftime("%Y-%m-%d"),
              "mtime_time": stamp.strftime("%Y-%m-%d_%H%M%S")}  # fmt: skip
    try:
        return template.format_map(values)
    except (KeyError, ValueError, IndexError) as exc:
        raise bad_input("BAD_INPUT", f"Template {template!r} is not valid ({exc}).",
                        "Fields: {n} {n:03} {name} {stem} {ext} {parent} {mtime} "
                        "{mtime_time}; write {{ for a brace.") from None  # fmt: skip


def transform(name: str, args: argparse.Namespace) -> str:
    stem, dot, ext = name.rpartition(".") if "." in name.lstrip(".") else (name, "", "")
    if args.ascii:
        stem = fold_ascii(stem)
    if args.spaces is not None:
        stem = re.sub(r"\s+", args.spaces, stem.strip())
    if args.case:
        stem = {"lower": str.lower, "upper": str.upper, "title": str.title}[args.case](stem)
        ext = ext.lower() if args.case != "upper" else ext.upper()
    return stem + dot + ext


def rule_plans(files: list[Path], args: argparse.Namespace, start: int) -> list[Plan]:
    try:
        regex = re.compile(args.pattern) if args.pattern else None
    except re.error as exc:
        raise bad_input(
            "BAD_INPUT", f"The pattern is not a valid regular expression: {exc}."
        ) from None
    plans, number = [], start
    for path in files:
        name = path.name
        if regex:
            if not regex.search(name):
                continue
            try:
                name = regex.sub(args.to if args.to is not None else r"\g<0>", name)
            except (re.error, IndexError) as exc:
                raise bad_input("BAD_INPUT", f"The replacement is not valid: {exc}.") from None
            name = fill(name, path, number) if "{" in name else name
        elif args.to is not None:
            name = fill(args.to, path, number)
        number += 1
        plans.append(Plan(path, path.with_name(transform(name, args))))
    return plans


def map_plans(folder: Path, map_file: Path) -> list[Plan]:
    if not map_file.is_file():
        raise bad_input("BAD_INPUT", f"Map file {map_file} not found.")
    plans = []
    with map_file.open(encoding="utf-8-sig", newline="") as handle:
        for line, row in enumerate(csv.reader(handle), start=1):
            if not row or (line == 1 and [c.strip().lower() for c in row[:2]] == ["old", "new"]):
                continue
            if len(row) < 2 or not row[0].strip() or not row[1].strip():
                raise bad_input("BAD_INPUT", f"Map line {line} needs two names: old,new.")
            source = (folder / row[0].strip()).resolve()
            target = (folder / row[1].strip()).resolve()
            for path in (source, target):
                if not path.is_relative_to(folder.resolve()):
                    raise bad_input("BAD_INPUT", f"Map line {line} leaves the folder.")
            if not source.is_file():
                raise bad_input("BAD_INPUT", f"Map line {line}: {row[0].strip()} is not a file.")
            plans.append(Plan(source, target))
    return plans


def same_file(a: Path, b: Path) -> bool:
    try:
        return a.samefile(b)
    except OSError:
        return False


def check(plans: list[Plan]) -> list[str]:
    problems, seen = [], {}
    sources = {str(p.source).lower() for p in plans}
    for plan in plans:
        key = str(plan.target).lower()  # Windows and macOS compare names without case
        if key in seen:
            problems.append(f"{seen[key]} and {plan.source.name} would both become "
                            f"{plan.target.name}")  # fmt: skip
        seen[key] = plan.source.name
        reason = name_problem(plan.target.name)
        if reason:
            problems.append(f"{plan.target.name!r} {reason}")
        if (plan.target.exists() and key not in sources and
                not same_file(plan.source, plan.target)):  # fmt: skip
            problems.append(f"{plan.target.name} already exists")
    return problems


def apply(plans: list[Plan]) -> None:
    """Two steps through unique temporary names, so swaps and case-only changes work."""
    staged = []
    tag = uuid.uuid4().hex[:8]
    try:
        for index, plan in enumerate(plans):
            temp = plan.source.with_name(f".bulkrename-{tag}-{index}")
            os.rename(plan.source, temp)
            staged.append((temp, plan))
        for temp, plan in staged:
            plan.target.parent.mkdir(parents=True, exist_ok=True)
            os.rename(temp, plan.target)
    except OSError as exc:
        for temp, plan in staged:
            if temp.exists():
                os.rename(temp, plan.source)
        raise UtilError("FAILED", EXIT_FAILED, f"Renaming stopped ({type(exc).__name__}); "
                        "files not yet renamed were put back.", "Check permissions and "
                        "files open in other programs.") from None  # fmt: skip


def write_undo(path: Path, folder: Path, plans: list[Plan], force: bool) -> None:
    if path.exists() and not force:
        raise bad_input("BAD_INPUT", f"{path} exists.", "Add --force to overwrite.")
    staged = path.with_name(path.name + ".tmp")
    with staged.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["old", "new"])
        for plan in plans:
            writer.writerow([plan.target.relative_to(folder).as_posix(),
                             plan.source.relative_to(folder).as_posix()])  # fmt: skip
    os.replace(staged, path)


def work(ctx: Ctx) -> None:
    args, env, report = ctx.args, ctx.env, ctx.report
    if not args.folder:
        raise bad_input("BAD_INPUT", "Give the folder of files to rename.")
    folder = Path(args.folder).expanduser().resolve()
    if not folder.is_dir():
        raise bad_input("BAD_INPUT", f"{folder} is not a folder.")
    if args.map:
        plans = map_plans(folder, Path(args.map).expanduser())
    else:
        if args.to is None and not (args.pattern or args.case or args.ascii or
                                    args.spaces is not None):  # fmt: skip
            raise bad_input("BAD_INPUT", "Say how to rename: --to, --pattern, --map, --case, "
                            "--ascii or --spaces.")  # fmt: skip
        start = env.integer("BULKRENAME_START", 1) if args.start is None else args.start
        plans = rule_plans(list_files(folder, args.glob, args.recursive), args, start)
    plans = [p for p in plans if str(p.source) != str(p.target)]
    rows = [{"old": p.source.relative_to(folder).as_posix(),
             "new": p.target.relative_to(folder).as_posix()} for p in plans]  # fmt: skip
    for row in rows:
        report.say(f"  {row['old']}  ->  {row['new']}")
    report.result.update({"folder": str(folder), "renames": rows, "count": len(rows),
                          "applied": False})  # fmt: skip
    if not plans:
        report.say("Nothing to rename.")
        return
    problems = check(plans)
    if problems:
        report.result["problems"] = problems
        raise UtilError(
            "COLLISION",
            EXIT_FAILED,
            f"{len(problems)} problem(s), nothing renamed: " + "; ".join(problems[:5]),
            "Change the rule and preview again.",
        )
    if not args.apply:
        report.say(f"{len(plans)} file(s) would be renamed. Add --apply to rename them.")
        return
    if args.undo:
        write_undo(Path(args.undo).expanduser(), folder, plans, args.force)
        report.result["undo"] = args.undo
    apply(plans)
    report.result["applied"] = True
    report.say(f"Renamed {len(plans)} file(s)." +
               (f" Undo with --map {args.undo} --apply." if args.undo else ""))  # fmt: skip


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("folder", nargs="?", help="folder holding the files")
    parser.add_argument("--glob", help="only names matching this, such as *.jpg")
    parser.add_argument("--recursive", action="store_true", help="include subfolders")
    parser.add_argument("--pattern", help="regular expression to find in names")
    parser.add_argument("--to", help="replacement (\\1 groups) or template ({n:03}{ext})")
    parser.add_argument("--map", help="CSV of old,new names relative to the folder")
    parser.add_argument("--case", choices=("lower", "upper", "title"), help="change case")
    parser.add_argument("--ascii", action="store_true", help="drop accents (đ becomes d)")
    parser.add_argument("--spaces", help="replace runs of spaces with this, such as - or _")
    parser.add_argument("--start", type=int, help="first number for {n} (default 1)")
    parser.add_argument("--apply", action="store_true", help="rename; without it, preview only")
    parser.add_argument("--undo", help="write an undo map CSV here when applying")
    parser.add_argument("--force", action="store_true", help="overwrite the undo map")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Bulkrename: rename many files by pattern, template or map, preview first.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
