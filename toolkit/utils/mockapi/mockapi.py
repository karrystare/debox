"""Mock API.

Serves a folder of JSON files as a fake REST API, so a front end or a client can be built
and tested before the real service exists. ``users.json`` answers ``GET /users``,
``users/42.json`` answers ``GET /users/42``, ``users/_id.json`` answers any
``GET /users/<something>``, and ``users.POST.json`` answers ``POST /users``. A file whose
top level has a ``"$mock"`` key sets the status, headers and delay of its answer. Delays and
a random error rate help test timeouts and retries.

Run it with::

    uv run mockapi.py fixtures/
    uv run mockapi.py fixtures/ --delay 0.2-1.0 --error-rate 0.1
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
import http.server  # noqa: E402
import random  # noqa: E402
import socket  # noqa: E402

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
EXAMPLES = (
    ("uv run mockapi.py fixtures/", "serve fixtures/ on 127.0.0.1:8080"),
    ("uv run mockapi.py fixtures/ --delay 0.2-1.0", "random delay of 0.2 to 1 second"),
    ("uv run mockapi.py fixtures/ --error-rate 0.1", "answer 10% of requests with 500"),
    ("uv run mockapi.py fixtures/ --cors --port 3001", "for a browser app on another port"),
)
ERRORS = (
    ("BAD_INPUT", 2, "No fixture folder, a bad delay or an error rate outside 0-1.",
     "e.g. mockapi.py fixtures/ --delay 0.1-0.5 --error-rate 0.05"),
    ("PORT_IN_USE", 1, "Another program listens on that port.", "Use --port with another one."),
    ("PORT_DENIED", 3, "Ports below 1024 need admin rights.", "Use a port above 1024."),
)  # fmt: skip
EXAMPLE_LAYOUT = """fixtures/
  users.json            GET /users
  users/_id.json        GET /users/<anything>
  users.POST.json       POST /users
  health.json           GET /health
"""


@dataclass
class Answer:
    status: int
    body: bytes
    headers: dict[str, str] = field(default_factory=dict)
    delay: float = 0.0
    fixture: str = ""


@dataclass
class Settings:
    root: Path
    host: str
    port: int
    delay: tuple[float, float]
    error_rate: float
    cors: bool


def parse_delay(text: str) -> tuple[float, float]:
    if not text:
        return 0.0, 0.0
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*(?:-\s*(\d+(?:\.\d+)?))?\s*", text)
    if not match:
        raise bad_input("BAD_INPUT", f"Delay {text!r} is not seconds or a range like 0.1-0.5.")
    low = float(match.group(1))
    high = float(match.group(2) or low)
    if high < low or high > 300:
        raise bad_input("BAD_INPUT", "The delay range must go up, and stay under 300 seconds.")
    return low, high


def settings(ctx: Ctx) -> Settings:
    env, args = ctx.env, ctx.args
    folder = args.folder or env.text("MOCKAPI_DIR")
    if not folder or not Path(folder).expanduser().is_dir():
        raise bad_input("BAD_INPUT", "Give the folder of JSON fixtures.",
                        "e.g. mockapi.py fixtures/ (users.json answers GET /users)")  # fmt: skip
    rate_text = args.error_rate if args.error_rate is not None else env.text("MOCKAPI_ERROR_RATE")
    try:
        rate = float(rate_text or 0)
    except ValueError:
        rate = -1.0
    if not 0 <= rate <= 1:
        raise bad_input("BAD_INPUT", "The error rate must be a number from 0 to 1.")
    return Settings(
        root=Path(folder).expanduser().resolve(),
        host=args.host or env.text("MOCKAPI_HOST", "127.0.0.1"),
        port=args.port if args.port is not None else env.integer("MOCKAPI_PORT", 8080, high=65535),
        delay=parse_delay(args.delay or env.text("MOCKAPI_DELAY")),
        error_rate=rate,
        cors=args.cors or env.boolean("MOCKAPI_CORS", False),
    )  # fmt: skip


def candidates(folder: Path, segment: str, last: bool, method: str) -> list[Path]:
    """Files or folders for one path segment: exact names first, then _wildcards."""
    names = [f"{segment}.{method}.json", f"{segment}.json"] if last else [segment]
    found = [folder / n for n in names if (folder / n).exists()]
    with contextlib.suppress(OSError):
        for child in sorted(folder.iterdir()):
            if not child.name.startswith("_"):
                continue
            stem = child.name.split(".")[0]
            wanted = (f"{stem}.{method}.json", f"{stem}.json")
            if (last and child.name in wanted) or (not last and child.is_dir()):
                found.append(child)
    return found


def resolve(root: Path, path: str, method: str) -> Path | None:
    segments = [unquote(s) for s in urlsplit(path).path.split("/") if s]
    if any(s in ("..", ".") or "\\" in s or ":" in s for s in segments):
        return None
    if not segments:
        for name in (f"index.{method}.json", "index.json"):
            if (root / name).is_file():
                return root / name
        return None

    def walk(folder: Path, rest: list[str]) -> Path | None:
        last = len(rest) == 1
        for candidate in candidates(folder, rest[0], last, method):
            if last and candidate.is_file():
                return candidate
            if last and candidate.is_dir():
                for name in (f"index.{method}.json", "index.json"):
                    if (candidate / name).is_file():
                        return candidate / name
            if not last and candidate.is_dir():
                found = walk(candidate, rest[1:])
                if found:
                    return found
        return None

    found = walk(root, segments)
    if found is not None and not found.resolve().is_relative_to(root):
        return None
    return found


def routes(root: Path) -> list[str]:
    found = []
    for path in sorted(root.rglob("*.json")):
        rel = path.relative_to(root).as_posix()[: -len(".json")]
        method = "GET"
        head, dot, tail = rel.rpartition(".")
        if dot and tail in METHODS:
            rel, method = head, tail
        rel = "" if rel == "index" else rel.removesuffix("/index")
        found.append(f"{method} /{rel}")
    return found


def answer_for(cfg: Settings, method: str, path: str, rng: random.Random) -> Answer:
    if cfg.error_rate and rng.random() < cfg.error_rate:
        return Answer(500, b'{"error": "mockapi: injected failure"}', fixture="(error rate)")
    fixture = resolve(cfg.root, path, method)
    if fixture is None:
        body = json.dumps({"error": "no fixture", "method": method, "path": path,
                           "routes": routes(cfg.root)[:50]}).encode("utf-8")  # fmt: skip
        return Answer(404, body)
    rel = fixture.relative_to(cfg.root).as_posix()
    try:
        data = json.loads(fixture.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        body = json.dumps({"error": f"fixture {rel} is not valid JSON: {type(exc).__name__}"})
        return Answer(500, body.encode("utf-8"), fixture=rel)
    status, headers, delay = 201 if method == "POST" else 200, {}, 0.0
    if isinstance(data, dict) and isinstance(data.get("$mock"), dict):
        meta = data["$mock"]
        status = int(meta.get("status", status))
        headers = {str(k): str(v) for k, v in (meta.get("headers") or {}).items()}
        delay = float(meta.get("delay", 0))
        data = meta.get("body", {k: v for k, v in data.items() if k != "$mock"})
    body = b"" if status == 204 else json.dumps(data).encode("utf-8")
    return Answer(status, body, headers, delay, rel)


def make_handler(cfg: Settings, report: Report, stats: dict[str, int], seed: int | None) -> type:
    rng = random.Random(seed)
    lock = threading.Lock()

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "debox-kit-mockapi"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            """Requests are reported as events instead of stderr lines."""

        def cors(self) -> None:
            if cfg.cors:
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", ", ".join(METHODS))
                self.send_header("Access-Control-Allow-Headers", "*")

        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(204)
            self.cors()
            self.end_headers()

        def handle_any(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(min(length, 10 * 2**20))
            with lock:
                answer = answer_for(cfg, self.command, self.path, rng)
                extra = rng.uniform(*cfg.delay) if cfg.delay[1] else 0.0
                stats[str(answer.status)] = stats.get(str(answer.status), 0) + 1
            time.sleep(answer.delay + extra)
            self.send_response(answer.status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(answer.body)))
            for key, value in answer.headers.items():
                self.send_header(key, value)
            self.cors()
            self.end_headers()
            self.wfile.write(answer.body)
            report.event("request", f"{self.command} {self.path} -> {answer.status} "
                         f"{answer.fixture or ''}".rstrip(), method=self.command, path=self.path,
                         status=answer.status, fixture=answer.fixture)  # fmt: skip

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any

    return Handler


class Server(http.server.ThreadingHTTPServer):
    """Refuses a port another program holds; SO_REUSEADDR on Windows would share it instead."""

    allow_reuse_address = os.name != "nt"
    daemon_threads = True

    def server_bind(self) -> None:
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def bind(cfg: Settings, handler: type) -> http.server.ThreadingHTTPServer:
    try:
        return Server((cfg.host, cfg.port), handler)
    except PermissionError:
        if os.name == "nt" and cfg.port >= 1024:  # Windows says "access denied" for a taken port
            raise UtilError("PORT_IN_USE", EXIT_FAILED, f"Port {cfg.port} is in use or reserved "
                            "by Windows.", "Use --port with another one.") from None  # fmt: skip
        raise UtilError("PORT_DENIED", EXIT_REFUSED, f"The system refused port {cfg.port}.",
                        "Use a port above 1024, or run as admin.") from None  # fmt: skip
    except OSError as exc:
        if "in use" in str(exc).lower() or getattr(exc, "winerror", 0) == 10048:
            raise UtilError("PORT_IN_USE", EXIT_FAILED, f"Port {cfg.port} is already in use.",
                            "Use --port with another one.") from None  # fmt: skip
        raise UtilError("BIND_FAILED", EXIT_FAILED, f"Cannot listen on {cfg.host}:{cfg.port}: "
                        f"{type(exc).__name__}.") from None  # fmt: skip


def work(ctx: Ctx) -> None:
    cfg = settings(ctx)
    report = ctx.report
    stats: dict[str, int] = {}
    server = bind(cfg, make_handler(cfg, report, stats, ctx.args.seed))
    ctx.stack.callback(server.server_close)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2},
                              daemon=True)  # fmt: skip
    thread.start()
    ctx.stack.callback(server.shutdown)
    host, port = server.server_address[:2]
    known = routes(cfg.root)
    if not known:
        report.warn(f"{cfg.root} has no .json files yet. Layout:\n{EXAMPLE_LAYOUT}")
    report.event("start", f"serving {len(known)} routes from {cfg.root} on http://{host}:{port}/",
                 port=port, routes=known)  # fmt: skip
    if not report.json_mode and not report.quiet:
        for route in known[:100]:
            report.say(f"    {route}")
    reason = serve(report, getattr(ctx.args, "duration", None))
    report.event("stop", reason, answers=stats)
    report.result.update({"port": port, "routes": known, "answers": stats})


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("folder", nargs="?", help="folder of JSON fixtures (MOCKAPI_DIR)")
    parser.add_argument("--host", help="address to listen on (default 127.0.0.1)")
    parser.add_argument("--port", type=int, help="port (default 8080)")
    parser.add_argument("--delay", help="seconds, or a range like 0.1-0.5")
    parser.add_argument("--error-rate", help="share of requests answered with 500 (0-1)")
    parser.add_argument("--cors", action="store_true", help="send CORS headers")
    parser.add_argument("--seed", type=int, help="random seed, for repeatable errors and delays")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Mock API: serve a folder of JSON fixtures as a fake REST API.",
        work,
        argv=argv,
        environ=environ,
        shape="server",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
