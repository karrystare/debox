"""File share.

Serves a folder over HTTP so another computer on the LAN can download from it (and, with
``--upload``, send files to it). Every request needs a password: ``FILESHARE_PASSWORD``, or a
new random one shown once at start. Dotfiles and dot-folders (``.env``, ``.git``) are hidden
and refused unless ``--hidden``. Paths that leave the folder, including links pointing
outside, are refused. A client that gets the password wrong 10 times is shut out until the
next start.

Run it with::

    uv run fileshare.py
    uv run fileshare.py ./outbox --port 9000
    uv run fileshare.py ./inbox --upload
    uv run fileshare.py --host 127.0.0.1 --duration 600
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
import email.parser  # noqa: E402
import email.policy  # noqa: E402
import hmac  # noqa: E402
import html  # noqa: E402
import http.server  # noqa: E402
import mimetypes  # noqa: E402
import secrets  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402

MAX_FAILURES = 10
CHUNK = 1024 * 1024
EXAMPLES = (
    ("uv run fileshare.py", "share this folder on port 8000 with a fresh password"),
    ("uv run fileshare.py ./outbox --port 9000", "share another folder"),
    ("uv run fileshare.py ./inbox --upload", "also accept uploads"),
    ("uv run fileshare.py --host 127.0.0.1 --duration 600", "this computer only, 10 minutes"),
)
ERRORS = (
    ("BAD_INPUT", 2, "The folder does not exist.", "Give a folder to share."),
    ("PORT_IN_USE", 1, "Another program listens on that port.", "Use --port with another one."),
    ("PORT_DENIED", 3, "Ports below 1024 need admin rights.", "Use a port above 1024."),
)  # fmt: skip


@dataclass
class Settings:
    root: Path
    host: str
    port: int
    password: str
    upload: bool
    hidden: bool
    max_bytes: int


@dataclass
class Tally:
    lock: threading.Lock = field(default_factory=threading.Lock)
    failures: dict[str, int] = field(default_factory=dict)
    downloads: int = 0
    uploads: int = 0


def settings(ctx: Ctx) -> tuple[Settings, bool]:
    env, args = ctx.env, ctx.args
    root = Path(args.folder or ".").expanduser().resolve()
    if not root.is_dir():
        raise bad_input("BAD_INPUT", f"{root} is not a folder.", "Give a folder to share.")
    fixed = env.secret("FILESHARE_PASSWORD")
    cfg = Settings(
        root=root,
        host=args.host or env.text("FILESHARE_HOST", "0.0.0.0"),
        port=args.port if args.port is not None else env.integer("FILESHARE_PORT", 8000,
                                                                 low=0, high=65535),
        password=fixed or secrets.token_urlsafe(9),
        upload=args.upload,
        hidden=args.hidden,
        max_bytes=env.integer("FILESHARE_MAX_MB", 100, low=1, high=1_000_000) * 1024 * 1024,
    )  # fmt: skip
    return cfg, bool(fixed)


def resolve(cfg: Settings, url_path: str) -> Path | None:
    """The file or folder a URL names, or None when it is hidden or outside the share."""
    parts = [p for p in unquote(urlsplit(url_path).path).split("/") if p not in ("", ".")]
    if any(p == ".." or "\\" in p or ":" in p for p in parts):
        return None
    if not cfg.hidden and any(p.startswith(".") for p in parts):
        return None
    target = cfg.root.joinpath(*parts).resolve()
    if not target.is_relative_to(cfg.root) or not target.exists():
        return None
    return target


def listing(cfg: Settings, folder: Path, url_path: str) -> bytes:
    base = url_path if url_path.endswith("/") else url_path + "/"
    rows = []
    if folder != cfg.root:
        rows.append('<li><a href="../">../</a></li>')
    for entry in sorted(folder.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
        if not cfg.hidden and entry.name.startswith("."):
            continue
        if not entry.resolve().is_relative_to(cfg.root):
            continue  # a link that points outside the share is not offered
        name = entry.name + ("/" if entry.is_dir() else "")
        size = "" if entry.is_dir() else f" <small>{entry.stat().st_size:,} bytes</small>"
        rows.append(f'<li><a href="{quote(name)}">{html.escape(name)}</a>{size}</li>')
    form = ""
    if cfg.upload:
        form = (
            '<form method="post" enctype="multipart/form-data">'
            '<input type="file" name="file" multiple> <button>Upload</button></form>'
        )
    title = html.escape(unquote(base))
    page = (f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{title}</title></head>"
            f"<body><h1>{title}</h1>{form}<ul>{''.join(rows)}</ul></body></html>")  # fmt: skip
    return page.encode("utf-8")


def safe_name(raw: str) -> str | None:
    name = raw.replace("\\", "/").rsplit("/", 1)[-1].strip()
    if not name or name.startswith(".") or any(c in name for c in ':*?"<>|\x00'):
        return None
    return name


def unused_path(folder: Path, name: str) -> Path:
    path = folder / name
    stem, suffix, number = path.stem, path.suffix, 1
    while path.exists():
        path = folder / f"{stem} ({number}){suffix}"
        number += 1
    return path


def save_uploads(folder: Path, content_type: str, body: bytes) -> list[str]:
    head = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1")
    message = email.parser.BytesParser(policy=email.policy.default).parsebytes(head + body)
    saved: list[str] = []
    if not message.is_multipart():
        return saved
    for part in message.iter_parts():
        name = safe_name(part.get_filename() or "")
        if name is None:
            continue
        data = part.get_payload(decode=True) or b""
        path = unused_path(folder, name)
        staged = path.with_name(path.name + ".part")
        staged.write_bytes(data)
        os.replace(staged, path)
        saved.append(path.name)
    return saved


def make_handler(cfg: Settings, report: Report, tally: Tally) -> type:
    expected = cfg.password.encode("utf-8")

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "debox-kit-fileshare"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            """Requests are reported as events instead of stderr lines."""

        def answer(self, status: int, body: bytes = b"", kind: str = "text/plain",
                   headers: Mapping[str, str] | None = None) -> None:  # fmt: skip
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def allowed(self) -> bool:
            client = self.client_address[0]
            with tally.lock:
                if tally.failures.get(client, 0) >= MAX_FAILURES:
                    self.answer(403, b"Too many wrong passwords.\n")
                    return False
            given = self.headers.get("Authorization", "")
            password = b""
            if given.lower().startswith("basic "):
                with contextlib.suppress(ValueError):
                    password = base64.b64decode(given[6:].strip()).partition(b":")[2]
            if hmac.compare_digest(password, expected):
                return True
            if given:
                with tally.lock:
                    tally.failures[client] = tally.failures.get(client, 0) + 1
                report.event("refused", f"wrong password from {client}", client=client)
            self.answer(401, b"Password needed.\n",
                        headers={"WWW-Authenticate": 'Basic realm="fileshare"'})  # fmt: skip
            return False

        def do_GET(self) -> None:  # noqa: N802
            if not self.allowed():
                return
            target = resolve(cfg, self.path)
            if target is None:
                self.answer(404, b"Not found.\n")
                return
            if target.is_dir():
                if not urlsplit(self.path).path.endswith("/"):
                    self.answer(301, headers={"Location": urlsplit(self.path).path + "/"})
                    return
                page = listing(cfg, target, urlsplit(self.path).path)
                self.answer(
                    200,
                    page,
                    "text/html; charset=utf-8",
                    {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"},
                )
                return
            self.send_file(target)

        do_HEAD = do_GET

        def send_file(self, target: Path) -> None:
            kind = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
            size = target.stat().st_size
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(size))
            self.send_header("X-Content-Type-Options", "nosniff")
            # A shared HTML file must not run scripts in the page that serves the share.
            self.send_header("Content-Security-Policy", "sandbox")
            self.end_headers()
            if self.command == "HEAD":
                return
            with target.open("rb") as source:
                shutil.copyfileobj(source, self.wfile, CHUNK)
            with tally.lock:
                tally.downloads += 1
            rel = target.relative_to(cfg.root).as_posix()
            report.event("download", f"{self.client_address[0]} got {rel} ({size} bytes)",
                         client=self.client_address[0], path=rel, bytes=size)  # fmt: skip

        def do_POST(self) -> None:  # noqa: N802
            if not self.allowed():
                return
            if not cfg.upload:
                self.answer(405, b"Uploads are off. Start with --upload.\n")
                return
            target = resolve(cfg, self.path)
            if target is None or not target.is_dir():
                self.answer(404, b"Not a folder.\n")
                return
            length = int(self.headers.get("Content-Length") or -1)
            if length < 0:
                self.answer(411, b"Content-Length needed.\n")
                return
            if length > cfg.max_bytes:
                self.answer(413, f"Larger than {cfg.max_bytes // 1048576} MB.\n".encode())
                self.close_connection = True
                return
            body = self.rfile.read(length)
            saved = save_uploads(target, self.headers.get("Content-Type", ""), body)
            if not saved:
                self.answer(400, b"No file in the upload.\n")
                return
            with tally.lock:
                tally.uploads += len(saved)
            report.event("upload", f"{self.client_address[0]} sent {', '.join(saved)}",
                         client=self.client_address[0], files=saved)  # fmt: skip
            self.answer(303, headers={"Location": urlsplit(self.path).path or "/"})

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
    cfg, fixed = settings(ctx)
    report = ctx.report
    if fixed:
        report.add_secret(cfg.password)
    tally = Tally()
    server = bind(cfg, make_handler(cfg, report, tally))
    ctx.stack.callback(server.server_close)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2},
                              daemon=True)  # fmt: skip
    thread.start()
    ctx.stack.callback(server.shutdown)
    host, port = server.server_address[:2]
    shown = socket.gethostname() if host in ("0.0.0.0", "::") else host
    mode = "read and upload" if cfg.upload else "read-only"
    # A fresh password is shown once, on purpose: the person has to pass it on.
    told = "the FILESHARE_PASSWORD setting" if fixed else cfg.password
    report.event("start", f"sharing {cfg.root} ({mode}) at http://{shown}:{port}/ ; any user "
                 f"name, password {told} (Ctrl-C to stop)", host=host, port=port, mode=mode,
                 **({} if fixed else {"password": cfg.password}))  # fmt: skip
    reason = serve(report, getattr(ctx.args, "duration", None))
    report.event("stop", reason, downloads=tally.downloads, uploads=tally.uploads)
    report.result.update({"port": port, "folder": str(cfg.root), "mode": mode,
                          "downloads": tally.downloads, "uploads": tally.uploads,
                          "refused_clients": sorted(tally.failures)})  # fmt: skip


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("folder", nargs="?", help="folder to share (default: here)")
    parser.add_argument("--host", help="address to listen on (default FILESHARE_HOST, 0.0.0.0)")
    parser.add_argument("--port", type=int, help="port (default 8000)")
    parser.add_argument("--upload", action="store_true", help="accept uploads into the folder")
    parser.add_argument("--hidden", action="store_true", help="also share dotfiles")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "File share: serve a folder over HTTP with a password.",
        work,
        argv=argv,
        environ=environ,
        shape="server",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
