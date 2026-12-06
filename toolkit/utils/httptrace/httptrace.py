"""HTTP trace.

Makes one HTTP or HTTPS request and shows where the time goes: name lookup, TCP connect, the
proxy's CONNECT, the TLS handshake, the wait for the first byte, and the download. It follows
redirects and times every hop, shows the status, the response headers (cookie values hidden),
the TLS version and certificate, and which proxy was used, so "the API is slow" or "it works in
the browser but not from the server" turns into a precise answer. Proxies come from HTTPS_PROXY,
HTTP_PROXY and NO_PROXY as for other tools, or from HTTPTRACE_PROXY.

Run it with::

    uv run httptrace.py https://api.example.com/health
    uv run httptrace.py https://intranet.corp/ --method HEAD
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
import http.client  # noqa: E402
import socket  # noqa: E402
import ssl  # noqa: E402
import urllib.request  # noqa: E402
from urllib.parse import urljoin  # noqa: E402

METHODS = ("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS")
REDIRECTS = (301, 302, 303, 307, 308)
SECRET_HEADER = re.compile(r"authorization|cookie|token|secret|password|api[-_]?key", re.I)
BODY_LIMIT = 50 * 1024 * 1024

EXAMPLES = (
    ("uv run httptrace.py https://api.example.com/health", "timings, status, headers"),
    ("uv run httptrace.py https://intranet.corp/ --method HEAD", "headers only"),
    ("HTTPTRACE_PROXY=none uv run httptrace.py https://x.corp/", "bypass the proxy"),
    ("uv run httptrace.py https://api.corp/ --header 'Accept: application/json'", "add a header"),
)

ERRORS = (
    ("MISSING_INPUT", 2, "No URL given.", "uv run httptrace.py https://host/path"),
    ("BAD_URL", 2, "The URL is not http:// or https://.", "Give a full URL."),
    ("DNS_FAILED", 1, "The host name does not resolve.", "Check the name; try dnscheck."),
    (
        "CONNECT_FAILED",
        1,
        "Nothing answered on the host and port.",
        "Try portscan; check the firewall.",
    ),
    ("PROXY_REFUSED", 3, "The proxy wants a login, or refused this site.", "Check the proxy user."),
    (
        "PROXY_FAILED",
        1,
        "The proxy could not reach the site.",
        "Check NO_PROXY, or HTTPTRACE_PROXY=none.",
    ),
    (
        "TLS_UNTRUSTED",
        1,
        "The certificate is not trusted here.",
        "Set HTTPTRACE_CA; see tlsinspect.",
    ),
    ("TLS_FAILED", 1, "The TLS handshake failed.", "Check the port speaks HTTPS; try tlsinspect."),
    ("TIMEOUT", 1, "A step took longer than HTTPTRACE_TIMEOUT.", "The timings show which step."),
    (
        "TOO_MANY_REDIRECTS",
        1,
        "The redirects did not end.",
        "Raise HTTPTRACE_REDIRECTS or fix the loop.",
    ),
    ("HTTP_ERROR", 1, "The final answer is a 4xx or 5xx status.", "See the status and body size."),
)


@dataclass
class Proxy:
    host: str
    port: int
    auth: str | None  # the Proxy-Authorization value


class Clock:
    def __init__(self) -> None:
        self.start = self.last = time.perf_counter()
        self.marks: dict[str, int] = {}

    def mark(self, step: str) -> None:
        now = time.perf_counter()
        self.marks[step] = round((now - self.last) * 1000)
        self.last = now

    def total(self) -> None:
        self.marks["total"] = round((time.perf_counter() - self.start) * 1000)


def _bypassed(host: str, no_proxy: str) -> bool:
    for entry in (e.strip().lower() for e in no_proxy.split(",") if e.strip()):
        if (
            entry == "*"
            or host.lower() == entry.lstrip(".")
            or host.lower().endswith("." + entry.lstrip("."))
        ):
            return True
    return False


def find_proxy(
    scheme: str, host: str, env: Env, environ: Mapping[str, str], report: Report
) -> Proxy | None:
    setting = env.text("HTTPTRACE_PROXY")
    if setting.lower() in ("none", "direct", "off"):
        return None
    raw = setting
    if not raw:
        names = (
            ("https_proxy", "HTTPS_PROXY") if scheme == "https" else ("http_proxy", "HTTP_PROXY")
        )
        raw = next((environ[n] for n in names if environ.get(n)), "")
        if not raw and os.name == "nt":
            raw = urllib.request.getproxies_registry().get(scheme, "")
        no_proxy = environ.get("no_proxy") or environ.get("NO_PROXY") or ""
        if not raw or _bypassed(host, no_proxy) or host in ("localhost", "127.0.0.1", "::1"):
            return None
    parts = urlsplit(raw if "://" in raw else f"http://{raw}")
    if not parts.hostname:
        raise bad_input("BAD_SETTING", "The proxy setting has no host.")
    auth = None
    if parts.username:
        user, password = unquote(parts.username), unquote(parts.password or "")
        report.add_secret(password)
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        report.add_secret(token)
        auth = f"Basic {token}"
    return Proxy(parts.hostname, parts.port or 8080, auth)


def parse_headers(raw: list[str], report: Report) -> dict[str, str]:
    headers: dict[str, str] = {}
    for item in raw:
        name, sep, value = item.partition(":")
        if not sep or not name.strip():
            raise bad_input(
                "BAD_SETTING", f"Cannot read header {name.strip()[:40]!r}; use Name: value."
            )
        if SECRET_HEADER.search(name):
            report.add_secret(value.strip())
            for word in value.split():  # "Bearer <token>": the token alone is secret too
                if len(word) >= 8:
                    report.add_secret(word)
        headers[name.strip()] = value.strip()
    return headers


def shown_headers(headers: Mapping[str, str]) -> dict[str, str]:
    shown: dict[str, str] = {}
    for name, value in headers.items():
        key = name.lower()
        if key == "set-cookie":
            shown[key] = "; ".join(
                f"{c.split('=', 1)[0].strip()}=***" for c in value.split(",") if "=" in c
            )
        elif SECRET_HEADER.search(key):
            shown[key] = "***"
        else:
            shown[key] = value
    return shown


def open_socket(
    host: str, port: int, proxy: Proxy | None, tls: bool, timeout: float, clock: Clock
) -> tuple[socket.socket, str]:
    """A connected socket to host:port (through the proxy's CONNECT for TLS)."""
    target_host, target_port = (proxy.host, proxy.port) if proxy else (host, port)
    try:
        infos = socket.getaddrinfo(target_host, target_port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        what = "proxy " if proxy else ""
        raise UtilError(
            "DNS_FAILED", EXIT_FAILED, f"The {what}host {target_host} does not resolve."
        ) from None
    clock.mark("dns")
    failure: OSError | None = None
    for family, kind, proto, _, address in infos:  # like create_connection: each address
        sock = None
        try:
            sock = socket.socket(family, kind, proto)  # IPv6 may be off on this machine
            sock.settimeout(timeout)
            sock.connect(address)
            break
        except OSError as exc:
            if sock is not None:
                sock.close()
            failure = exc
    else:
        if isinstance(failure, TimeoutError):
            raise UtilError(
                "CONNECT_FAILED",
                EXIT_FAILED,
                f"No answer from {target_host}:{target_port} (timeout).",
            ) from None
        reason = failure.strerror if failure and failure.strerror else failure
        raise UtilError(
            "CONNECT_FAILED",
            EXIT_FAILED,
            f"Cannot connect to {target_host}:{target_port}: {reason}.",
        ) from None
    clock.mark("connect")
    if proxy and tls:
        lines = [f"CONNECT {host}:{port} HTTP/1.1", f"Host: {host}:{port}"]
        if proxy.auth:
            lines.append(f"Proxy-Authorization: {proxy.auth}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        answer = http.client.HTTPResponse(sock, method="CONNECT")
        answer.begin()
        if answer.status == 407 or answer.status == 403:
            sock.close()
            raise UtilError(
                "PROXY_REFUSED",
                EXIT_REFUSED,
                f"The proxy answered {answer.status} {answer.reason} to CONNECT {host}:{port}.",
            )
        if answer.status != 200:
            sock.close()
            raise UtilError(
                "PROXY_FAILED",
                EXIT_FAILED,
                f"The proxy answered {answer.status} {answer.reason} to CONNECT {host}:{port}.",
            )
        clock.mark("proxy_connect")
    return sock, str(address[0])


def tls_wrap(
    sock: socket.socket, host: str, context: ssl.SSLContext, clock: Clock
) -> tuple[ssl.SSLSocket, dict[str, Any]]:
    try:
        wrapped = context.wrap_socket(sock, server_hostname=host)
    except ssl.SSLCertVerificationError as exc:
        sock.close()
        raise UtilError(
            "TLS_UNTRUSTED",
            EXIT_FAILED,
            f"Certificate not trusted: {exc.verify_message}.",
            "Set HTTPTRACE_CA to your company CA bundle; tlsinspect shows the chain.",
        ) from None
    except (ssl.SSLError, OSError) as exc:
        sock.close()
        raise UtilError("TLS_FAILED", EXIT_FAILED, f"TLS handshake failed: {exc}.") from None
    clock.mark("tls")
    info: dict[str, Any] = {"version": wrapped.version(), "cipher": (wrapped.cipher() or ("",))[0]}
    cert = wrapped.getpeercert() or {}
    if cert:
        subject = dict(x[0] for x in cert.get("subject", ()))
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        info |= {
            "subject": subject.get("commonName"),
            "issuer": issuer.get("commonName"),
            "not_after": cert.get("notAfter"),
        }
    return wrapped, info


def one_request(
    url: str,
    method: str,
    headers: dict[str, str],
    proxy: Proxy | None,
    context: ssl.SSLContext,
    timeout: float,
) -> dict[str, Any]:
    parts = urlsplit(url)
    tls = parts.scheme == "https"
    host = parts.hostname or ""
    port = parts.port or (443 if tls else 80)
    clock = Clock()
    sock, address = open_socket(host, port, proxy, tls, timeout, clock)
    hop: dict[str, Any] = {"url": url, "method": method, "address": address}
    if proxy:
        hop["proxy"] = f"{proxy.host}:{proxy.port}"
    try:
        if tls:
            sock, hop["tls"] = tls_wrap(sock, host, context, clock)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        target = url if (proxy and not tls) else path
        host_header = host if parts.port is None else f"{host}:{port}"
        lines = [
            f"{method} {target} HTTP/1.1",
            f"Host: {host_header}",
            "User-Agent: debox-kit-httptrace",
            "Accept: */*",
            "Connection: close",
        ]
        if proxy and not tls and proxy.auth:
            lines.append(f"Proxy-Authorization: {proxy.auth}")
        lines += [f"{k}: {v}" for k, v in headers.items()]
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
        response = http.client.HTTPResponse(sock, method=method)
        response.begin()
        clock.mark("first_byte")
        size = 0
        while chunk := response.read(65536):
            size += len(chunk)
            if size > BODY_LIMIT:
                break
        clock.mark("download")
    except TimeoutError:
        raise UtilError("TIMEOUT", EXIT_FAILED, f"{url}: no answer within {timeout:g} s.") from None
    finally:
        sock.close()
    clock.total()
    hop |= {
        "status": response.status,
        "reason": response.reason,
        "http_version": "HTTP/1.1" if response.version == 11 else "HTTP/1.0",
        "headers": shown_headers(response.headers),
        "body_bytes": size,
        "timings_ms": clock.marks,
        "location": response.headers.get("Location"),
    }
    return hop


def show(hop: dict[str, Any], report: Report) -> None:
    via = f" via proxy {hop['proxy']}" if "proxy" in hop else f" ({hop['address']})"
    report.say(f"{hop['method']} {hop['url']}{via}")
    report.say(
        f"  {hop['http_version']} {hop['status']} {hop['reason']}, {hop['body_bytes']:,} bytes"
    )
    if "tls" in hop:
        t = hop["tls"]
        cert = (
            f", cert {t['subject']} by {t['issuer']} until {t['not_after']}"
            if t.get("subject")
            else ""
        )
        report.say(f"  {t['version']} {t['cipher']}{cert}")
    report.say("  " + "  ".join(f"{k} {v} ms" for k, v in hop["timings_ms"].items()))
    for name, value in hop["headers"].items():
        report.say(f"  {name}: {value}")


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    url = args.url or env.text("HTTPTRACE_URL")
    if not url:
        raise bad_input("MISSING_INPUT", "Name a URL.", "uv run httptrace.py https://host/path")
    if urlsplit(url).scheme not in ("http", "https") or not urlsplit(url).hostname:
        raise bad_input("BAD_URL", "The URL must start with http:// or https:// and name a host.")
    for secret in embedded_secrets(url):
        report.add_secret(secret)
    method = (args.method or env.text("HTTPTRACE_METHOD", "GET")).upper()
    if method not in METHODS:
        raise bad_input("BAD_SETTING", f"The method must be one of: {', '.join(METHODS)}.")
    raw_headers = list(args.header or []) + [
        h for h in env.text("HTTPTRACE_HEADERS").split("|") if h.strip()
    ]
    headers = parse_headers(raw_headers, report)
    timeout = env.seconds("HTTPTRACE_TIMEOUT", 10.0)
    max_redirects = env.integer("HTTPTRACE_REDIRECTS", 5, 0, 50)
    verify = env.boolean("HTTPTRACE_VERIFY", True)
    ca = env.path("HTTPTRACE_CA", must_exist=True)
    context = ssl.create_default_context(cafile=str(ca) if ca else None)
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        report.warn("The certificate was not verified (HTTPTRACE_VERIFY=0).")
    hops: list[dict[str, Any]] = []
    report.result.update({"url": url, "request_headers": shown_headers(headers), "hops": hops})
    current = url
    while True:
        scheme, host = urlsplit(current).scheme, urlsplit(current).hostname or ""
        proxy = find_proxy(scheme, host, env, ctx.environ, report)
        hop = one_request(current, method, headers, proxy, context, timeout)
        hops.append(hop)
        show(hop, report)
        if hop["status"] not in REDIRECTS or not hop["location"]:
            break
        if len(hops) > max_redirects:
            raise UtilError(
                "TOO_MANY_REDIRECTS", EXIT_FAILED, f"More than {max_redirects} redirects."
            )
        current = urljoin(current, hop["location"])
        if hop["status"] == 303:
            method = "GET"
        report.say("")
    final = hops[-1]
    report.result |= {
        "final_url": current,
        "status": final["status"],
        "total_ms": sum(h["timings_ms"]["total"] for h in hops),
    }
    if final["status"] >= 400:
        raise UtilError(
            "HTTP_ERROR", EXIT_FAILED, f"{current} answered {final['status']} {final['reason']}."
        )


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", nargs="?", help="the URL (HTTPTRACE_URL)")
    parser.add_argument("--method", help="GET (default), HEAD, POST, PUT, DELETE or OPTIONS")
    parser.add_argument("--header", action="append", help="extra header 'Name: value' (repeat)")


def check_offline(report: Report) -> None:
    assert _bypassed("db.corp.vn", "localhost,.corp.vn") and not _bypassed("corp.com", ".corp.vn")
    ssl.create_default_context()
    report.say("proxy rules and TLS: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "HTTP trace: one request, timed step by step, redirects followed.",
        work,
        argv=argv,
        environ=environ,
        shape="check",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
