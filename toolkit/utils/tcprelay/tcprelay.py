"""TCP relay.

Forwards a local port to a host:port, so a machine that cannot reach a database or API directly
can go through this one (a jump box). Each connection is logged with the client's address, the
bytes each way and how long it lasted; a target that refuses is logged too, and the relay keeps
serving. Data is passed through untouched (TLS stays end to end). TCPRELAY_ALLOW limits who may
connect. Stops with Ctrl-C or after --duration.

Run it with::

    uv run tcprelay.py 15210 db1.corp:1521
    uv run tcprelay.py 0.0.0.0:8443 api.partner.com:443 --duration 3600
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

import ipaddress  # noqa: E402
import select  # noqa: E402
import socket  # noqa: E402

CHUNK = 65536

EXAMPLES = (
    ("uv run tcprelay.py 15210 db1.corp:1521", "local 15210 to the database"),
    ("uv run tcprelay.py 127.0.0.1:8443 api.partner.com:443", "only this machine may use it"),
    ("uv run tcprelay.py 15210 db1:1521 --json", "events as JSON lines"),
    ("uv run tcprelay.py 15210 db1:1521 --duration 600", "stop after ten minutes"),
)

ERRORS = (
    (
        "MISSING_INPUT",
        2,
        "The listen port or the target is missing.",
        "uv run tcprelay.py 15210 db1:1521",
    ),
    ("BAD_TARGET", 2, "A port or host:port cannot be read.", "Use port, host:port or [v6]:port."),
    ("BAD_CIDR", 2, "TCPRELAY_ALLOW holds something that is not an IP or CIDR.", "e.g. 10.0.0.0/8"),
    ("PORT_IN_USE", 1, "The listen port is already in use.", "Pick another port."),
    ("PORT_DENIED", 3, "The system refused the port.", "Ports below 1024 need admin rights."),
    ("BIND_FAILED", 1, "Cannot listen on the port.", "Check TCPRELAY_LISTEN."),
)


def parse_endpoint(text: str, *, need_host: bool) -> tuple[str, int]:
    text = text.strip()
    if text.isdigit() and not need_host:
        host, port_text = "", text
    else:
        match = re.fullmatch(r"(?:\[([^\]]+)\]|([^:\s\[\]]+)):(\d+)", text)
        if not match:
            raise bad_input("BAD_TARGET", f"Cannot read {text[:60]!r} as host:port.")
        host, port_text = match.group(1) or match.group(2), match.group(3)
    port = int(port_text)
    if not 0 < port < 65536:
        raise bad_input("BAD_TARGET", f"{text[:60]}: the port must be from 1 to 65535.")
    return host, port


def parse_allow(items: list[str]) -> list[Any]:
    networks = []
    for item in items:
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            raise bad_input(
                "BAD_CIDR", f"TCPRELAY_ALLOW: {item[:40]!r} is not an IP or CIDR."
            ) from None
    return networks


def bind_error(exc: OSError, port: int) -> UtilError:
    text = f"{type(exc).__name__}: {exc}"
    if isinstance(exc, PermissionError) or "WinError 10013" in text:
        return UtilError(
            "PORT_DENIED",
            EXIT_REFUSED,
            f"The system refused port {port} (below 1024 needs admin rights).",
            "Run as administrator/root, or use another port.",
        )
    if "in use" in text.lower() or "WinError 10048" in text:
        return UtilError("PORT_IN_USE", EXIT_FAILED, f"Port {port} is already in use.")
    return UtilError("BIND_FAILED", EXIT_FAILED, f"Cannot listen on port {port}: {text}")


def open_listener(host: str, port: int) -> socket.socket:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    if os.name == "nt":  # SO_REUSEADDR on Windows lets two programs share a port
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    else:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((host or ("::" if family == socket.AF_INET6 else "0.0.0.0"), port))
        sock.listen(128)
    except OSError as exc:
        sock.close()
        raise bind_error(exc, port) from None
    sock.settimeout(0.5)
    return sock


class Relay:
    def __init__(self, report: Report, cfg: dict[str, Any]) -> None:
        self.report = report
        self.cfg = cfg
        self.stop = threading.Event()
        self.slots = threading.BoundedSemaphore(cfg["max_clients"])
        self.lock = threading.Lock()
        self.totals = {"connections": 0, "failed": 0, "denied": 0, "bytes_up": 0, "bytes_down": 0}
        self.workers: set[threading.Thread] = set()

    def count(self, **add: int) -> None:
        with self.lock:
            for key, value in add.items():
                self.totals[key] += value

    def allowed(self, address: str) -> bool:
        if not self.cfg["allow"]:
            return True
        with contextlib.suppress(ValueError):
            ip = ipaddress.ip_address(address.split("%")[0])
            if ip.version == 6 and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            return any(ip in net for net in self.cfg["allow"])
        return False

    def accept_loop(self, sock: socket.socket) -> None:
        while not self.stop.is_set():
            try:
                conn, peer = sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            client = f"{peer[0]}:{peer[1]}"
            if not self.allowed(peer[0]):
                self.count(denied=1)
                self.report.event("denied", f"{client} not in TCPRELAY_ALLOW", peer=client)
                conn.close()
                continue
            if not self.slots.acquire(blocking=False):
                self.report.event("busy", f"{client} over {self.cfg['max_clients']} clients")
                conn.close()
                continue
            worker = threading.Thread(target=self.handle, args=(conn, client), daemon=True)
            with self.lock:
                self.workers.add(worker)
            worker.start()

    def drain(self) -> None:
        """Wait for open connections to log their end, so no event follows the summary."""
        with self.lock:
            workers = list(self.workers)
        deadline = time.monotonic() + self.cfg["timeout"] + 2
        for worker in workers:
            worker.join(timeout=max(0.0, deadline - time.monotonic()))

    def handle(self, conn: socket.socket, client: str) -> None:
        host, port = self.cfg["target"]
        started = time.monotonic()
        try:
            try:
                upstream = socket.create_connection((host, port), timeout=self.cfg["timeout"])
            except OSError as exc:
                self.count(failed=1)
                reason = str(exc).splitlines()[0][:120] if str(exc) else type(exc).__name__
                self.report.event(
                    "failed", f"{client} -> {host}:{port}: {reason}", peer=client, reason=reason
                )
                return
            self.count(connections=1)
            self.report.event("open", f"{client} -> {host}:{port}", peer=client)
            with upstream:
                up, down, why = self.pump(conn, upstream)
            seconds = round(time.monotonic() - started, 3)
            self.count(bytes_up=up, bytes_down=down)
            self.report.event(
                "closed",
                f"{client} -> {host}:{port}: {up} bytes up, {down} down, {seconds} s ({why})",
                peer=client,
                bytes_up=up,
                bytes_down=down,
                seconds=seconds,
                reason=why,
            )
        finally:
            conn.close()
            self.slots.release()
            with self.lock:
                self.workers.discard(threading.current_thread())

    def pump(self, client: socket.socket, upstream: socket.socket) -> tuple[int, int, str]:
        """Copy both ways until both sides finish, the idle limit passes or the relay stops."""
        sent = {client: 0, upstream: 0}
        peer = {client: upstream, upstream: client}
        open_reads = {client, upstream}
        idle_limit = self.cfg["idle"]
        last = time.monotonic()
        for sock in open_reads:
            sock.setblocking(True)
        while open_reads:
            if self.stop.is_set():
                return sent[client], sent[upstream], "relay stopped"
            ready, _, _ = select.select(list(open_reads), [], [], 0.5)
            if not ready:
                if idle_limit and time.monotonic() - last > idle_limit:
                    return sent[client], sent[upstream], "idle"
                continue
            last = time.monotonic()
            for sock in ready:
                try:
                    data = sock.recv(CHUNK)
                except OSError:
                    data = b""
                if not data:
                    open_reads.discard(sock)
                    with contextlib.suppress(OSError):
                        peer[sock].shutdown(socket.SHUT_WR)
                    continue
                try:
                    peer[sock].sendall(data)
                except OSError:
                    return sent[client], sent[upstream], "reset"
                sent[sock] += len(data)
        return sent[client], sent[upstream], "done"


def settings(ctx: Ctx) -> dict[str, Any]:
    env, args = ctx.env, ctx.args
    listen = args.listen or env.text("TCPRELAY_LISTEN")
    target = args.target or env.text("TCPRELAY_TARGET")
    if not listen or not target:
        raise bad_input(
            "MISSING_INPUT", "Give a listen port and a target.", "uv run tcprelay.py 15210 db1:1521"
        )
    return {
        "listen": parse_endpoint(listen, need_host=False),
        "target": parse_endpoint(target, need_host=True),
        "allow": parse_allow(env.items("TCPRELAY_ALLOW")),
        "max_clients": env.integer("TCPRELAY_MAX_CLIENTS", 64, 1, 4096),
        "timeout": env.seconds("TCPRELAY_TIMEOUT", 10.0),
        "idle": env.seconds("TCPRELAY_IDLE", 0.0) if env.text("TCPRELAY_IDLE") else 0.0,
    }


def work(ctx: Ctx) -> None:
    cfg = settings(ctx)
    report = ctx.report
    (host, port), (target_host, target_port) = cfg["listen"], cfg["target"]
    sock = open_listener(host, port)
    ctx.stack.callback(sock.close)
    relay = Relay(report, cfg)
    thread = threading.Thread(target=relay.accept_loop, args=(sock,), daemon=True)
    thread.start()
    report.say(f"relaying {host or '*'}:{port} -> {target_host}:{target_port}")
    if cfg["allow"]:
        report.say(f"only for: {', '.join(str(n) for n in cfg['allow'])}")
    report.say("Ctrl-C to stop.")
    report.result.update(
        {"listen": f"{host or '*'}:{port}", "target": f"{target_host}:{target_port}"}
    )
    try:
        why = serve(report, getattr(ctx.args, "duration", None))
    finally:
        relay.stop.set()
        thread.join(timeout=2)
        relay.drain()
    report.result.update({"stopped": why, **relay.totals})
    t = relay.totals
    report.say(
        f"stopped ({why}): {t['connections']} connections, {t['failed']} failed, "
        f"{t['bytes_up']} bytes up, {t['bytes_down']} down"
    )


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "listen", nargs="?", help="port or host:port to listen on (TCPRELAY_LISTEN)"
    )
    parser.add_argument("target", nargs="?", help="host:port to forward to (TCPRELAY_TARGET)")


def check_offline(report: Report) -> None:
    assert parse_endpoint("15210", need_host=False) == ("", 15210)
    assert parse_endpoint("[::1]:22", need_host=True) == ("::1", 22)
    report.say("endpoint parsing: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "TCP relay: forward a local port to host:port and log each connection.",
        work,
        argv=argv,
        environ=environ,
        shape="server",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
