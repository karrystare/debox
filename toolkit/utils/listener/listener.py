"""Port listener.

Listens on the TCP and UDP ports you choose and answers whatever connects, so that `telnet`,
`nc`, `curl` or `Test-NetConnection` on another machine can prove the network path is open.
Telnet and nc get a banner line and a short reply to each line they send; HTTP clients get a
`200` with a small JSON body; UDP datagrams get the banner back. Every connection is logged
with the time, the caller's address and the port. It never runs or stores what it receives:
only the first 200 printable characters are logged.

Run it with::

    uv run listener.py                         # TCP 8080 on every interface
    uv run listener.py --tcp 1521,8080-8082 --udp 514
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
import shutil  # noqa: E402
import socket  # noqa: E402
import ssl  # noqa: E402
import tempfile  # noqa: E402

DEFAULT_TCP = (8080,)
MAX_CLIENTS = 64
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ")
LOG_CHARS = 200
HOSTNAME = socket.gethostname()

EXAMPLES = (
    ("uv run listener.py", "TCP 8080 on every interface"),
    ("uv run listener.py --tcp 1521,8080-8082", "several TCP ports"),
    ("uv run listener.py --udp 514,162", "UDP ports (syslog, SNMP traps)"),
    ("uv run listener.py --tcp 8443 --tls", "TLS with a throwaway self-signed certificate"),
    ("uv run listener.py --duration 600 --json", "stop after 10 minutes, JSON lines"),
    ("telnet <this-host> 8080", "then, from the other machine"),
    ("curl http://<this-host>:8080/", "or"),
    ("Test-NetConnection <this-host> -Port 8080", "or, from Windows PowerShell"),
)

ERRORS = (
    (
        "PORT_IN_USE",
        1,
        "Another program already listens on that port.",
        "Pick another port, or stop the other program (the message names the port).",
    ),
    (
        "PORT_DENIED",
        3,
        "The system refused the port: ports below 1024 need administrator or root rights.",
        "Run as administrator/root, or use a port above 1024.",
    ),
    (
        "BAD_ADDRESS",
        2,
        "LISTEN_HOST is not an address of this machine.",
        "Leave it empty for every interface, or use one of this machine's IP addresses.",
    ),
    (
        "BAD_CIDR",
        2,
        "LISTEN_ALLOW has an entry that is not an IP or CIDR.",
        "Use 10.0.0.0/8,192.168.1.5",
    ),
)


def _printable(data: bytes) -> str:
    text = data.decode("utf-8", "replace")
    text = "".join(c if c.isprintable() else "." for c in text)
    return text[:LOG_CHARS] + ("..." if len(text) > LOG_CHARS else "")


def settings(ctx: Ctx) -> dict[str, Any]:
    env, args = ctx.env, ctx.args
    host = args.host or env.text("LISTEN_HOST", "")
    tcp = parse_ports(args.tcp, "--tcp") if args.tcp else env.ports("LISTEN_TCP")
    udp = parse_ports(args.udp, "--udp") if args.udp else env.ports("LISTEN_UDP")
    if not tcp and not udp:
        tcp = list(DEFAULT_TCP)
    allow = []
    for item in env.items("LISTEN_ALLOW"):
        try:
            allow.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            raise bad_input("BAD_CIDR", f"LISTEN_ALLOW: {item!r} is not an IP or CIDR.") from None
    return {
        "host": host,
        "family": socket.AF_INET6 if ":" in host else socket.AF_INET,
        "tcp": tcp,
        "udp": udp,
        "allow": allow,
        "banner": args.banner or env.text("LISTEN_BANNER", ""),
        "tls": args.tls or env.boolean("LISTEN_TLS", False),
        "log": env.path("LISTEN_LOG"),
        "max_bytes": env.integer("LISTEN_MAX_BYTES", 4096, 1, 1_048_576),
        "idle": env.seconds("LISTEN_IDLE", 5.0),
    }


def bind_error(exc: OSError, port: int, proto: str) -> UtilError:
    """Turn a bind failure into a clear error."""
    text = f"{type(exc).__name__}: {exc}"
    if isinstance(exc, PermissionError) or "WinError 10013" in text:
        return UtilError(
            "PORT_DENIED",
            EXIT_REFUSED,
            f"The system refused port {port}/{proto} (ports below 1024 need admin rights, "
            "and Windows may reserve some ranges).",
            "Run as administrator/root, or use another port.",
        )
    if "in use" in text.lower() or "WinError 10048" in text or getattr(exc, "errno", 0) == 98:
        return UtilError(
            "PORT_IN_USE",
            EXIT_FAILED,
            f"Port {port}/{proto} is already in use by another program.",
            "Pick another port, or stop the program that holds it.",
        )
    if "assign requested address" in text.lower() or "WinError 10049" in text:
        return UtilError(
            "BAD_ADDRESS",
            EXIT_INPUT,
            "LISTEN_HOST is not an address of this machine.",
            "Leave LISTEN_HOST empty to listen on every interface.",
        )
    return UtilError("BIND_FAILED", EXIT_FAILED, f"Cannot listen on {port}/{proto}: {text}")


def open_socket(family: int, kind: int, host: str, port: int) -> socket.socket:
    sock = socket.socket(family, kind)
    if os.name == "nt":  # SO_REUSEADDR on Windows lets two programs share a port
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    else:  # allow a quick restart while old connections sit in TIME_WAIT
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    bind_host = host or ("::" if family == socket.AF_INET6 else "0.0.0.0")
    try:
        sock.bind((bind_host, port))
        if kind == socket.SOCK_STREAM:
            sock.listen(128)
    except OSError as exc:
        sock.close()
        raise bind_error(exc, port, "tcp" if kind == socket.SOCK_STREAM else "udp") from None
    sock.settimeout(0.5)
    return sock


_DNS_LABEL = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")


def cert_name_ok(name: str) -> bool:
    """True when a name fits a certificate CN (64 chars) and a DNS or IP SAN."""
    if not 0 < len(name) <= 64:
        return False
    with contextlib.suppress(ValueError):
        ipaddress.ip_address(name)
        return True
    return all(_DNS_LABEL.match(label) for label in name.split("."))


def self_signed_context(folder: Path, names: list[str]) -> ssl.SSLContext:
    """A server TLS context with a throwaway self-signed certificate."""
    x509 = need("cryptography.x509")
    hashes = need("cryptography.hazmat.primitives.hashes")
    serialization = need("cryptography.hazmat.primitives.serialization")
    ec = need("cryptography.hazmat.primitives.asymmetric.ec")
    from datetime import UTC, datetime, timedelta  # noqa: PLC0415

    key = ec.generate_private_key(ec.SECP256R1())
    usable = [n for n in dict.fromkeys([*names, "localhost"]) if cert_name_ok(n)]
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, usable[0])])
    sans: list[Any] = []
    for item in usable:
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(item)))
        except ValueError:
            sans.append(x509.DNSName(item))
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = folder / "listener.crt", folder / "listener.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    return context


def local_addresses() -> list[str]:
    # No name lookups here: resolving our own host name can take many seconds (macOS, VPNs).
    found: list[str] = []
    with contextlib.suppress(OSError):  # no packet is sent: UDP connect only picks a route
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("10.255.255.255", 1))
        found.append(probe.getsockname()[0])
        probe.close()
    return [a for a in dict.fromkeys(found) if not a.startswith("127.")] or ["127.0.0.1"]


class Listener:
    def __init__(self, ctx: Ctx, cfg: dict[str, Any]) -> None:
        self.report = ctx.report
        self.cfg = cfg
        self.stop = threading.Event()
        self.slots = threading.BoundedSemaphore(MAX_CLIENTS)
        self.lock = threading.Lock()
        self.counts: dict[str, int] = {}
        self.events = 0
        self.denied = 0
        self.tls: ssl.SSLContext | None = None
        self.log_file: Any = None

    # -- logging ---------------------------------------------------------------------------

    def log(self, kind: str, peer: tuple[str, int], port: int, proto: str, note: str = "") -> None:
        text = f"{peer[0]}:{peer[1]} -> :{port}/{proto}" + (f" {note}" if note else "")
        self.report.event(
            kind, text, peer=peer[0], peer_port=peer[1], port=port, proto=proto, note=note
        )
        with self.lock:
            self.events += 1
            if self.log_file is not None:
                stamp = time.strftime("%Y-%m-%d %H:%M:%S")
                self.log_file.write(f"{stamp} {kind} {text}\n")
                self.log_file.flush()

    def allowed(self, address: str) -> bool:
        if not self.cfg["allow"]:
            return True
        with contextlib.suppress(ValueError):
            ip = ipaddress.ip_address(address.split("%")[0])
            if ip.version == 6 and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            return any(ip in net for net in self.cfg["allow"])
        return False

    def banner(self, port: int) -> bytes:
        text = self.cfg["banner"] or f"debox listener {HOSTNAME}:{port} OK"
        return (text + "\r\n").encode("utf-8", "replace")

    # -- TCP -------------------------------------------------------------------------------

    def accept_loop(self, sock: socket.socket, port: int) -> None:
        while not self.stop.is_set():
            try:
                conn, peer = sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            peer = (peer[0], peer[1])
            with self.lock:
                self.counts[peer[0]] = self.counts.get(peer[0], 0) + 1
            if not self.allowed(peer[0]):
                with self.lock:
                    self.denied += 1
                self.log("denied", peer, port, "tcp", "not in LISTEN_ALLOW")
                conn.close()
                continue
            if not self.slots.acquire(blocking=False):
                with contextlib.suppress(OSError):
                    conn.sendall(b"busy\r\n")
                conn.close()
                self.log("busy", peer, port, "tcp", f"over {MAX_CLIENTS} clients")
                continue
            threading.Thread(target=self.handle_tcp, args=(conn, peer, port), daemon=True).start()

    def handle_tcp(self, conn: socket.socket, peer: tuple[str, int], port: int) -> None:
        proto = "tls" if self.tls else "tcp"
        total = 0
        try:
            self.log("connect", peer, port, proto)
            if self.tls is not None:
                conn.settimeout(self.cfg["idle"])
                try:
                    conn = self.tls.wrap_socket(conn, server_side=True)
                except (ssl.SSLError, OSError) as exc:
                    self.log("tls-fail", peer, port, proto, type(exc).__name__)
                    return
            conn.settimeout(0.5)
            first = b""
            with contextlib.suppress(TimeoutError, socket.timeout):
                first = conn.recv(self.cfg["max_bytes"])
            if first.startswith(HTTP_METHODS):
                self.answer_http(conn, first, peer, port, proto)
                return
            conn.sendall(self.banner(port))
            data = first
            conn.settimeout(self.cfg["idle"])
            while True:
                if data:
                    total += len(data)
                    self.log("data", peer, port, proto, f"{len(data)} bytes: {_printable(data)}")
                    conn.sendall(f"ok {len(data)} bytes\r\n".encode())
                    if total >= self.cfg["max_bytes"]:
                        conn.sendall(b"limit reached, closing\r\n")
                        return
                if self.stop.is_set():
                    return
                try:
                    data = conn.recv(self.cfg["max_bytes"])
                except TimeoutError:
                    return
                if not data:
                    return
        except OSError:
            return
        finally:
            with contextlib.suppress(OSError):
                conn.close()
            self.log("close", peer, port, proto, f"{total} bytes received")
            self.slots.release()

    def answer_http(
        self, conn: socket.socket, data: bytes, peer: tuple[str, int], port: int, proto: str
    ) -> None:
        conn.settimeout(self.cfg["idle"])
        with contextlib.suppress(TimeoutError, socket.timeout):
            while b"\r\n\r\n" not in data and len(data) < self.cfg["max_bytes"]:
                more = conn.recv(self.cfg["max_bytes"])
                if not more:
                    break
                data += more
        request_line = data.split(b"\r\n", 1)[0]
        self.log("http", peer, port, proto, _printable(request_line))
        body = json.dumps(
            {"listener": "ok", "host": socket.gethostname(), "port": port, "you": peer[0]}
        ).encode()
        head = request_line.startswith(b"HEAD ")
        conn.sendall(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + (b"" if head else body)
        )

    # -- UDP -------------------------------------------------------------------------------

    def udp_loop(self, sock: socket.socket, port: int) -> None:
        while not self.stop.is_set():
            try:
                data, peer = sock.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                if self.stop.is_set():
                    return
                continue  # Windows reports ICMP port-unreachable as a recv error
            peer = (peer[0], peer[1])
            with self.lock:
                self.counts[peer[0]] = self.counts.get(peer[0], 0) + 1
            if not self.allowed(peer[0]):
                with self.lock:
                    self.denied += 1
                self.log("denied", peer, port, "udp", "not in LISTEN_ALLOW")
                continue
            self.log("datagram", peer, port, "udp", f"{len(data)} bytes: {_printable(data)}")
            with contextlib.suppress(OSError):
                sock.sendto(self.banner(port), peer)


def listen(ctx: Ctx) -> None:
    cfg = settings(ctx)
    report = ctx.report
    server = Listener(ctx, cfg)
    sockets: list[tuple[socket.socket, int, str]] = []
    for port in cfg["tcp"]:
        sock = open_socket(cfg["family"], socket.SOCK_STREAM, cfg["host"], port)
        ctx.stack.callback(sock.close)
        sockets.append((sock, port, "tcp"))
    for port in cfg["udp"]:
        sock = open_socket(cfg["family"], socket.SOCK_DGRAM, cfg["host"], port)
        ctx.stack.callback(sock.close)
        sockets.append((sock, port, "udp"))
    addresses = local_addresses()
    if cfg["tls"]:
        folder = Path(tempfile.mkdtemp(prefix="listener-"))
        ctx.stack.callback(shutil.rmtree, folder, True)
        server.tls = self_signed_context(folder, [socket.gethostname(), *addresses])
    if cfg["log"] is not None:
        server.log_file = open(cfg["log"], "a", encoding="utf-8")  # noqa: SIM115
        ctx.stack.callback(server.log_file.close)
    threads = []
    for sock, port, proto in sockets:
        target = server.accept_loop if proto == "tcp" else server.udp_loop
        thread = threading.Thread(target=target, args=(sock, port), daemon=True)
        thread.start()
        threads.append(thread)
    where = cfg["host"] or "every interface"
    ports = ", ".join(f"{p}/{proto}" for _, p, proto in sockets)
    report.say(f"listening on {where}: {ports}{' (TLS, self-signed)' if cfg['tls'] else ''}")
    report.say(f"this machine: {socket.gethostname()} ({', '.join(addresses)})")
    first_tcp = next((p for _, p, proto in sockets if proto == "tcp"), None)
    if first_tcp is not None:
        scheme = "https" if cfg["tls"] else "http"
        report.say(
            f"try from the other machine: telnet {addresses[0]} {first_tcp}  |  "
            f"curl {'-k ' if cfg['tls'] else ''}{scheme}://{addresses[0]}:{first_tcp}/  |  "
            f"Test-NetConnection {addresses[0]} -Port {first_tcp}"
        )
    if cfg["allow"]:
        report.say(f"only answering: {', '.join(str(n) for n in cfg['allow'])}")
    report.say("Ctrl-C to stop.")
    report.result.update(
        {
            "listening": [{"port": p, "proto": proto} for _, p, proto in sockets],
            "host": cfg["host"] or "*",
            "addresses": addresses,
            "tls": cfg["tls"],
        }
    )
    try:
        why = serve(report, getattr(ctx.args, "duration", None))
    finally:
        server.stop.set()
        for thread in threads:
            thread.join(timeout=2)
    report.result.update(
        {
            "stopped": why,
            "connections": sum(server.counts.values()),
            "denied": server.denied,
            "by_peer": dict(sorted(server.counts.items())),
        }
    )
    total = sum(server.counts.values())
    report.say(f"stopped ({why}): {total} connections from {len(server.counts)} addresses")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--tcp", metavar="PORTS", help="TCP ports, e.g. 1521,8080-8082 (LISTEN_TCP)"
    )
    parser.add_argument("--udp", metavar="PORTS", help="UDP ports, e.g. 514 (LISTEN_UDP)")
    parser.add_argument(
        "--host", help="address to listen on (LISTEN_HOST; default: every interface)"
    )
    parser.add_argument("--banner", help="line sent to each TCP client (LISTEN_BANNER)")
    parser.add_argument(
        "--tls", action="store_true", help="TLS with a self-signed cert (LISTEN_TLS)"
    )


def check_offline(report: Report) -> None:
    sock = open_socket(socket.AF_INET, socket.SOCK_STREAM, "127.0.0.1", 0)
    report.say(f"bind 127.0.0.1:{sock.getsockname()[1]}/tcp: ok")
    sock.close()
    folder = Path(tempfile.mkdtemp(prefix="listener-"))
    try:
        self_signed_context(folder, ["localhost", "127.0.0.1"])
        report.say("self-signed TLS certificate: ok")
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Port listener: answer telnet, nc, UDP and HTTP calls and log who connected.",
        listen,
        argv=argv,
        environ=environ,
        shape="server",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
