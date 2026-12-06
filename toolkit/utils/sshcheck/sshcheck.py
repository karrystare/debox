"""SSH check.

Connects to an SSH server and shows what it offers before anyone tries to log in: the server
banner (software and version), the host key and its SHA256 fingerprint (the value to compare
with what the admin sent, or with known_hosts), the login methods it accepts (password,
publickey, keyboard-interactive) and the key exchange, cipher and MAC algorithms, with old ones
flagged. With SSHCHECK_USER and a password or key it also tests the login. Nothing is run on
the server.

Run it with::

    uv run sshcheck.py sftp.partner.com
    uv run sshcheck.py 10.0.0.5:2222 --json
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
import hashlib  # noqa: E402
import socket  # noqa: E402
import struct  # noqa: E402

KEXINIT = 20
LISTS = (
    "kex",
    "host_key",
    "ciphers_c2s",
    "ciphers_s2c",
    "macs_c2s",
    "macs_s2c",
    "compression_c2s",
    "compression_s2c",
)
WEAK = re.compile(
    r"^(diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1"
    r"|ssh-dss|.*-cbc|arcfour.*|3des.*|blowfish.*|hmac-md5.*|hmac-sha1(-96)?(-etm@openssh\.com)?"
    r"|umac-64.*)$"
)

EXAMPLES = (
    ("uv run sshcheck.py sftp.partner.com", "banner, host key, methods, algorithms"),
    ("uv run sshcheck.py 10.0.0.5:2222", "another port"),
    ("uv run sshcheck.py host --fingerprint SHA256:abc...", "fail if the host key differs"),
    ("uv run sshcheck.py host --json", "as JSON"),
)

ERRORS = (
    ("MISSING_INPUT", 2, "No host given.", "uv run sshcheck.py host (or SSHCHECK_HOST)"),
    ("BAD_SETTING", 2, "A setting cannot be read.", "Check the host, port and key path."),
    ("CONNECT_FAILED", 1, "The TCP connection failed.", "Check the host, port and firewall."),
    ("NOT_SSH", 1, "Something answered, but not an SSH server.", "Check the port."),
    (
        "HOST_KEY_MISMATCH",
        1,
        "The host key fingerprint is not the expected one.",
        "Stop and ask the server's admin: the server changed or someone is in the middle.",
    ),
    (
        "LOGIN_REFUSED",
        3,
        "The login was refused.",
        "Check the user, password or key, and the methods the server offers.",
    ),
    ("KEY_UNREADABLE", 2, "The private key cannot be read.", "Check the path and passphrase."),
)


def parse_target(item: str, default_port: int) -> tuple[str, int]:
    match = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?|([^:\s]+)(?::(\d+))?|([0-9a-fA-F:]+)", item)
    if not match:
        raise bad_input("BAD_SETTING", f"Cannot read {item[:60]!r} as host or host:port.")
    port = int(match.group(2) or match.group(4) or default_port)
    if not 0 < port < 65536:
        raise bad_input("BAD_SETTING", "The port must be from 1 to 65535.")
    return match.group(1) or match.group(3) or match.group(5), port


def read_line(sock: socket.socket) -> bytes:
    line = b""
    while not line.endswith(b"\n") and len(line) < 512:
        chunk = sock.recv(1)
        if not chunk:
            break
        line += chunk
    return line


def read_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("the server closed the connection")
        data += chunk
    return data


def parse_kexinit(payload: bytes) -> dict[str, list[str]]:
    """The name-lists of an SSH_MSG_KEXINIT payload (RFC 4253 section 7.1)."""
    if not payload or payload[0] != KEXINIT:
        raise ValueError("not a KEXINIT message")
    offset = 17  # message byte and 16-byte cookie
    found: dict[str, list[str]] = {}
    for name in LISTS:
        (size,) = struct.unpack("!I", payload[offset : offset + 4])
        text = payload[offset + 4 : offset + 4 + size].decode("ascii", "replace")
        found[name] = [n for n in text.split(",") if n]
        offset += 4 + size
    return found


def handshake(host: str, port: int, timeout: float) -> tuple[str, dict[str, list[str]]]:
    """The server's banner and its first KEXINIT, read before any key exchange."""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        banner = b""
        for _ in range(20):  # servers may send text lines before the version line
            line = read_line(sock)
            if line.startswith(b"SSH-") or not line:
                banner = line
                break
        if not banner.startswith(b"SSH-"):
            raise UtilError("NOT_SSH", EXIT_FAILED, f"{host}:{port} did not send an SSH banner.")
        sock.sendall(b"SSH-2.0-kit_sshcheck\r\n")
        length, padding = struct.unpack("!IB", read_exact(sock, 5))
        if not 0 < length < 65536:
            raise UtilError("NOT_SSH", EXIT_FAILED, "The server sent a broken SSH packet.")
        payload = read_exact(sock, length - 1)[: length - 1 - padding]
    return banner.decode("utf-8", "replace").strip(), parse_kexinit(payload)


def fingerprint(blob: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def weak(algorithms: dict[str, list[str]]) -> list[str]:
    names = [n for key in ("kex", "host_key", "ciphers_s2c", "macs_s2c") for n in algorithms[key]]
    found = [n for n in dict.fromkeys(names) if WEAK.match(n)]
    if "ssh-rsa" in algorithms["host_key"] and not any(
        n.startswith("rsa-sha2-") for n in algorithms["host_key"]
    ):
        found.append("ssh-rsa (SHA-1 signatures only)")
    return found


def load_key(paramiko: Any, path: Path, passphrase: str | None) -> Any:
    for kind in ("Ed25519Key", "ECDSAKey", "RSAKey"):
        cls = getattr(paramiko, kind, None)
        if cls is None:
            continue
        try:
            return cls.from_private_key_file(str(path), password=passphrase)
        except paramiko.PasswordRequiredException:
            raise UtilError(
                "KEY_UNREADABLE", EXIT_INPUT, "The key is encrypted: set SSHCHECK_KEY_PASSPHRASE."
            ) from None
        except (paramiko.SSHException, ValueError):
            continue
    raise UtilError("KEY_UNREADABLE", EXIT_INPUT, f"{path.name} is not a key paramiko can read.")


def session(paramiko: Any, ctx: Ctx, host: str, port: int, timeout: float) -> None:
    """Key exchange, host key, offered methods and the optional login."""
    env, report = ctx.env, ctx.report
    sock = socket.create_connection((host, port), timeout=timeout)
    transport = paramiko.Transport(sock)
    ctx.stack.callback(transport.close)
    transport.start_client(timeout=timeout)
    key = transport.get_remote_server_key()
    found = fingerprint(key.asbytes())
    report.result["host_key"] = {"type": key.get_name(), "bits": key.get_bits(), "sha256": found}
    report.say(f"host key  {key.get_name()} {key.get_bits()} bits  {found}")
    expected = ctx.args.fingerprint or env.text("SSHCHECK_FINGERPRINT")
    if expected and expected.removeprefix("SHA256:").rstrip("=") != found[7:]:
        raise UtilError(
            "HOST_KEY_MISMATCH",
            EXIT_FAILED,
            f"The host key is {found}, not {expected[:60]}.",
            "Stop and ask the server's admin: the server changed or someone is in the middle.",
        )
    user = env.text("SSHCHECK_USER")
    methods = offered_methods(paramiko, transport, user or "kit-sshcheck", report)
    if user and (env.secret("SSHCHECK_PASSWORD") or env.text("SSHCHECK_KEY")):
        login(paramiko, transport, user, methods, env, report)


def offered_methods(paramiko: Any, transport: Any, user: str, report: Report) -> list[str]:
    try:
        transport.auth_none(user)
    except paramiko.BadAuthenticationType as exc:
        methods = list(exc.allowed_types)
    except paramiko.SSHException:
        methods = []
    else:
        methods = ["none"]
        report.warn("The server let the user in with no password or key (auth none).")
    report.result["auth_methods"] = methods
    report.say(f"login     {', '.join(methods) or '(server did not say)'}")
    return methods


def login(
    paramiko: Any, transport: Any, user: str, methods: list[str], env: Env, report: Report
) -> None:
    password = env.secret("SSHCHECK_PASSWORD")
    key_path = env.path("SSHCHECK_KEY", must_exist=True)
    try:
        if key_path:
            key = load_key(paramiko, key_path, env.secret("SSHCHECK_KEY_PASSPHRASE"))
            if "publickey" not in methods:
                raise_refused(f"The server does not offer publickey (it offers {methods}).")
            transport.auth_publickey(user, key)
            how = "publickey"
        elif "password" in methods:
            transport.auth_password(user, password)
            how = "password"
        elif "keyboard-interactive" in methods:
            transport.auth_interactive(user, lambda title, text, prompts: [password] * len(prompts))
            how = "keyboard-interactive"
        else:
            raise_refused(f"A password was given but the server only offers {methods}.")
    except paramiko.AuthenticationException:
        raise_refused(f"The server refused {user}.")
    report.result["login"] = {"user": user, "method": how, "ok": True}
    report.say(f"login     ok as {user} ({how})")


def raise_refused(message: str) -> None:
    raise UtilError(
        "LOGIN_REFUSED",
        EXIT_REFUSED,
        message,
        "Check the user, password or key, and the methods the server offers.",
    )


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    target = args.host or env.text("SSHCHECK_HOST")
    if not target:
        raise bad_input("MISSING_INPUT", "Name a host.", "uv run sshcheck.py host")
    host, port = parse_target(target, env.integer("SSHCHECK_PORT", 22, 1, 65535))
    timeout = env.seconds("SSHCHECK_TIMEOUT", 10.0)
    report.add_secret(env.secret("SSHCHECK_PASSWORD"))
    report.add_secret(env.secret("SSHCHECK_KEY_PASSPHRASE"))
    paramiko = need("paramiko")
    started = time.monotonic()
    try:
        banner, algorithms = handshake(host, port, timeout)
    except OSError as exc:
        raise UtilError(
            "CONNECT_FAILED",
            EXIT_FAILED,
            f"{host}:{port}: {str(exc).splitlines()[0][:120] if str(exc) else type(exc).__name__}",
            "Check the host, port and firewall.",
        ) from None
    report.result.update(
        {
            "host": host,
            "port": port,
            "banner": banner,
            "connect_ms": int((time.monotonic() - started) * 1000),
            "algorithms": algorithms,
        }
    )
    report.say(f"server    {banner}")
    for label, key in (("kex", "kex"), ("host keys", "host_key"), ("ciphers", "ciphers_s2c")):
        report.say(f"{label:<9} {', '.join(algorithms[key])}")
    report.say(f"{'macs':<9} {', '.join(algorithms['macs_s2c'])}")
    old = weak(algorithms)
    report.result["weak"] = old
    if old:
        report.warn(f"Old algorithms offered: {', '.join(old)}.")
    session(paramiko, ctx, host, port, timeout)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("host", nargs="?", help="host or host:port (SSHCHECK_HOST)")
    parser.add_argument(
        "--fingerprint", help="expected host key, SHA256:... (SSHCHECK_FINGERPRINT)"
    )


def check_offline(report: Report) -> None:
    lists = b"".join(struct.pack("!I", len(n)) + n for n in [b"curve25519-sha256"] * 8)
    assert parse_kexinit(bytes([KEXINIT]) + bytes(16) + lists)["kex"] == ["curve25519-sha256"]
    report.say("KEXINIT parsing: ok")


RULES = (
    (
        r"SSHException|EOFError|Error reading SSH protocol banner",
        "SSH_FAILED",
        EXIT_FAILED,
        "The SSH handshake failed.",
        "Check that the port is SSH and not filtered mid-way.",
    ),
)


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "SSH check: banner, host key, login methods and algorithms of an SSH server.",
        work,
        argv=argv,
        environ=environ,
        shape="check",
        add_arguments=add_arguments,
        self_check=check_offline,
        rules=RULES,
    )


if __name__ == "__main__":
    sys.exit(main())
