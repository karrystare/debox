"""TLS inspector.

Connects to one or more `host:port` endpoints and reports what their TLS really looks like:
which protocol versions they accept (TLS 1.0 to 1.3), the cipher they pick, the certificate
chain they send (subject, issuer, names, expiry), whether this machine trusts it, whether the
name you used matches, and whether an intermediate certificate is missing, the usual reason a
browser trusts a server that Java or Python refuses. It honours `HTTPS_PROXY` for port 443.

Run it with::

    uv run tlsinspect.py example.com
    uv run tlsinspect.py db.internal:2484 ldap.internal:636 --ca corp-root.pem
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

import hashlib  # noqa: E402
import ipaddress  # noqa: E402
import socket  # noqa: E402
import ssl  # noqa: E402
import urllib.request  # noqa: E402
import warnings  # noqa: E402
from datetime import UTC, datetime  # noqa: E402

VERSIONS = (
    ("TLSv1.0", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
)
WEAK = ("TLSv1.0", "TLSv1.1")

EXAMPLES = (
    ("uv run tlsinspect.py example.com", "port 443"),
    ("uv run tlsinspect.py db.corp:2484 ldap.corp:636", "several endpoints"),
    ("uv run tlsinspect.py api.corp --ca corp-root.pem", "trust a private CA"),
    ("uv run tlsinspect.py 10.0.0.5:443 --sni api.corp", "IP address with a server name"),
)

ERRORS = (
    (
        "TLS_PROBLEMS",
        1,
        "At least one endpoint is untrusted, expired or for another name.",
        "Read the lines above; each names its problem.",
    ),
    (
        "UNREACHABLE",
        1,
        "At least one endpoint did not answer on TCP.",
        "Check the host, port and firewall.",
    ),
    (
        "NO_TLS",
        1,
        "The endpoint answers but does not speak TLS on that port.",
        "Check the port: it may be the plain-text one.",
    ),
    (
        "MISSING_INPUT",
        2,
        "No endpoint given.",
        "Name host[:port] on the command line or set TLSINSPECT_TARGETS.",
    ),
    ("PROXY_FAILED", 1, "The HTTPS proxy refused the CONNECT.", "Check HTTPS_PROXY and NO_PROXY."),
)


def parse_target(raw: str) -> tuple[str, int]:
    raw = raw.strip()
    raw = re.sub(r"^[a-z]+://", "", raw).split("/", 1)[0]
    match = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?|([^:\s]+)(?::(\d+))?", raw)
    if not match:
        raise bad_input("BAD_TARGET", f"Cannot read {raw!r} as host[:port].")
    host = match.group(1) or match.group(3)
    port = int(match.group(2) or match.group(4) or 443)
    if not 0 < port < 65536:
        raise bad_input("BAD_TARGET", f"{raw}: port out of range.")
    return host, port


def proxy_for(host: str, port: int) -> tuple[str, int] | None:
    if port != 443:
        return None
    proxy = urllib.request.getproxies().get("https")
    if not proxy:
        return None
    with contextlib.suppress(Exception):
        if urllib.request.proxy_bypass(host):
            return None
    parts = urlsplit(proxy if "://" in proxy else f"http://{proxy}")
    return (parts.hostname, parts.port or 8080) if parts.hostname else None


def open_tcp(host: str, port: int, timeout: float, proxy: tuple[str, int] | None) -> socket.socket:
    if proxy is None:
        return socket.create_connection((host, port), timeout=timeout)
    sock = socket.create_connection(proxy, timeout=timeout)
    sock.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
    reply = b""
    while b"\r\n\r\n" not in reply and len(reply) < 65536:
        chunk = sock.recv(4096)
        if not chunk:
            break
        reply += chunk
    status = reply.split(b"\r\n", 1)[0].decode("latin-1")
    if " 200" not in status:
        sock.close()
        raise UtilError("PROXY_FAILED", EXIT_FAILED, f"The proxy answered: {status or 'nothing'}")
    return sock


def _name(name: Any) -> str:
    return name.rfc4514_string()


def describe(cert: Any) -> dict[str, Any]:
    x509 = need("cryptography.x509")
    sans: list[str] = []
    with contextlib.suppress(x509.ExtensionNotFound):
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        sans = [*ext.get_values_for_type(x509.DNSName)]
        sans += [str(ip) for ip in ext.get_values_for_type(x509.IPAddress)]
    not_after = cert.not_valid_after_utc
    der = cert.public_bytes(need("cryptography.hazmat.primitives.serialization").Encoding.DER)
    return {
        "subject": _name(cert.subject),
        "issuer": _name(cert.issuer),
        "sans": sans,
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": not_after.isoformat(),
        "days_left": (not_after - datetime.now(UTC)).days,
        "self_signed": cert.subject == cert.issuer,
        "sha256": hashlib.sha256(der).hexdigest(),
    }


def name_matches(name: str, sans: list[str]) -> bool:
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        ip = None
    for san in sans:
        if ip is not None:
            with contextlib.suppress(ValueError):
                if ipaddress.ip_address(san) == ip:
                    return True
            continue
        san, host = san.lower().rstrip("."), name.lower().rstrip(".")
        if san == host:
            return True
        if san.startswith("*.") and "." in host and host.split(".", 1)[1] == san[2:]:
            return True
    return False


def served_chain(sock: socket.socket, server_name: str) -> list[Any]:
    """The certificates the server sends, leaf first (pyOpenSSL; Python 3.12's ssl cannot)."""
    openssl = need("OpenSSL.SSL")
    context = openssl.Context(openssl.TLS_CLIENT_METHOD)
    context.set_verify(openssl.VERIFY_NONE, lambda *a: True)
    conn = openssl.Connection(context, sock)
    if server_name and not re.fullmatch(r"[\d.:]+", server_name):
        conn.set_tlsext_host_name(server_name.encode("idna"))
    conn.set_connect_state()
    sock.setblocking(True)
    conn.do_handshake()
    chain = conn.get_peer_cert_chain(as_cryptography=True) or []
    with contextlib.suppress(Exception):
        conn.shutdown()
    return list(chain)


def try_version(host: str, port: int, sni: str, version: Any, timeout: float, proxy: Any) -> str:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():  # probing old versions is the point here
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = version
            context.maximum_version = version
        if version < ssl.TLSVersion.TLSv1_2:
            context.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return "not testable here"
    try:
        with (
            open_tcp(host, port, timeout, proxy) as raw,
            context.wrap_socket(raw, server_hostname=sni or None),
        ):
            return "accepted"
    except ssl.SSLError as exc:
        text = str(exc)
        if "NO_PROTOCOLS_AVAILABLE" in text or "no protocols available" in text:
            return "not testable here"
        return "refused"
    except OSError:
        return "refused"


def inspect(host: str, port: int, cfg: dict[str, Any]) -> dict[str, Any]:
    sni = cfg["sni"] or host
    timeout = cfg["timeout"]
    proxy = proxy_for(host, port) if cfg["use_proxy"] else None
    row: dict[str, Any] = {"target": f"{host}:{port}", "server_name": sni, "problems": []}
    if proxy:
        row["via_proxy"] = f"{proxy[0]}:{proxy[1]}"
    try:
        with open_tcp(host, port, timeout, proxy) as raw:
            row["address"] = raw.getpeername()[0] if proxy is None else None
    except UtilError:
        raise
    except OSError as exc:
        row["error"] = "UNREACHABLE"
        row["problems"].append(f"TCP connection failed ({type(exc).__name__}: {exc})")
        return row
    # 1. what this machine trusts: the default store, or the CA file
    context = ssl.create_default_context(cafile=str(cfg["ca"]) if cfg["ca"] else None)
    context.check_hostname = False  # checked below, so a mismatch is reported, not fatal
    try:
        with (
            open_tcp(host, port, timeout, proxy) as raw,
            context.wrap_socket(raw, server_hostname=sni) as tls,
        ):
            row["negotiated"] = {
                "version": tls.version(),
                "cipher": tls.cipher()[0],
                "bits": tls.cipher()[2],
            }
            row["verified"] = True
    except ssl.SSLCertVerificationError as exc:
        row["verified"] = False
        row["verify_error"] = exc.verify_message or str(exc)
    except ssl.SSLError as exc:
        text = str(exc)
        if (
            "WRONG_VERSION_NUMBER" in text
            or "record layer failure" in text
            or "packet length" in text
        ):
            row["error"] = "NO_TLS"
            row["problems"].append("the port answers, but not with TLS")
            return row
        row["verified"] = False
        row["verify_error"] = text
    except OSError as exc:
        row["error"] = "NO_TLS"
        row["problems"].append(f"the TLS handshake failed ({type(exc).__name__})")
        return row
    # 2. the chain exactly as served
    try:
        with open_tcp(host, port, timeout, proxy) as raw:
            chain = served_chain(raw, sni)
    except Exception as exc:  # noqa: BLE001 - reported, the other facts still stand
        chain = []
        row["problems"].append(f"could not read the served chain ({type(exc).__name__})")
    row["chain"] = [describe(c) for c in chain]
    if chain:
        leaf = row["chain"][0]
        row["hostname_match"] = name_matches(sni, leaf["sans"])
        if not row["hostname_match"]:
            covers = ", ".join(leaf["sans"][:5]) or leaf["subject"]
            row["problems"].append(f"the certificate is not for {sni} (it covers {covers})")
        if leaf["days_left"] < 0:
            row["problems"].append(f"the certificate expired {-leaf['days_left']} days ago")
        elif leaf["days_left"] < cfg["warn_days"]:
            row["expires_soon"] = True
        subjects = {c.subject for c in chain}
        row["missing_intermediate"] = bool(
            not row.get("verified")
            and "local issuer" in row.get("verify_error", "")
            and not leaf["self_signed"]
            and chain[0].issuer not in subjects
        )
        if row["missing_intermediate"]:
            row["problems"].append(
                "the server sends no intermediate certificate for its issuer; fix the server's "
                "chain file (browsers hide this, Java and Python do not)"
            )
    if row.get("verified") is False and not row.get("missing_intermediate"):
        row["problems"].append(f"not trusted here: {row['verify_error']}")
    # 3. protocol versions
    row["protocols"] = {
        label: try_version(host, port, sni, v, timeout, proxy) for label, v in VERSIONS
    }
    return row


def show(report: Report, row: dict[str, Any], warn_days: int) -> None:
    report.say(
        f"== {row['target']}" + (f" via proxy {row['via_proxy']}" if row.get("via_proxy") else "")
    )
    if row.get("error"):
        for problem in row["problems"]:
            report.say(f"  [failed] {problem}")
        return
    neg = row.get("negotiated")
    if neg:
        report.say(f"  negotiated: {neg['version']} {neg['cipher']} ({neg['bits']} bits)")
    protocols = row.get("protocols", {})
    report.say("  protocols:  " + ", ".join(f"{k} {v}" for k, v in protocols.items()))
    trusted = "yes" if row.get("verified") else f"NO ({row.get('verify_error')})"
    report.say(f"  trusted:    {trusted}")
    if "hostname_match" in row:
        report.say(
            f"  name ok:    {'yes' if row['hostname_match'] else 'NO'} ({row['server_name']})"
        )
    for i, cert in enumerate(row.get("chain", [])):
        label = "leaf" if i == 0 else f"#{i}"
        report.say(f"  [{label}] {cert['subject']}")
        report.say(f"         issuer {cert['issuer']}")
        if cert["sans"]:
            more = " ..." if len(cert["sans"]) > 8 else ""
            report.say(f"         names  {', '.join(cert['sans'][:8])}{more}")
        report.say(f"         until  {cert['not_after'][:10]} ({cert['days_left']} days)")
    for problem in row["problems"]:
        report.say(f"  [problem] {problem}")
    for label in WEAK:
        if protocols.get(label) == "accepted":
            report.warn(f"{row['target']} still accepts {label}")
    if row.get("expires_soon"):
        report.warn(
            f"{row['target']}: the certificate expires in {row['chain'][0]['days_left']} days"
        )


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    raw = args.targets or env.items("TLSINSPECT_TARGETS")
    if not raw:
        raise bad_input(
            "MISSING_INPUT", "Name at least one host[:port].", "uv run tlsinspect.py example.com"
        )
    ca = Path(args.ca).expanduser() if args.ca else env.path("TLSINSPECT_CA", must_exist=True)
    if ca is not None and not ca.is_file():
        raise bad_input("FILE_NOT_FOUND", f"CA file {ca} does not exist.")
    cfg = {
        "sni": args.sni or env.text("TLSINSPECT_SNI", ""),
        "ca": ca,
        "timeout": env.seconds("TLSINSPECT_TIMEOUT", 5.0),
        "warn_days": env.integer("TLSINSPECT_WARN_DAYS", 30, 0, 3650),
        "use_proxy": not env.boolean("TLSINSPECT_DIRECT", False),
    }
    rows = []
    for item in raw:
        host, port = parse_target(item)
        row = inspect(host, port, cfg)
        show(report, row, cfg["warn_days"])
        rows.append(row)
    report.result["targets"] = rows
    bad = [r["target"] for r in rows if r.get("error")]
    problems = [r["target"] for r in rows if not r.get("error") and r["problems"]]
    if bad:
        codes = {r["error"] for r in rows if r.get("error")}
        raise UtilError(
            codes.pop() if len(codes) == 1 else "UNREACHABLE",
            EXIT_FAILED,
            f"No TLS from {', '.join(bad)}.",
            "Check the host, port and firewall (the listener utility helps on the far side).",
        )
    if problems:
        raise UtilError("TLS_PROBLEMS", EXIT_FAILED, f"TLS problems on {', '.join(problems)}.")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("targets", nargs="*", help="host[:port] (default port 443)")
    parser.add_argument("--ca", help="trust this CA bundle (PEM) instead of the system store")
    parser.add_argument("--sni", help="server name to send and check (default: the host)")


def check_offline(report: Report) -> None:
    assert name_matches("a.example.com", ["*.example.com"]) and not name_matches(
        "example.com", ["*.example.com"]
    )
    report.say(f"OpenSSL here: {ssl.OPENSSL_VERSION}")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "TLS inspector: protocols, cipher, certificate chain, trust and expiry of endpoints.",
        work,
        argv=argv,
        environ=environ,
        shape="check",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
