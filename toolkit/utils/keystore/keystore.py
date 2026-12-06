"""Keystore.

Looks inside and converts the files that hold certificates and keys: PEM, DER, PFX/P12 and Java
JKS. ``show`` lists every entry with its alias, whether it holds a private key, the certificate's
subject, issuer, expiry and chain length. ``convert`` turns one format into another (PFX to JKS
for an old Java app, JKS to PEM for nginx, PEM to PFX for Windows). ``truststore`` builds a JKS
or PFX truststore from the CA certificates you give it. Passwords come only from .env or the
environment, never from the command line, and are never printed. Java's keytool is not needed.

Run it with::

    uv run keystore.py show app.pfx
    uv run keystore.py convert app.pfx --to jks --out app.jks
    uv run keystore.py truststore corp-root.crt corp-issuing.crt --out truststore.jks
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
import secrets  # noqa: E402
import struct  # noqa: E402
from datetime import UTC, datetime  # noqa: E402

COMMANDS = ("show", "convert", "truststore")
FORMATS = ("pem", "der", "pfx", "jks")
JKS_MAGIC = 0xFEEDFEED
JCEKS_MAGIC = 0xCECECECE
JKS_WHITENER = b"Mighty Aphrodite"
# Sun's proprietary key protection, OID 1.3.6.1.4.1.42.2.17.1.1, as DER.
KEY_PROTECTOR_ALG = bytes.fromhex("300e060a2b060104012a021101010500")
JAVA_DEFAULT = "changeit"

EXAMPLES = (
    ("uv run keystore.py show app.pfx", "aliases, keys, expiry (KEYSTORE_PASSWORD)"),
    ("uv run keystore.py convert app.pfx --to jks --out app.jks", "for an older Java app"),
    ("uv run keystore.py convert app.jks --to pem --out app.pem", "key and chain for nginx"),
    ("uv run keystore.py truststore root.crt issuing.crt --out trust.jks", "a truststore"),
)

ERRORS = (
    ("MISSING_INPUT", 2, "No command or file given.", "uv run keystore.py show <file>"),
    ("FILE_NOT_FOUND", 2, "A file does not exist.", "Check the path."),
    ("MISSING_OUT", 2, "convert and truststore need --out.", "Add --out <file>."),
    ("EXISTS", 2, "The output file already exists.", "Add --force to replace it."),
    (
        "UNSUPPORTED",
        2,
        "JCEKS, BKS and other keystores are not read.",
        "Convert with keytool first.",
    ),
    ("UNREADABLE", 2, "The file is not a certificate, key or keystore.", "Check the file."),
    (
        "MULTIPLE_KEYS",
        2,
        "A PFX holds one key; the keystore has several.",
        "Pick one with --alias.",
    ),
    (
        "NEED_PASSWORD",
        2,
        "A private key is protected and no password was given.",
        "Set KEYSTORE_PASSWORD.",
    ),
    ("BAD_PASSWORD", 3, "The keystore password is wrong.", "Check KEYSTORE_PASSWORD."),
)


@dataclass
class Entry:
    alias: str
    certs: list[Any]
    key: Any = None
    sealed: bool = False  # a JKS key we could not open (no password)


# --- small helpers -------------------------------------------------------------------------


def _ser() -> Any:
    return need("cryptography.hazmat.primitives.serialization")


def _x509() -> Any:
    return need("cryptography.x509")


def _cn(name: Any) -> str:
    values = name.get_attributes_for_oid(_x509().oid.NameOID.COMMON_NAME)
    return str(values[0].value) if values else name.rfc4514_string()


def _bad_password() -> UtilError:
    return UtilError(
        "BAD_PASSWORD", EXIT_REFUSED, "The password is wrong.", "Check KEYSTORE_PASSWORD."
    )


def _der(tag: int, body: bytes) -> bytes:
    size = len(body)
    if size < 0x80:
        length = bytes([size])
    else:
        raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + body


def _der_read(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """(tag, body, next offset) of the DER element at ``offset``."""
    tag, first = data[offset], data[offset + 1]
    offset += 2
    if first & 0x80:
        count = first & 0x7F
        size = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    else:
        size = first
    return tag, data[offset : offset + size], offset + size


# --- JKS ----------------------------------------------------------------------------------


def _password_bytes(password: str) -> bytes:
    return password.encode("utf-16-be")


def _keystream_xor(password: bytes, salt: bytes, data: bytes) -> bytes:
    out = bytearray()
    digest = salt
    while len(out) < len(data):
        digest = hashlib.sha1(password + digest).digest()  # noqa: S324 - the JKS format
        out += digest
    return bytes(a ^ b for a, b in zip(data, out, strict=False))


def jks_open_key(protected: bytes, password: str) -> bytes:
    """PKCS#8 bytes from Sun's KeyProtector (EncryptedPrivateKeyInfo)."""
    _, body, _ = _der_read(protected, 0)
    _, algorithm, after = _der_read(body, 0)
    _, encrypted, _ = _der_read(body, after)
    _, oid, _ = _der_read(algorithm, 0)
    if _der(0x06, oid) != KEY_PROTECTOR_ALG[2:14]:  # parameters may be NULL or absent
        raise bad_input("UNSUPPORTED", "This JKS key uses an unknown protection algorithm.")
    salt, middle, check = encrypted[:20], encrypted[20:-20], encrypted[-20:]
    secret = _password_bytes(password)
    plain = _keystream_xor(secret, salt, middle)
    if hashlib.sha1(secret + plain).digest() != check:  # noqa: S324 - the JKS format
        raise _bad_password()
    return plain


def jks_seal_key(pkcs8: bytes, password: str) -> bytes:
    secret = _password_bytes(password)
    salt = secrets.token_bytes(20)
    sealed = salt + _keystream_xor(secret, salt, pkcs8)
    sealed += hashlib.sha1(secret + pkcs8).digest()  # noqa: S324 - the JKS format
    return _der(0x30, KEY_PROTECTOR_ALG + _der(0x04, sealed))


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.pos = data, 0

    def take(self, size: int) -> bytes:
        if self.pos + size > len(self.data):
            raise bad_input("UNREADABLE", "The JKS file is cut short.")
        chunk = self.data[self.pos : self.pos + size]
        self.pos += size
        return chunk

    def int(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def utf(self) -> str:
        return self.take(struct.unpack(">H", self.take(2))[0]).decode("utf-8", "replace")


def read_jks(data: bytes, password: str | None, report: Report) -> list[Entry]:
    reader = _Reader(data)
    magic, version = reader.int(), reader.int()
    if magic == JCEKS_MAGIC:
        raise bad_input(
            "UNSUPPORTED", "JCEKS keystores are not read.", "keytool -importkeystore to PKCS12."
        )
    if magic != JKS_MAGIC or version not in (1, 2):
        raise bad_input("UNREADABLE", "Not a JKS keystore.")
    x509 = _x509()

    def cert() -> Any:
        if version == 2:
            reader.utf()  # certificate type, always X.509
        return x509.load_der_x509_certificate(reader.take(reader.int()))

    entries: list[Entry] = []
    for _ in range(reader.int()):
        tag, alias = reader.int(), reader.utf()
        reader.take(8)  # creation time
        if tag == 1:
            protected = reader.take(reader.int())
            chain = [cert() for _ in range(reader.int())]
            entry = Entry(alias, chain)
            if password:
                entry.key = _ser().load_der_private_key(jks_open_key(protected, password), None)
            else:
                entry.sealed = True
            entries.append(entry)
        elif tag == 2:
            entries.append(Entry(alias, [cert()]))
        else:
            raise bad_input("UNSUPPORTED", f"JKS entry type {tag} (secret keys) is not read.")
    digest = data[reader.pos : reader.pos + 20]
    if password:
        expected = hashlib.sha1(  # noqa: S324 - the JKS format
            _password_bytes(password) + JKS_WHITENER + data[: reader.pos]
        ).digest()
        if digest != expected:
            raise _bad_password()
    else:
        report.warn("No KEYSTORE_PASSWORD: the keystore's integrity was not checked.")
    return entries


def write_jks(entries: list[Entry], password: str) -> bytes:
    stamp = int(time.time() * 1000)
    out = bytearray(struct.pack(">III", JKS_MAGIC, 2, len(entries)))

    def utf(text: str) -> bytes:
        raw = text.encode("utf-8")
        return struct.pack(">H", len(raw)) + raw

    def cert(c: Any) -> bytes:
        der = c.public_bytes(_ser().Encoding.DER)
        return utf("X.509") + struct.pack(">I", len(der)) + der

    for entry in entries:
        if entry.key is not None:
            pkcs8 = entry.key.private_bytes(
                _ser().Encoding.DER, _ser().PrivateFormat.PKCS8, _ser().NoEncryption()
            )
            sealed = jks_seal_key(pkcs8, password)
            out += struct.pack(">I", 1) + utf(entry.alias) + struct.pack(">Q", stamp)
            out += struct.pack(">I", len(sealed)) + sealed + struct.pack(">I", len(entry.certs))
            for c in entry.certs:
                out += cert(c)
        else:
            out += (
                struct.pack(">I", 2)
                + utf(entry.alias)
                + struct.pack(">Q", stamp)
                + cert(entry.certs[0])
            )
    out += hashlib.sha1(_password_bytes(password) + JKS_WHITENER + bytes(out)).digest()  # noqa: S324
    return bytes(out)


# --- reading any format -------------------------------------------------------------------


def detect(data: bytes, path: Path) -> str:
    if data[:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"):
        return "jks"
    if b"-----BEGIN " in data[:4096] or b"-----BEGIN " in data:
        return "pem"
    if path.suffix.lower() in (".p12", ".pfx"):
        return "pfx"
    return "der"


def read_any(path: Path, password: str | None, report: Report) -> tuple[str, list[Entry]]:
    if not path.is_file():
        raise bad_input("FILE_NOT_FOUND", f"{path} does not exist.")
    data = path.read_bytes()
    kind = detect(data, path)
    ser, x509 = _ser(), _x509()
    if kind == "jks":
        return kind, read_jks(data, password, report)
    if kind == "pfx":
        pkcs12 = need("cryptography.hazmat.primitives.serialization.pkcs12")
        try:
            loaded = pkcs12.load_pkcs12(data, password.encode() if password else None)
        except ValueError:
            raise _bad_password() from None
        extra = [c.certificate for c in loaded.additional_certs]
        entries: list[Entry] = []
        if loaded.cert is not None:
            alias = (loaded.cert.friendly_name or b"1").decode("utf-8", "replace")
            entries.append(Entry(alias, [loaded.cert.certificate, *extra], key=loaded.key))
        else:
            for c in loaded.additional_certs:
                name = (c.friendly_name or _cn(c.certificate.subject).encode()).decode(
                    "utf-8", "replace"
                )
                entries.append(Entry(name, [c.certificate]))
        return kind, entries
    if kind == "pem":
        certs = list(x509.load_pem_x509_certificates(data)) if b"BEGIN CERTIFICATE" in data else []
        key = None
        match = re.search(rb"-----BEGIN ([A-Z ]*PRIVATE KEY)-----.*?-----END \1-----", data, re.S)
        if match:
            try:
                key = ser.load_pem_private_key(
                    match.group(0), password.encode() if password else None
                )
            except TypeError:
                raise bad_input(
                    "NEED_PASSWORD", "The PEM key is encrypted.", "Set KEYSTORE_PASSWORD."
                ) from None
            except ValueError:
                raise _bad_password() from None
        if key is not None:
            return kind, [Entry(path.stem, certs, key=key)]
        return kind, [Entry(_cn(c.subject).lower(), [c]) for c in certs]
    try:
        return kind, [Entry(path.stem, [x509.load_der_x509_certificate(data)])]
    except ValueError:
        raise bad_input("UNREADABLE", f"{path.name} is not a certificate or keystore.") from None


def describe(entry: Entry, now: datetime, warn_days: int) -> dict[str, Any]:
    leaf = entry.certs[0] if entry.certs else None
    row: dict[str, Any] = {
        "alias": entry.alias,
        "kind": "key" if entry.key is not None or entry.sealed else "trusted",
        "chain": len(entry.certs),
    }
    if entry.key is not None:
        row["key_type"] = type(entry.key).__name__.removeprefix("_").replace("PrivateKey", "")
    if leaf is not None:
        expires = leaf.not_valid_after_utc
        days = (expires - now).days
        row |= {
            "subject": _cn(leaf.subject),
            "issuer": _cn(leaf.issuer),
            "not_after": expires.isoformat(timespec="seconds"),
            "days_left": days,
            "status": "expired" if expires <= now else "expiring" if days < warn_days else "ok",
        }
    return row


# --- writing ------------------------------------------------------------------------------


def unique_aliases(entries: list[Entry]) -> None:
    seen: dict[str, int] = {}
    for entry in entries:
        base = entry.alias.lower() or "cert"
        count = seen.get(base, 0)
        entry.alias = base if count == 0 else f"{base}-{count + 1}"
        seen[base] = count + 1


def render(entries: list[Entry], target: str, password: str | None, alias: str | None) -> bytes:
    ser = _ser()
    if target == "jks":
        assert password
        return write_jks(entries, password)
    if target == "pem":
        out = b""
        for entry in entries:
            if entry.key is not None:
                encryption = (
                    ser.BestAvailableEncryption(password.encode())
                    if password
                    else ser.NoEncryption()
                )
                out += entry.key.private_bytes(
                    ser.Encoding.PEM, ser.PrivateFormat.PKCS8, encryption
                )
            out += b"".join(c.public_bytes(ser.Encoding.PEM) for c in entry.certs)
        return out
    if target == "der":
        certs = [c for e in entries for c in e.certs]
        if len(certs) != 1 or any(e.key is not None for e in entries):
            raise bad_input("UNSUPPORTED", "DER holds exactly one certificate; use pem.")
        return certs[0].public_bytes(ser.Encoding.DER)
    pkcs12 = need("cryptography.hazmat.primitives.serialization.pkcs12")
    encryption = ser.BestAvailableEncryption(password.encode()) if password else ser.NoEncryption()
    keyed = [e for e in entries if e.key is not None]
    if alias:
        keyed = [e for e in keyed if e.alias == alias]
    if len(keyed) > 1:
        raise bad_input(
            "MULTIPLE_KEYS",
            "A PFX holds one key; pick one with --alias.",
            f"Aliases: {', '.join(e.alias for e in keyed)}",
        )
    if keyed:
        entry = keyed[0]
        return pkcs12.serialize_key_and_certificates(
            entry.alias.encode(), entry.key, entry.certs[0], entry.certs[1:] or None, encryption
        )
    trusted = [pkcs12.PKCS12Certificate(e.certs[0], e.alias.encode()) for e in entries if e.certs]
    return pkcs12.serialize_java_truststore(trusted, encryption)


def write_atomic(target: Path, data: bytes, private: bool) -> None:
    staging = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    try:
        staging.write_bytes(data)
        if private:
            with contextlib.suppress(OSError):
                os.chmod(staging, 0o600)
        os.replace(staging, target)
    except BaseException:
        with contextlib.suppress(OSError):
            staging.unlink()
        raise


# --- commands -----------------------------------------------------------------------------


def output_target(args: argparse.Namespace) -> Path:
    if not args.out:
        raise bad_input("MISSING_OUT", f"{args.command} needs --out <file>.")
    target = Path(args.out).expanduser()
    if target.exists() and not args.force:
        raise bad_input("EXISTS", f"{target} already exists.", "Add --force to replace it.")
    return target


def out_format(args: argparse.Namespace, target: Path, default: str) -> str:
    if args.to:
        return args.to
    suffix = target.suffix.lower().lstrip(".")
    return {
        "p12": "pfx",
        "pfx": "pfx",
        "jks": "jks",
        "pem": "pem",
        "crt": "pem",
        "der": "der",
        "cer": "pem",
    }.get(suffix, default)


def out_password(env: Env, fmt: str, has_key: bool, report: Report) -> str | None:
    password = env.secret("KEYSTORE_OUT_PASSWORD")
    if fmt != "pem":  # PEM keys stay plain unless asked: nginx and most tools want that
        password = password or env.secret("KEYSTORE_PASSWORD")
    if password or fmt not in ("jks", "pfx"):
        if fmt == "pem" and has_key and not password:
            report.warn("The private key is written unencrypted (readable by you only).")
        return password
    if has_key:
        raise bad_input("MISSING_SETTING", "Set KEYSTORE_OUT_PASSWORD to protect the private key.")
    if fmt == "jks":
        report.warn(f"No password set: the truststore uses Java's default, {JAVA_DEFAULT}.")
        return JAVA_DEFAULT
    return None


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    if not args.command or not args.files:
        raise bad_input(
            "MISSING_INPUT", "Name a command and a file.", "uv run keystore.py show <file>"
        )
    if args.command not in COMMANDS:
        raise bad_input("BAD_SETTING", f"The command must be one of: {', '.join(COMMANDS)}.")
    password = env.secret("KEYSTORE_PASSWORD")
    warn_days = env.integer("KEYSTORE_WARN_DAYS", 30, 0, 3650)
    now = datetime.now(UTC)
    target = output_target(args) if args.command != "show" else None
    entries: list[Entry] = []
    formats: list[str] = []
    for name in args.files:
        fmt, found = read_any(Path(name).expanduser(), password, report)
        formats.append(fmt)
        if args.command == "truststore":
            found = [Entry(_cn(c.subject), [c]) for e in found for c in e.certs]
        entries += found
    rows = [describe(e, now, warn_days) for e in entries]
    report.result.update({"format": formats[0] if len(formats) == 1 else formats, "entries": rows})
    for row in rows:
        when = f"{row.get('not_after', '-')[:10]} ({row.get('days_left', '-')} days, "
        when += f"{row.get('status', '-')})"
        report.say(
            f"{row['kind']:<8} {row['alias']:<20} {row.get('subject', '-')}  "
            f"by {row.get('issuer', '-')}  until {when}  chain {row['chain']}"
        )
    for row in rows:
        if row.get("status") in ("expired", "expiring"):
            report.warn(
                f"{row['alias']}: {row['subject']} {row['status']} ({row['not_after'][:10]})."
            )
    if target is None:
        return
    if any(e.sealed for e in entries):
        raise bad_input("NEED_PASSWORD", "A private key is protected.", "Set KEYSTORE_PASSWORD.")
    fmt = out_format(args, target, "jks" if args.command == "truststore" else "pem")
    if args.command == "truststore" and fmt not in ("jks", "pfx", "pem"):
        raise bad_input("BAD_SETTING", "A truststore is jks, pfx or pem.")
    unique_aliases(entries)
    has_key = any(e.key is not None for e in entries)
    secret = out_password(env, fmt, has_key, report)
    write_atomic(target, render(entries, fmt, secret, args.alias), private=has_key)
    report.result |= {"out": str(target), "out_format": fmt}
    report.say(f"wrote {target} ({fmt}, {len(entries)} entries)")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("command", nargs="?", help="show, convert or truststore")
    parser.add_argument("files", nargs="*", help="keystore, certificate or key files")
    parser.add_argument("--to", choices=FORMATS, help="output format (default from --out's suffix)")
    parser.add_argument("--out", help="the file to write (convert, truststore)")
    parser.add_argument("--alias", help="the key entry to put in a PFX")
    parser.add_argument("--force", action="store_true", help="replace an existing --out file")


def check_offline(report: Report) -> None:
    need("cryptography.hazmat.primitives.serialization.pkcs12")
    pkcs8 = bytes(range(64))
    assert jks_open_key(jks_seal_key(pkcs8, "pw"), "pw") == pkcs8
    report.say("JKS key protection and PKCS12: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Keystore: inspect and convert PEM, DER, PFX/P12 and JKS.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
