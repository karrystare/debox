"""Certificate generator.

Makes a private key and, in one step, either a self-signed certificate, a certificate signing
request (CSR) to send to your CA, a small local CA, or a server certificate signed by that
local CA. Names (DNS names and IP addresses) go into the Subject Alternative Name, which is
what clients check today. Writes PEM files, and a PFX/PKCS#12 bundle for Windows and Java
when asked, then prints the subject, names, validity and SHA-256 fingerprint.

Run it with::

    uv run certgen.py --cn app.local --san app.local,10.0.0.5
    uv run certgen.py --mode csr --cn api.corp.vn --san api.corp.vn
    uv run certgen.py --mode ca --cn "Team Dev CA"
    uv run certgen.py --mode signed --cn db.local --ca-cert team-dev-ca.crt --ca-key team-dev-ca.key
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
import socket  # noqa: E402
from datetime import UTC, datetime, timedelta  # noqa: E402

MODES = ("selfsigned", "csr", "ca", "signed")
KEYS = ("rsa2048", "rsa3072", "rsa4096", "ec256", "ec384")

EXAMPLES = (
    ("uv run certgen.py --cn app.local --san app.local,10.0.0.5", "self-signed, 365 days"),
    ("uv run certgen.py --mode csr --cn api.corp.vn", "key + CSR for your CA"),
    ('uv run certgen.py --mode ca --cn "Team Dev CA"', "a local CA (10 years)"),
    (
        "uv run certgen.py --mode signed --cn db.local --ca-cert ca.crt --ca-key ca.key",
        "signed by it",
    ),
    ("uv run certgen.py --cn app.local --pfx", "also app.local.pfx (CERTGEN_PFX_PASSWORD)"),
)

ERRORS = (
    (
        "EXISTS",
        2,
        "An output file already exists.",
        "Add --force to replace it, or pick another --name or --out.",
    ),
    (
        "MISSING_CA",
        2,
        "--mode signed needs the CA certificate and key.",
        "Set CERTGEN_CA_CERT and CERTGEN_CA_KEY (make them with --mode ca).",
    ),
    (
        "BAD_CA",
        2,
        "The CA files could not be read, do not match, or the certificate is not a CA.",
        "Use the .crt and .key made by --mode ca; CERTGEN_CA_KEY_PASSWORD if the key is encrypted.",
    ),
    (
        "BAD_NAME",
        2,
        "A name in CERTGEN_SANS is not a valid DNS name or IP address.",
        "Use names like app.local, *.corp.vn or 10.0.0.5.",
    ),
)


def _crypto() -> dict[str, Any]:
    return {
        "x509": need("cryptography.x509"),
        "hashes": need("cryptography.hazmat.primitives.hashes"),
        "ser": need("cryptography.hazmat.primitives.serialization"),
        "rsa": need("cryptography.hazmat.primitives.asymmetric.rsa"),
        "ec": need("cryptography.hazmat.primitives.asymmetric.ec"),
        "pkcs12": need("cryptography.hazmat.primitives.serialization.pkcs12"),
    }


def new_key(kind: str, c: dict[str, Any]) -> Any:
    if kind.startswith("rsa"):
        return c["rsa"].generate_private_key(public_exponent=65537, key_size=int(kind[3:]))
    return c["ec"].generate_private_key(
        c["ec"].SECP256R1() if kind == "ec256" else c["ec"].SECP384R1()
    )


def san_entries(names: list[str], c: dict[str, Any]) -> list[Any]:
    x509 = c["x509"]
    entries = []
    for name in names:
        try:
            entries.append(x509.IPAddress(ipaddress.ip_address(name)))
            continue
        except ValueError:
            pass
        if not re.fullmatch(
            r"(\*\.)?([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)*[A-Za-z0-9_-]{1,63}\.?",
            name,
        ):
            raise bad_input("BAD_NAME", f"{name!r} is not a DNS name or IP address.")
        entries.append(x509.DNSName(name.rstrip(".")))
    return entries


def subject(cfg: dict[str, Any], c: dict[str, Any]) -> Any:
    x509 = c["x509"]
    oid = x509.oid.NameOID
    attrs = [x509.NameAttribute(oid.COMMON_NAME, cfg["cn"][:64])]
    if cfg["org"]:
        attrs.append(x509.NameAttribute(oid.ORGANIZATION_NAME, cfg["org"]))
    if cfg["unit"]:
        attrs.append(x509.NameAttribute(oid.ORGANIZATIONAL_UNIT_NAME, cfg["unit"]))
    if cfg["country"]:
        attrs.append(x509.NameAttribute(oid.COUNTRY_NAME, cfg["country"].upper()))
    return x509.Name(attrs)


def load_ca(cfg: dict[str, Any], env: Env, c: dict[str, Any]) -> tuple[Any, Any]:
    if not cfg["ca_cert"] or not cfg["ca_key"]:
        raise bad_input("MISSING_CA", "--mode signed needs --ca-cert and --ca-key.")
    password = env.secret("CERTGEN_CA_KEY_PASSWORD")
    try:
        cert = c["x509"].load_pem_x509_certificate(Path(cfg["ca_cert"]).read_bytes())
        key = c["ser"].load_pem_private_key(
            Path(cfg["ca_key"]).read_bytes(), password.encode() if password else None
        )
    except (OSError, ValueError, TypeError) as exc:
        raise bad_input("BAD_CA", f"Cannot read the CA files ({type(exc).__name__}).") from None
    try:
        is_ca = cert.extensions.get_extension_for_class(c["x509"].BasicConstraints).value.ca
    except c["x509"].ExtensionNotFound:
        is_ca = False
    if not is_ca:
        raise bad_input("BAD_CA", "The CA certificate is not marked as a CA.")
    if cert.public_key().public_numbers() != key.public_key().public_numbers():
        raise bad_input("BAD_CA", "The CA key does not belong to the CA certificate.")
    return cert, key


def build(cfg: dict[str, Any], env: Env, c: dict[str, Any]) -> dict[str, Any]:
    x509, hashes = c["x509"], c["hashes"]
    key = new_key(cfg["key_type"], c)
    name = subject(cfg, c)
    sans = san_entries(cfg["sans"], c) if cfg["mode"] != "ca" else []
    if cfg["mode"] == "csr":
        builder = x509.CertificateSigningRequestBuilder().subject_name(name)
        if sans:
            builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
        return {"key": key, "csr": builder.sign(key, hashes.SHA256())}
    now = datetime.now(UTC)
    issuer_name, signing_key, ca_cert = name, key, None
    if cfg["mode"] == "signed":
        ca_cert, signing_key = load_ca(cfg, env, c)
        issuer_name = ca_cert.subject
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=cfg["days"]))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    )
    if cfg["mode"] == "ca":
        builder = builder.add_extension(
            x509.BasicConstraints(ca=True, path_length=0), critical=True
        )
        builder = builder.add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False),
            critical=True,
        )
    else:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        )
        builder = builder.add_extension(
            x509.KeyUsage(
                True,
                False,
                not cfg["key_type"].startswith("ec"),
                False,
                False,
                False,
                False,
                False,
                False,
            ),
            critical=True,
        )
        builder = builder.add_extension(
            x509.ExtendedKeyUsage(
                [x509.oid.ExtendedKeyUsageOID.SERVER_AUTH, x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]
            ),
            critical=False,
        )
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    if ca_cert is not None:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False
        )
    return {"key": key, "cert": builder.sign(signing_key, hashes.SHA256()), "ca_cert": ca_cert}


def write_outputs(
    made: dict[str, Any], cfg: dict[str, Any], env: Env, report: Report, c: dict[str, Any]
) -> dict[str, str]:
    ser = c["ser"]
    out: Path = cfg["out"]
    base = cfg["name"]
    files: dict[str, bytes] = {
        f"{base}.key": made["key"].private_bytes(
            ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()
        )
    }
    if "csr" in made:
        files[f"{base}.csr"] = made["csr"].public_bytes(ser.Encoding.PEM)
    else:
        pem = made["cert"].public_bytes(ser.Encoding.PEM)
        files[f"{base}.crt"] = pem
        if made.get("ca_cert") is not None:
            files[f"{base}.fullchain.crt"] = pem + made["ca_cert"].public_bytes(ser.Encoding.PEM)
        if cfg["pfx"]:
            password = env.secret("CERTGEN_PFX_PASSWORD")
            if not password:
                report.warn("the PFX has no password (set CERTGEN_PFX_PASSWORD); keep it private")
            algorithm = (
                ser.BestAvailableEncryption(password.encode()) if password else ser.NoEncryption()
            )
            cas = [made["ca_cert"]] if made.get("ca_cert") is not None else None
            files[f"{base}.pfx"] = c["pkcs12"].serialize_key_and_certificates(
                base.encode(), made["key"], made["cert"], cas, algorithm
            )
    existing = [n for n in files if (out / n).exists()]
    if existing and not cfg["force"]:
        raise bad_input(
            "EXISTS", f"{', '.join(existing)} already exist in {out}.", "Add --force to replace."
        )
    out.mkdir(parents=True, exist_ok=True)
    written = {}
    for name, data in files.items():
        path = out / name
        if name.endswith((".key", ".pfx")):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            with contextlib.suppress(OSError):
                os.chmod(path, 0o600)
        else:
            path.write_bytes(data)
        written[name.removeprefix(base + ".")] = str(path)
    return written


def describe(made: dict[str, Any], c: dict[str, Any]) -> dict[str, Any]:
    x509, hashes = c["x509"], c["hashes"]
    item = made.get("cert") or made["csr"]
    info: dict[str, Any] = {"subject": item.subject.rfc4514_string()}
    with contextlib.suppress(x509.ExtensionNotFound):
        ext = item.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        info["sans"] = [
            *ext.get_values_for_type(x509.DNSName),
            *map(str, ext.get_values_for_type(x509.IPAddress)),
        ]
    if "cert" in made:
        cert = made["cert"]
        info.update(
            {
                "issuer": cert.issuer.rfc4514_string(),
                "not_after": cert.not_valid_after_utc.isoformat(),
                "sha256": cert.fingerprint(hashes.SHA256()).hex(":").upper(),
                "serial": f"{cert.serial_number:x}",
            }
        )
    return info


def safe_name(cn: str) -> str:
    return re.sub(r"[^\w.-]+", "-", cn.replace("*", "wildcard")).strip("-").lower() or "cert"


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    mode = (args.mode or env.choice("CERTGEN_MODE", MODES, "selfsigned")).lower()
    if mode not in MODES:
        raise bad_input("BAD_SETTING", f"--mode must be one of {', '.join(MODES)}.")
    sans = [
        s.strip()
        for s in (args.san.split(",") if args.san else env.items("CERTGEN_SANS"))
        if s.strip()
    ]
    cn = args.cn or env.get("CERTGEN_CN") or (sans[0] if sans else None)
    if not cn:
        cn = "Local Dev CA" if mode == "ca" else socket.gethostname()
    if not sans and mode != "ca":
        sans = [cn]
    default_days = 3650 if mode == "ca" else 365
    days = (
        args.days if args.days is not None else env.integer("CERTGEN_DAYS", default_days, 1, 36500)
    )
    key_type = (args.key_type or env.choice("CERTGEN_KEY", KEYS, "rsa2048")).lower()
    if key_type not in KEYS:
        raise bad_input("BAD_SETTING", f"--key-type must be one of {', '.join(KEYS)}.")
    out = Path(args.out).expanduser() if args.out else (env.path("CERTGEN_OUT") or Path.cwd())
    cfg = {
        "mode": mode,
        "cn": cn,
        "sans": sans,
        "days": days,
        "key_type": key_type,
        "org": env.get("CERTGEN_ORG"),
        "unit": env.get("CERTGEN_UNIT"),
        "country": env.get("CERTGEN_COUNTRY"),
        "out": out,
        "name": args.name or env.get("CERTGEN_NAME") or safe_name(cn),
        "ca_cert": args.ca_cert or env.get("CERTGEN_CA_CERT"),
        "ca_key": args.ca_key or env.get("CERTGEN_CA_KEY"),
        "pfx": args.pfx or env.boolean("CERTGEN_PFX", False),
        "force": args.force,
    }
    if cfg["country"] and not re.fullmatch(r"[A-Za-z]{2}", cfg["country"]):
        raise bad_input("BAD_SETTING", "CERTGEN_COUNTRY must be a two-letter code such as VN.")
    c = _crypto()
    made = build(cfg, env, c)
    files = write_outputs(made, cfg, env, report, c)
    info = describe(made, c)
    report.result.update({"mode": mode, "key_type": key_type, "files": files, **info})
    report.say(f"{mode}: {info['subject']}")
    if info.get("sans"):
        report.say(f"  names:   {', '.join(info['sans'])}")
    if "not_after" in info:
        report.say(f"  issuer:  {info['issuer']}")
        report.say(f"  until:   {info['not_after'][:10]} ({days} days)")
        report.say(f"  sha256:  {info['sha256']}")
    for kind, path in files.items():
        report.say(f"  {kind:<15}{path}")
    if mode == "selfsigned" and days > 397:
        report.warn("browsers refuse server certificates valid for more than 397 days")
    if mode == "csr":
        report.say("send the .csr to your CA; keep the .key on this machine")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--mode", help=f"{', '.join(MODES)} (CERTGEN_MODE, default selfsigned)")
    parser.add_argument("--cn", help="common name (CERTGEN_CN)")
    parser.add_argument("--san", help="DNS names and IPs, comma-separated (CERTGEN_SANS)")
    parser.add_argument("--days", type=int, help="validity (CERTGEN_DAYS; 365, or 3650 for a CA)")
    parser.add_argument("--key-type", help=f"{', '.join(KEYS)} (CERTGEN_KEY, default rsa2048)")
    parser.add_argument("--out", help="output folder (CERTGEN_OUT, default here)")
    parser.add_argument("--name", help="file name stem (CERTGEN_NAME, default from the CN)")
    parser.add_argument("--ca-cert", help="--mode signed: the CA certificate (CERTGEN_CA_CERT)")
    parser.add_argument("--ca-key", help="--mode signed: the CA key (CERTGEN_CA_KEY)")
    parser.add_argument("--pfx", action="store_true", help="also write a .pfx (CERTGEN_PFX)")
    parser.add_argument("--force", action="store_true", help="replace existing files")


def check_offline(report: Report) -> None:
    c = _crypto()
    cfg = {
        "mode": "selfsigned",
        "cn": "self-test",
        "sans": ["self-test"],
        "days": 1,
        "key_type": "ec256",
        "org": None,
        "unit": None,
        "country": None,
    }
    made = build(cfg, Env({}), c)
    report.say(f"self-signed certificate: {describe(made, c)['subject']}")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Certificate generator: self-signed certificates, CSRs, a local CA and certs it signs.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
