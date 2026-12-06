"""Python check.

Finds every Python on PATH (and the Windows ``py`` launcher's list), with its version,
OpenSSL, pip and certifi. Shows the pip and uv settings that decide where packages come from
and which certificates are trusted (``PIP_INDEX_URL``, ``PIP_CERT``, ``REQUESTS_CA_BUNDLE``,
``SSL_CERT_FILE``, ``UV_INDEX_URL``, pip.conf files), with passwords in index URLs hidden.
With ``--ca`` it says whether each Python's certifi bundle (and pip's own copy) contains your
corporate CA, and with ``--url`` it tries a real TLS handshake with each bundle.

Run it with::

    uv run pythoncheck.py
    uv run pythoncheck.py --ca corp-root.pem --url https://pypi.org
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
import shutil  # noqa: E402
import socket  # noqa: E402
import ssl  # noqa: E402
import subprocess  # noqa: E402
import urllib.request  # noqa: E402

EXAMPLES = (
    ("uv run pythoncheck.py", "Pythons, pip settings and certificate settings"),
    ("uv run pythoncheck.py --ca corp-root.pem", "does each certifi bundle hold our CA?"),
    ("uv run pythoncheck.py --url https://nexus.corp/simple", "try a TLS handshake per bundle"),
)
ERRORS = (
    ("BAD_INPUT", 2, "The --ca file has no PEM certificate, or --url is not https.",
     "Give a PEM file and an https:// address."),
    ("CA_MISSING", 1, "Some bundle does not contain the --ca certificate.",
     "Set PIP_CERT / REQUESTS_CA_BUNDLE to a bundle with it, or use truststore."),
)  # fmt: skip
SETTINGS = (
    "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_TRUSTED_HOST", "PIP_CERT", "PIP_CONFIG_FILE",
    "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE", "UV_INDEX_URL",
    "UV_DEFAULT_INDEX", "UV_EXTRA_INDEX_URL", "UV_NATIVE_TLS", "UV_SYSTEM_CERTS",
    "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "PYTHONPATH", "VIRTUAL_ENV", "CONDA_PREFIX",
)  # fmt: skip
PROBE = r"""
import json, ssl, sys, importlib.util as u, os
out = {"version": sys.version.split()[0], "executable": sys.executable,
       "openssl": ssl.OPENSSL_VERSION, "pip": None, "certifi": None, "pip_certifi": None,
       "truststore": u.find_spec("truststore") is not None,
       "default_cafile": ssl.get_default_verify_paths().cafile}
try:
    import certifi; out["certifi"] = certifi.where()
except Exception: pass
spec = u.find_spec("pip")
if spec and spec.origin:
    base = os.path.dirname(spec.origin)
    out["pip"] = base
    vendored = os.path.join(base, "_vendor", "certifi", "cacert.pem")
    out["pip_certifi"] = vendored if os.path.isfile(vendored) else None
print(json.dumps(out))
"""
NAME = re.compile(r"^python(3(\.\d+)?)?(\.exe)?$|^py\.exe$", re.IGNORECASE)


@dataclass
class Python:
    path: str
    version: str = ""
    executable: str = ""
    openssl: str = ""
    pip: str | None = None
    certifi: str | None = None
    pip_certifi: str | None = None
    truststore: bool = False
    default_cafile: str | None = None
    problem: str = ""


def pem_blocks(text: str) -> list[str]:
    return re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", text, re.DOTALL)


def fingerprints(path: Path) -> set[str]:
    try:
        text = path.read_text(encoding="ascii", errors="replace")
    except OSError:
        return set()
    found = set()
    for block in pem_blocks(text):
        with contextlib.suppress(ValueError):
            found.add(hashlib.sha256(ssl.PEM_cert_to_DER_cert(block)).hexdigest())
    return found


def interpreters(path: str) -> list[Path]:
    seen: set[str] = set()
    found: list[Path] = []
    for folder in [p for p in path.split(os.pathsep) if p]:
        with contextlib.suppress(OSError):
            for entry in sorted(Path(folder).expanduser().iterdir()):
                if not NAME.match(entry.name) or not entry.is_file():
                    continue
                key = os.path.normcase(str(entry.resolve()))
                if key not in seen and (os.name == "nt" or os.access(entry, os.X_OK)):
                    seen.add(key)
                    found.append(entry)
    return found


def launcher_list(path: str, timeout: float) -> list[Path]:
    """Pythons the Windows ``py`` launcher knows about (``py -0p``)."""
    launcher = shutil.which("py", path=path) if os.name == "nt" else None
    if not launcher:
        return []
    try:
        done = subprocess.run([launcher, "-0p"], capture_output=True, text=True, timeout=timeout,
                              stdin=subprocess.DEVNULL)  # fmt: skip
    except (OSError, subprocess.TimeoutExpired):
        return []
    return [Path(m) for m in re.findall(r"(\S:\\.+?python\.exe)\s*$", done.stdout, re.MULTILINE)]


def probe(python: Path, timeout: float) -> Python:
    found = Python(str(python))
    try:
        done = subprocess.run([str(python), "-I", "-c", PROBE], capture_output=True, text=True,
                              timeout=timeout, stdin=subprocess.DEVNULL)  # fmt: skip
        data = json.loads(done.stdout.strip().splitlines()[-1])
    except subprocess.TimeoutExpired:
        found.problem = f"no answer in {timeout:g}s"
        return found
    except (OSError, ValueError, IndexError):
        found.problem = "could not run it (not a Python 3, or broken)"
        return found
    for key, value in data.items():
        if hasattr(found, key):
            setattr(found, key, value)
    return found


def config_files(environ: Mapping[str, str]) -> list[Path]:
    home = Path(environ.get("HOME") or environ.get("USERPROFILE") or Path.home())
    names = [
        home / ".pip" / "pip.conf",
        home / ".config" / "pip" / "pip.conf",
        Path("/etc/pip.conf"),
        home / ".config" / "uv" / "uv.toml",
        Path("/etc/uv/uv.toml"),
    ]
    if environ.get("APPDATA"):
        names += [
            Path(environ["APPDATA"]) / "pip" / "pip.ini",
            Path(environ["APPDATA"]) / "uv" / "uv.toml",
        ]
    if environ.get("PIP_CONFIG_FILE"):
        names.insert(0, Path(environ["PIP_CONFIG_FILE"]))
    return [p for p in names if p.is_file()]  # fmt: skip


def settings(environ: Mapping[str, str], report: Report) -> dict[str, str]:
    found: dict[str, str] = {}
    for key in SETTINGS:
        value = environ.get(key) or environ.get(key.lower()) or ""
        if value:
            for secret in embedded_secrets(value):
                report.add_secret(secret)
            found[key] = value
    return found


def config_lines(path: Path, report: Report) -> list[str]:
    keep = re.compile(r"^\s*(index|extra-index|index-url|extra-index-url|trusted-host|cert|"
                      r"client-cert|url|native-tls|system-certs|default-index)", re.I)  # fmt: skip
    lines = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if keep.match(line):
            for secret in embedded_secrets(line):
                report.add_secret(secret)
            lines.append(line.strip())
    return lines


def proxy_for(host: str, environ: Mapping[str, str]) -> str | None:
    proxy = environ.get("HTTPS_PROXY") or environ.get("https_proxy") or ""
    no_proxy = environ.get("NO_PROXY") or environ.get("no_proxy") or ""
    if not proxy or urllib.request.proxy_bypass_environment(host, {"no": no_proxy}):
        return None
    return proxy


def open_tunnel(proxy: str, host: str, port: int, timeout: float) -> socket.socket:
    """A TCP connection to host:port through an HTTP proxy (CONNECT)."""
    parts = urlsplit(proxy if "://" in proxy else f"http://{proxy}")
    raw = socket.create_connection((parts.hostname, parts.port or 80), timeout)
    request = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
    if parts.username:
        pair = f"{unquote(parts.username)}:{unquote(parts.password or '')}".encode()
        request += f"Proxy-Authorization: Basic {base64.b64encode(pair).decode()}\r\n"
    raw.sendall((request + "\r\n").encode("latin-1"))
    answer = b""
    while b"\r\n\r\n" not in answer and len(answer) < 65536:
        chunk = raw.recv(4096)
        if not chunk:
            break
        answer += chunk
    status = answer.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    if " 200" not in status:
        raw.close()
        raise ConnectionRefusedError(f"proxy said {status[:60] or 'nothing'}")
    return raw


def handshake(url: str, cafile: str | None, timeout: float, proxy: str | None = None) -> str:
    """'ok' or why the TLS handshake failed with this bundle (None = the system store)."""
    parts = urlsplit(url)
    host, port = parts.hostname or "", parts.port or 443
    context = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    try:
        raw = open_tunnel(proxy, host, port, timeout) if proxy else socket.create_connection(
            (host, port), timeout)  # fmt: skip
        with raw, context.wrap_socket(raw, server_hostname=host):
            return "ok"
    except ssl.SSLCertVerificationError as exc:
        return f"not trusted ({exc.verify_message})"
    except (OSError, ssl.SSLError) as exc:
        return f"could not connect ({type(exc).__name__})"


def bundles(pythons: list[Python], environ: Mapping[str, str]) -> dict[str, str]:
    """Label -> CA bundle file, for every bundle these Pythons or settings would use."""
    found: dict[str, str] = {}
    for key in ("PIP_CERT", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"):
        if environ.get(key):
            found[key] = environ[key]
    for python in pythons:
        if python.certifi:
            found.setdefault(f"certifi of {python.path}", python.certifi)
        if python.pip_certifi:
            found.setdefault(f"pip's certifi of {python.path}", python.pip_certifi)
    unique: dict[str, str] = {}
    for label, path in found.items():
        if path not in unique.values():
            unique[label] = path
    return unique


def work(ctx: Ctx) -> None:
    args, env, report = ctx.args, ctx.env, ctx.report
    environ = ctx.environ
    timeout = env.seconds("PYTHONCHECK_TIMEOUT", 10.0)
    path_var = next((k for k in environ if k.upper() == "PATH"), "PATH")
    path = environ.get(path_var, "")
    ca_file = args.ca or env.text("PYTHONCHECK_CA")
    url = args.url or env.text("PYTHONCHECK_URL")
    ca_prints = fingerprints(Path(ca_file).expanduser()) if ca_file else set()
    if ca_file and not ca_prints:
        raise bad_input("BAD_INPUT", f"{Path(ca_file).name} has no PEM certificate.",
                        "Export the CA as Base-64 (PEM).")  # fmt: skip
    if url and urlsplit(url).scheme != "https":
        raise bad_input("BAD_INPUT", "--url must start with https://.")
    candidates = interpreters(path)
    keys = {os.path.normcase(str(p.resolve())) for p in candidates}
    candidates += [p for p in launcher_list(path, timeout)
                   if os.path.normcase(str(p.resolve())) not in keys]  # fmt: skip
    pythons = [probe(p, timeout) for p in candidates]
    for python in pythons:
        if python.problem:
            report.say(f"{python.path}: {python.problem}")
            continue
        report.say(f"{python.version:<9} {python.path}  ({python.openssl}; "
                   f"pip {'yes' if python.pip else 'no'}, certifi "
                   f"{'yes' if python.certifi else 'no'})")  # fmt: skip
    found_settings = settings(environ, report)
    report.say("Settings:" if found_settings else "No pip, uv or certificate settings are set.")
    for key, value in found_settings.items():
        report.say(f"  {key}={value}")
    files = {str(p): config_lines(p, report) for p in config_files(environ)}
    for name, lines in files.items():
        report.say(f"  {name}: {'; '.join(lines) or '(nothing about indexes or certs)'}")
    for key in ("PIP_CERT", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"):
        if environ.get(key) and not Path(environ[key]).expanduser().is_file():
            report.warn(f"{key} points to a file that does not exist.")
    proxy = proxy_for(urlsplit(url).hostname or "", environ) if url else None
    checks = check_bundles(bundles(pythons, environ), ca_prints, url, timeout, proxy, report)
    report.result.update({"pythons": [vars(p) for p in pythons], "settings": found_settings,
                          "config_files": files, "bundles": checks})  # fmt: skip
    missing = [c["label"] for c in checks if c.get("has_ca") is False]
    if missing:
        raise UtilError("CA_MISSING", EXIT_FAILED, f"{len(missing)} bundles lack your CA.",
                        "Set PIP_CERT and REQUESTS_CA_BUNDLE to a bundle that has it, or "
                        "install truststore (pip install truststore).")  # fmt: skip


def check_bundles(found: dict[str, str], ca_prints: set[str], url: str, timeout: float,
                  proxy: str | None, report: Report) -> list[dict[str, Any]]:  # fmt: skip
    checks: list[dict[str, Any]] = []
    if url:
        if proxy:
            report.say(f"Handshakes go through the proxy {proxy}.")
        system = handshake(url, None, timeout, proxy)
        report.say(f"TLS to {urlsplit(url).hostname} with the system store: {system}")
        checks.append({"label": "system store", "path": None, "handshake": system})
    for label, bundle in found.items():
        check: dict[str, Any] = {"label": label, "path": bundle}
        if ca_prints:
            check["has_ca"] = ca_prints <= fingerprints(Path(bundle))
        if url:
            check["handshake"] = handshake(url, bundle, timeout, proxy)
        if ca_prints or url:
            parts = []
            if ca_prints:
                parts.append("has your CA" if check["has_ca"] else "LACKS your CA")
            if url:
                parts.append(f"TLS {check['handshake']}")
            report.say(f"{label}: {', '.join(parts)}")
        checks.append(check)
    return checks


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--ca", help="corporate CA (PEM) to look for in each bundle")
    parser.add_argument("--url", help="https:// address to try a TLS handshake against")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Python check: Pythons, pip and certificate settings, and whether certifi trusts your CA.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
