"""Java check.

Finds the JDKs and JREs on this machine (JAVA_HOME, the ``java`` on PATH and the usual install
folders on Linux, macOS and Windows), reads each one's version and vendor from its ``release``
file, and checks that JAVA_HOME and PATH agree. Then it reads the truststore of the JDK that
runs (or ``--truststore``) with that JDK's ``keytool`` and lists how many CAs it holds, which
are expired or about to expire, and whether a CA you name (``--find``) is in it.

Run it with::

    uv run javacheck.py
    uv run javacheck.py --find "Corp Root CA"
    uv run javacheck.py --truststore /opt/app/truststore.jks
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
import datetime as dt  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import warnings  # noqa: E402

DEFAULT_STOREPASS = "changeit"  # Java's published default for cacerts, not a secret
EXAMPLES = (
    ("uv run javacheck.py", "JDKs found, JAVA_HOME vs PATH, truststore summary"),
    ('uv run javacheck.py --find "Corp Root"', "is our CA in the truststore?"),
    ("uv run javacheck.py --truststore app.jks", "check another truststore"),
    ("uv run javacheck.py --list", "every CA in the truststore with its expiry"),
)
ERRORS = (
    ("NO_JAVA", 1, "No JDK or JRE was found.", "Install one or set JAVA_HOME."),
    ("NO_KEYTOOL", 1, "No keytool to read the truststore.", "Use a JDK, or set JAVA_HOME to one."),
    ("BAD_STORE", 2, "The truststore is missing or the password is wrong.",
     "Check JAVACHECK_TRUSTSTORE and JAVACHECK_STOREPASS."),
    ("NOT_TRUSTED", 1, "The CA named by --find is not in the truststore.",
     "Import it with keytool -importcert."),
)  # fmt: skip
SEARCH = {
    "posix": [
        "/usr/lib/jvm",
        "/usr/java",
        "/opt/java",
        "/opt",
        "/usr/local/java",
        "/Library/Java/JavaVirtualMachines",
        "~/.sdkman/candidates/java",
        "~/.jdks",
    ],
    "nt": [
        "C:/Program Files/Java",
        "C:/Program Files/Eclipse Adoptium",
        "C:/Program Files/Microsoft",
        "C:/Program Files/Zulu",
        "C:/Program Files/Amazon Corretto",
        "C:/Program Files/BellSoft",
        "~/.jdks",
    ],
}


@dataclass
class Jdk:
    home: str
    version: str = ""
    vendor: str = ""
    source: list[str] = field(default_factory=list)
    has_keytool: bool = False


@dataclass
class Ca:
    alias: str
    subject: str
    expires: str
    days_left: int


def exe(name: str) -> str:
    return f"{name}.exe" if os.name == "nt" else name


def read_release(home: Path) -> dict[str, str]:
    try:
        text = (home / "release").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    pairs = re.findall(r'^([A-Z_]+)="?([^"\n]*)"?$', text, re.MULTILINE)
    return dict(pairs)


def home_of(java: Path) -> Path:
    """bin/java -> the JDK folder (links followed, so /usr/bin/java finds the real JDK)."""
    return java.resolve().parent.parent


def is_jdk(home: Path) -> bool:
    return (home / "bin" / exe("java")).is_file()


def search_dirs(env: Env) -> list[Path]:
    raw = SEARCH["nt" if os.name == "nt" else "posix"] + env.items("JAVACHECK_DIRS")
    return [Path(p).expanduser() for p in raw]


def find_jdks(env: Env, java_home: str, on_path: str | None) -> list[Jdk]:
    found: dict[str, Jdk] = {}

    def add(home: Path, source: str) -> None:
        for candidate in (home, home / "Contents" / "Home"):  # macOS bundle layout
            if is_jdk(candidate):
                key = os.path.normcase(str(candidate.resolve()))
                jdk = found.setdefault(key, Jdk(str(candidate.resolve())))
                if source not in jdk.source:
                    jdk.source.append(source)
                return

    if java_home:
        add(Path(java_home).expanduser(), "JAVA_HOME")
    if on_path:
        add(home_of(Path(on_path)), "PATH")
    for folder in search_dirs(env):
        with contextlib.suppress(OSError):
            for child in sorted(folder.iterdir()) if folder.is_dir() else []:
                if child.is_dir() and not child.is_symlink():
                    add(child, "installed")
    for jdk in found.values():
        release = read_release(Path(jdk.home))
        jdk.version = release.get("JAVA_VERSION", "")
        jdk.vendor = release.get("IMPLEMENTOR", "")
        jdk.has_keytool = (Path(jdk.home) / "bin" / exe("keytool")).is_file()
    return list(found.values())


def default_store(home: Path) -> Path:
    for candidate in (home / "lib" / "security" / "cacerts",
                      home / "jre" / "lib" / "security" / "cacerts"):  # fmt: skip
        if candidate.is_file():
            return candidate
    return home / "lib" / "security" / "cacerts"


def keytool_list(keytool: Path, store: Path, password: str, timeout: float) -> str:
    """``keytool -list -rfc``: every alias with its certificate as PEM."""
    try:
        done = subprocess.run(
            [str(keytool), "-list", "-rfc", "-keystore", str(store), "-storepass:env", "KIT_PASS"],
            capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL,
            env={**os.environ, "KIT_PASS": password}, encoding="utf-8", errors="replace",
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise UtilError("NO_KEYTOOL", EXIT_FAILED, f"keytool did not run: {type(exc).__name__}.",
                        "Use a JDK, or set JAVA_HOME to one.") from None  # fmt: skip
    if done.returncode != 0:
        first = (done.stdout + done.stderr).strip().splitlines()
        raise UtilError("BAD_STORE", EXIT_INPUT, f"keytool could not read {store.name}: "
                        f"{first[-1][:200] if first else 'no detail'}",
                        "Check JAVACHECK_TRUSTSTORE and JAVACHECK_STOREPASS.")  # fmt: skip
    return done.stdout


def parse_listing(text: str, now: dt.datetime) -> list[Ca]:
    x509 = need("cryptography.x509")
    found: list[Ca] = []
    pattern = r"Alias name: (.+?)\s*$.*?(-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----)"
    for alias, block in re.findall(pattern, text, re.MULTILINE | re.DOTALL):
        try:
            with warnings.catch_warnings():  # old CAs with odd serials still count as present
                warnings.simplefilter("ignore")
                cert = x509.load_pem_x509_certificate(block.encode("ascii"))
        except ValueError:
            continue
        expires = cert.not_valid_after_utc
        found.append(Ca(alias, cert.subject.rfc4514_string(), expires.date().isoformat(),
                        (expires - now).days))  # fmt: skip
    return found


def report_jdks(jdks: list[Jdk], java_home: str, on_path: str | None, report: Report) -> None:
    for jdk in jdks:
        where = ", ".join(jdk.source)
        report.say(f"{jdk.version or '?':<12} {jdk.vendor or '':<24} {jdk.home}  [{where}]")
    if java_home and not is_jdk(Path(java_home).expanduser()):
        report.warn(f"JAVA_HOME ({java_home}) has no bin/{exe('java')}.")
    if not java_home:
        report.warn("JAVA_HOME is not set; tools like Maven and Spark may pick another Java.")
    if java_home and on_path and is_jdk(Path(java_home).expanduser()):
        home = os.path.normcase(str(Path(java_home).expanduser().resolve()))
        if home != os.path.normcase(str(home_of(Path(on_path)))):
            report.warn(f"The java on PATH ({on_path}) is not the one in JAVA_HOME.")


def work(ctx: Ctx) -> None:
    args, env, report = ctx.args, ctx.env, ctx.report
    java_home = ctx.environ.get("JAVA_HOME", "").strip()
    path_var = next((k for k in ctx.environ if k.upper() == "PATH"), "PATH")
    on_path = shutil.which("java", path=ctx.environ.get(path_var, ""))
    jdks = find_jdks(env, java_home, on_path)
    if not jdks:
        raise UtilError("NO_JAVA", EXIT_FAILED, "No JDK or JRE was found.",
                        "Install one, or set JAVA_HOME (or JAVACHECK_DIRS).")  # fmt: skip
    report_jdks(jdks, java_home, on_path, report)
    running = next((j for j in jdks if "PATH" in j.source), None) or next(
        (j for j in jdks if "JAVA_HOME" in j.source), jdks[0])  # fmt: skip
    tool_jdk = running if running.has_keytool else next((j for j in jdks if j.has_keytool), None)
    store = Path(args.truststore or env.text("JAVACHECK_TRUSTSTORE")
                 or default_store(Path(running.home))).expanduser()  # fmt: skip
    report.result.update({"java_home": java_home, "on_path": on_path,
                          "jdks": [vars(j) for j in jdks], "truststore": str(store)})  # fmt: skip
    if tool_jdk is None:
        raise UtilError("NO_KEYTOOL", EXIT_FAILED, "No keytool to read the truststore.",
                        "Use a JDK, or set JAVA_HOME to one.")  # fmt: skip
    if not store.is_file():
        raise bad_input("BAD_STORE", f"No truststore at {store}.", "Set JAVACHECK_TRUSTSTORE.")
    password = env.secret("JAVACHECK_STOREPASS") or DEFAULT_STOREPASS
    keytool = Path(tool_jdk.home) / "bin" / exe("keytool")
    cas = parse_listing(keytool_list(keytool, store, password, 60.0), dt.datetime.now(dt.UTC))
    days = env.integer("JAVACHECK_DAYS", 30, low=0)
    expired = [c for c in cas if c.days_left < 0]
    soon = [c for c in cas if 0 <= c.days_left <= days]
    report.say(f"Truststore {store}: {len(cas)} certificates, {len(expired)} expired, "
               f"{len(soon)} expire within {days} days.")  # fmt: skip
    for ca in sorted(cas, key=lambda c: c.days_left) if args.list else expired + soon:
        report.say(f"  {ca.expires}  {ca.alias}: {ca.subject}")
    for ca in expired:
        report.warn(f"Expired CA in the truststore: {ca.alias} ({ca.expires}).")
    report.result.update({
        "certificates": len(cas),
        "expired": [vars(c) for c in expired],
        "expiring": [vars(c) for c in soon],
    })  # fmt: skip
    if args.list:
        report.result["cas"] = [vars(c) for c in cas]
    if args.find:
        needle = args.find.lower()
        matches = [c for c in cas if needle in c.subject.lower() or needle in c.alias.lower()]
        report.result["found"] = [vars(c) for c in matches]
        if not matches:
            raise UtilError("NOT_TRUSTED", EXIT_FAILED, f"No CA matching {args.find!r} in "
                            f"{store.name}.", "Import it with keytool -importcert.")  # fmt: skip
        report.say(f"Found {len(matches)} matching {args.find!r}:")
        for ca in matches:
            report.say(f"  {ca.alias}: {ca.subject} (expires {ca.expires})")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--truststore", help="truststore file (JAVACHECK_TRUSTSTORE)")
    parser.add_argument("--find", help="text in a CA's name or alias that must be present")
    parser.add_argument("--list", action="store_true", help="list every CA in the truststore")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Java check: JDKs, JAVA_HOME vs PATH, and the truststore's CAs.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
