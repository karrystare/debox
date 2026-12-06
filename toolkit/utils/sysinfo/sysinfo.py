"""System facts.

One screen of facts about this machine for a ticket or a hand-over: the operating system,
CPU, memory, disks, uptime, time zone and clock, network addresses, the Python and Java
installations (with JAVA_HOME), ODBC drivers, Oracle Instant Client, proxy settings (with any
password hidden) and the CA bundle that HTTPS clients will use. It reads only; nothing is
changed or sent anywhere.

Run it with::

    uv run sysinfo.py
    uv run sysinfo.py --json > facts.json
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

import glob  # noqa: E402
import platform  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import ssl  # noqa: E402
import subprocess  # noqa: E402
from datetime import UTC, datetime  # noqa: E402

PROXY_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
CA_KEYS = (
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "UV_SYSTEM_CERTS",
)
ORACLE_LIBS = ("oci.dll", "libclntsh.so*", "libclntsh.dylib*")

EXAMPLES = (
    ("uv run sysinfo.py", "everything, for a person"),
    ("uv run sysinfo.py --json > facts.json", "everything, for a ticket or a diff"),
)

ERRORS: tuple = ()


def _gb(value: float) -> float:
    return round(value / 1024**3, 1)


def _run_first_line(cmd: list[str]) -> str | None:
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)  # noqa: S603
    except (OSError, subprocess.SubprocessError):
        return None
    text = (done.stderr or "") + (done.stdout or "")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    lines = [ln for ln in lines if not ln.startswith(("Picked up ", "NOTE: Picked up"))]
    return lines[0] if lines else None


def java_facts(environ: Mapping[str, str]) -> dict[str, Any]:
    exe = shutil.which("java")
    home = environ.get("JAVA_HOME") or None
    facts: dict[str, Any] = {"java_home": home, "on_path": exe}
    facts["version"] = _run_first_line([exe, "-version"]) if exe else None
    if home and not Path(home, "bin", "java.exe" if os.name == "nt" else "java").exists():
        facts["problem"] = "JAVA_HOME has no bin/java"
    return facts


def odbc_drivers() -> list[str]:
    if os.name == "nt":
        with contextlib.suppress(OSError):
            import winreg  # noqa: PLC0415

            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\ODBC\ODBCINST.INI\ODBC Drivers"
            )
            names, index = [], 0
            while True:
                try:
                    names.append(winreg.EnumValue(key, index)[0])
                except OSError:
                    return sorted(names)
                index += 1
        return []
    found: list[str] = []
    for path in (
        "/etc/odbcinst.ini",
        "/usr/local/etc/odbcinst.ini",
        "/opt/homebrew/etc/odbcinst.ini",
    ):
        with contextlib.suppress(OSError):
            found += re.findall(
                r"^\[([^\]]+)\]", Path(path).read_text(encoding="utf-8", errors="replace"), re.M
            )
    return sorted({f for f in found if f.lower() != "odbc drivers"})


def oracle_client(environ: Mapping[str, str]) -> dict[str, Any]:
    folders = []
    for key in ("PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"):
        folders += [p for p in (environ.get(key) or "").split(os.pathsep) if p]
    if environ.get("ORACLE_HOME"):
        folders += [environ["ORACLE_HOME"], os.path.join(environ["ORACLE_HOME"], "lib")]
    folders += glob.glob("/usr/lib/oracle/*/client64/lib") + glob.glob("/opt/oracle/instantclient*")
    hits = []
    for folder in dict.fromkeys(folders):
        for pattern in ORACLE_LIBS:
            hits += glob.glob(os.path.join(folder, pattern))
    return {
        "libraries": sorted(dict.fromkeys(hits))[:10],
        "oracle_home": environ.get("ORACLE_HOME") or None,
        "tns_admin": environ.get("TNS_ADMIN") or None,
    }


def proxy_facts(environ: Mapping[str, str], report: Report) -> dict[str, str]:
    facts = {}
    for key in PROXY_KEYS:
        value = environ.get(key) or environ.get(key.lower())
        if value:
            for secret in embedded_secrets(value):
                report.add_secret(secret)
            facts[key] = value
    return facts


def network() -> dict[str, Any]:
    psutil = need("psutil")
    addresses = {}
    for name, addrs in psutil.net_if_addrs().items():
        ips = [
            a.address
            for a in addrs
            if a.family in (socket.AF_INET, socket.AF_INET6)
            and not a.address.startswith(("127.", "::1", "fe80"))
        ]
        if ips:
            addresses[name] = ips
    fqdn = socket.getfqdn()
    return {"hostname": socket.gethostname(), "fqdn": fqdn, "addresses": addresses}


def collect(environ: Mapping[str, str], report: Report, extra_paths: list[str]) -> dict[str, Any]:
    psutil = need("psutil")
    memory = psutil.virtual_memory()
    swap = psutil.swap_memory()
    disks = []
    seen = set()
    parts = [p.mountpoint for p in psutil.disk_partitions(all=False)] + extra_paths
    for mount in parts:
        if mount in seen:
            continue
        seen.add(mount)
        try:
            usage = psutil.disk_usage(mount)
        except (OSError, PermissionError):
            continue
        if usage.total < 1024**3 and mount not in extra_paths:
            continue  # tiny pseudo or package mounts (snap, squashfs) are noise
        disks.append(
            {
                "path": mount,
                "total_gb": _gb(usage.total),
                "free_gb": _gb(usage.free),
                "used_pct": usage.percent,
            }
        )
    boot = psutil.boot_time()
    now = datetime.now().astimezone()
    verify = ssl.get_default_verify_paths()
    freq = None
    with contextlib.suppress(Exception):
        freq = round(psutil.cpu_freq().max or psutil.cpu_freq().current)
    return {
        "os": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "pretty": _pretty_os(),
            "machine": platform.machine(),
        },
        "cpu": {
            "model": platform.processor() or _cpu_model(),
            "cores": psutil.cpu_count(logical=False),
            "threads": psutil.cpu_count(logical=True),
            "max_mhz": freq,
            "load_pct": psutil.cpu_percent(interval=0.3),
        },
        "memory": {
            "total_gb": _gb(memory.total),
            "available_gb": _gb(memory.available),
            "used_pct": memory.percent,
            "swap_gb": _gb(swap.total),
        },
        "disks": disks,
        "uptime_s": int(time.time() - boot),
        "booted": datetime.fromtimestamp(boot, UTC).astimezone().isoformat(timespec="seconds"),
        "timezone": {
            "name": now.tzname(),
            "utc_offset": now.strftime("%z"),
            "now": now.isoformat(timespec="seconds"),
        },
        "network": network(),
        "user": {"name": _user(), "admin": _is_admin()},
        "python": {"version": platform.python_version(), "executable": sys.executable},
        "java": java_facts(environ),
        "odbc_drivers": odbc_drivers(),
        "oracle_client": oracle_client(environ),
        "proxy": proxy_facts(environ, report),
        "ca_bundle": {
            **{k: environ[k] for k in CA_KEYS if environ.get(k)},
            "openssl": ssl.OPENSSL_VERSION,
            "default_file": verify.cafile,
            "default_dir": verify.capath,
        },
    }


def _pretty_os() -> str:
    with contextlib.suppress(OSError, AttributeError):
        return platform.freedesktop_os_release().get("PRETTY_NAME", "")
    if os.name == "nt":
        return f"Windows {platform.win32_ver()[0]} {platform.win32_edition() or ''}".strip()
    return platform.platform()


def _cpu_model() -> str:
    with contextlib.suppress(OSError):
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    return platform.machine()


def _user() -> str:
    with contextlib.suppress(Exception):
        import getpass  # noqa: PLC0415

        return getpass.getuser()
    return "?"


def _is_admin() -> bool:
    if os.name == "nt":
        with contextlib.suppress(Exception):
            import ctypes  # noqa: PLC0415

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return False
    return os.geteuid() == 0


def _uptime(seconds: int) -> str:
    days, rest = divmod(seconds, 86400)
    return f"{days}d {rest // 3600}h {rest % 3600 // 60}m"


def work(ctx: Ctx) -> None:
    env, report = ctx.env, ctx.report
    facts = collect(ctx.environ, report, env.items("SYSINFO_PATHS"))
    report.result.update(facts)
    o, c, m, n = facts["os"], facts["cpu"], facts["memory"], facts["network"]
    admin = " (admin)" if facts["user"]["admin"] else ""
    report.say(f"host     {n['hostname']} ({n['fqdn']})  user {facts['user']['name']}{admin}")
    report.say(f"os       {o['pretty'] or o['system']} {o['release']} {o['machine']}")
    report.say(
        f"cpu      {c['model']}, {c['cores']} cores / {c['threads']} threads, load {c['load_pct']}%"
    )
    report.say(
        f"memory   {m['total_gb']} GB, {m['available_gb']} GB free ({m['used_pct']}% used), "
        f"swap {m['swap_gb']} GB"
    )
    for d in facts["disks"]:
        flag = "  <- almost full" if d["used_pct"] >= 90 else ""
        free = f"{d['free_gb']} of {d['total_gb']} GB free ({d['used_pct']}% used)"
        report.say(f"disk     {d['path']}: {free}{flag}")
        if d["used_pct"] >= 90:
            report.warn(f"{d['path']} is {d['used_pct']}% full")
    report.say(f"uptime   {_uptime(facts['uptime_s'])} (since {facts['booted']})")
    tz = facts["timezone"]
    report.say(f"time     {tz['now']} ({tz['name']}, UTC{tz['utc_offset']})")
    for name, ips in n["addresses"].items():
        report.say(f"network  {name}: {', '.join(ips)}")
    report.say(f"python   {facts['python']['version']} at {facts['python']['executable']}")
    j = facts["java"]
    report.say(f"java     {j['version'] or 'not on PATH'}; JAVA_HOME {j['java_home'] or 'not set'}")
    if j.get("problem"):
        report.warn(j["problem"])
    report.say(f"odbc     {', '.join(facts['odbc_drivers']) or 'no drivers registered'}")
    oc = facts["oracle_client"]
    report.say(
        f"oracle   {', '.join(oc['libraries'][:3]) or 'no Instant Client found'}"
        + (f"; TNS_ADMIN {oc['tns_admin']}" if oc["tns_admin"] else "")
    )
    proxy = facts["proxy"]
    shown = "; ".join(f"{k}={v if len(v) <= 120 else v[:117] + '...'}" for k, v in proxy.items())
    report.say("proxy    " + (shown or "none"))
    ca = facts["ca_bundle"]
    custom = [f"{k}={ca[k]}" for k in CA_KEYS if k in ca]
    report.say(
        f"tls      {ca['openssl']}; CA file {ca['default_file'] or '-'}"
        + (f"; {', '.join(custom)}" if custom else "")
    )


def check_offline(report: Report) -> None:
    psutil = need("psutil")
    report.say(f"psutil {psutil.__version__}: {psutil.cpu_count()} CPUs")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "System facts: OS, CPU, memory, disks, network, Java, ODBC, Oracle client, proxy and CA.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
