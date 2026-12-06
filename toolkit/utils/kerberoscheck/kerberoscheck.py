"""Kerberos check.

Walks through a Kerberos login the way a service would: finds the realm and its KDCs (from
krb5.conf, or DNS SRV records), checks that each KDC answers on TCP 88, lists what is in the
keytab, runs kinit with the keytab (or a password) into a private credential cache so your own
tickets are never touched, shows when the ticket expires, and asks for service tickets for the
SPNs you name (HTTP/web.corp, MSSQLSvc/db.corp:1433, hive/...). Errors such as "Clock skew too
great" or "Preauthentication failed" are turned into plain advice. Uses the system's kinit,
klist and kvno (MIT or Heimdal); on Windows, klist covers the logged-on user's tickets.

Run it with::

    uv run kerberoscheck.py
    uv run kerberoscheck.py --spn HTTP/app.corp.local --spn MSSQLSvc/db1.corp.local:1433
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

import shutil  # noqa: E402
import socket  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402

KDC_PORT = 88
KINIT_ERRORS = (
    (r"preauthentication failed|password incorrect|integrity check", "BAD_CREDENTIALS", 3,
     "The KDC refused the key or password.",
     "Check the password, or that the keytab's kvno matches the account (password changed?)."),
    (r"client.*not found|principal unknown", "PRINCIPAL_UNKNOWN", 3,
     "The KDC does not know this principal.", "Check the name and the realm's upper case."),
    (r"clock skew", "CLOCK_SKEW", 1, "This machine's clock is too far from the KDC's.",
     "Fix the time (ntpcheck.py shows by how much); Kerberos allows 5 minutes."),
    (r"cannot (contact|find|resolve).*kdc|unable to reach any kdc", "KDC_UNREACHABLE",
     1, "No KDC could be reached for the realm.", "Check krb5.conf, DNS SRV records and port 88."),
    (r"key table entry not found|no key table entry|keytab.*not found", "KEYTAB_MISMATCH", 2,
     "The keytab has no key for this principal.", "klist -k shows what the keytab holds."),
    (r"locked|revoked|disabled", "ACCOUNT_LOCKED", 3, "The account is locked or disabled.",
     "Ask the directory admin."),
)  # fmt: skip
_STAMP = r"(?:\d[\d/.\-]+[ T][\d:]+|[A-Z][a-z]{2}\s+\d{1,2}\s+[\d:]+\s+\d{4})"  # MIT | Heimdal
TICKET = re.compile(rf"^\s*(?P<start>{_STAMP})\s+(?P<end>{_STAMP})\s+(?P<service>\S+@\S+)")

EXAMPLES = (
    ("uv run kerberoscheck.py", "realm, KDCs, kinit from the .env keytab"),
    ("uv run kerberoscheck.py --spn HTTP/app.corp.local", "also get a service ticket"),
    ("uv run kerberoscheck.py --no-kinit", "only find and reach the KDCs"),
    ("uv run kerberoscheck.py --json", "as JSON"),
)

ERRORS = (
    ("MISSING_SETTING", 2, "No realm could be found.", "Set KERBEROSCHECK_REALM or the principal."),
    ("BAD_SETTING", 2, "A setting cannot be read.", "Check the keytab path and the KDC list."),
    ("NO_KDC", 1, "No KDC is known for the realm.", "Set KERBEROSCHECK_KDC or fix krb5.conf."),
    ("KDC_UNREACHABLE", 1, "No KDC answered on port 88.", "Check the firewall to the KDCs."),
    ("BAD_CREDENTIALS", 3, "The KDC refused the key or password.", "Check it, or the kvno."),
    ("PRINCIPAL_UNKNOWN", 3, "The KDC does not know this principal.", "Check name and realm."),
    ("CLOCK_SKEW", 1, "The clock is too far from the KDC's.", "Fix the time; see ntpcheck."),
    ("KEYTAB_MISMATCH", 2, "The keytab has no key for this principal.", "klist -k shows it."),
    ("ACCOUNT_LOCKED", 3, "The account is locked or disabled.", "Ask the directory admin."),
    ("KINIT_FAILED", 3, "kinit failed.", "Its message says why."),
    ("SPN_FAILED", 1, "A service ticket could not be obtained.", "Check the SPN is registered."),
)


def run_command(
    argv: list[str], extra_env: Mapping[str, str], stdin: str | None, timeout: float
) -> tuple[int, str] | None:
    """Run a Kerberos command; None when it is not installed."""
    if shutil.which(argv[0]) is None:
        return None
    try:
        done = subprocess.run(
            argv,
            input=stdin,
            capture_output=True,
            timeout=timeout,
            check=False,
            encoding="utf-8",
            errors="replace",
            env={**os.environ, **extra_env},
        )
    except subprocess.TimeoutExpired:
        return 124, f"{argv[0]} did not finish in {timeout:g} s"
    return done.returncode, (done.stdout + done.stderr).strip()


def krb5_conf_path(environ: Mapping[str, str]) -> Path | None:
    candidates = [environ.get("KRB5_CONFIG", "").split(os.pathsep)[0]]
    if os.name == "nt":
        program_data = environ.get("PROGRAMDATA", r"C:\ProgramData")
        candidates += [rf"{program_data}\MIT\Kerberos5\krb5.ini", r"C:\Windows\krb5.ini"]
    else:
        candidates += ["/etc/krb5.conf"]
    for item in candidates:
        if item and Path(item).is_file():
            return Path(item)
    return None


def parse_krb5_conf(text: str) -> tuple[str, dict[str, list[str]]]:
    """default_realm and the kdc entries per realm."""
    default, kdcs = "", {}
    section, realm = "", None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section, realm = line[1:-1].strip().lower(), None
            continue
        if section == "libdefaults":
            key, _, value = line.partition("=")
            if key.strip() == "default_realm":
                default = value.strip()
        elif section == "realms":
            if line.endswith("{"):
                realm = line[:-1].partition("=")[0].strip()
                kdcs.setdefault(realm, [])
            elif line.startswith("}"):
                realm = None
            elif realm:
                key, _, value = line.partition("=")
                if key.strip() == "kdc":
                    kdcs[realm].append(value.strip())
    return default, kdcs


def srv_kdcs(realm: str, timeout: float) -> list[str]:
    resolver = need("dns.resolver")
    try:
        answers = resolver.resolve(f"_kerberos._tcp.{realm}", "SRV", lifetime=timeout)
    except Exception:  # noqa: BLE001 - any DNS failure just means no SRV records
        return []
    ordered = sorted(answers, key=lambda r: (r.priority, -r.weight))
    return [f"{str(r.target).rstrip('.')}:{r.port}" for r in ordered]


def split_kdc(item: str) -> tuple[str, int]:
    host, _, port = item.rpartition(":") if item.count(":") == 1 else (item, "", "")
    host = host or item
    return host.strip("[]"), int(port) if port.isdigit() else KDC_PORT


def reach(host: str, port: int, timeout: float) -> dict[str, Any]:
    started = time.monotonic()
    try:
        socket.create_connection((host, port), timeout=timeout).close()
        ok, note = True, ""
    except OSError as exc:
        ok, note = False, (str(exc).splitlines() or [type(exc).__name__])[0][:120]
    ms = int((time.monotonic() - started) * 1000)
    return {"kdc": f"{host}:{port}", "reachable": ok, "ms": ms, "error": note or None}


def kinit_error(output: str) -> UtilError:
    first = (output.splitlines() or ["kinit failed"])[-1][:200]
    for pattern, code, exit_code, message, hint in KINIT_ERRORS:
        if re.search(pattern, output, re.IGNORECASE):
            return UtilError(code, exit_code, f"{message} ({first})", hint)
    return UtilError("KINIT_FAILED", EXIT_REFUSED, first, "Its message says why.")


def parse_tickets(output: str) -> list[dict[str, str]]:
    found = []
    for line in output.splitlines():
        match = TICKET.match(line)
        if match:
            found.append(match.groupdict())
    return found


def parse_keytab(output: str) -> list[dict[str, Any]]:
    """klist -k -t -e: kvno, principal and encryption type per entry."""
    entries = []
    for line in output.splitlines():
        match = re.match(r"^\s*(\d+)\s+(?:\S+\s+\S+\s+)?(\S+@\S+)(?:\s+\((\S+)\))?", line)
        if match:
            entries.append({"kvno": int(match.group(1)), "principal": match.group(2),
                            "enctype": match.group(3)})  # fmt: skip
    return entries


@dataclass
class Plan:
    realm: str
    principal: str
    keytab: Path | None
    password: str | None
    kdcs: list[str]
    spns: list[str]
    timeout: float


def plan(ctx: Ctx) -> Plan:
    env, args, report = ctx.env, ctx.args, ctx.report
    principal = env.text("KERBEROSCHECK_PRINCIPAL")
    conf = krb5_conf_path(ctx.environ)
    default, conf_kdcs = (
        parse_krb5_conf(conf.read_text(encoding="utf-8", errors="replace")) if conf else ("", {})
    )
    realm = env.text("KERBEROSCHECK_REALM") or principal.partition("@")[2] or default
    if not realm:
        raise bad_input("MISSING_SETTING", "No realm: set KERBEROSCHECK_REALM or the principal.")
    if principal and "@" not in principal:
        principal = f"{principal}@{realm}"
    keytab = env.path("KERBEROSCHECK_KEYTAB", must_exist=True)
    password = env.secret("KERBEROSCHECK_PASSWORD")
    report.add_secret(password)
    timeout = env.seconds("KERBEROSCHECK_TIMEOUT", 5.0)
    report.result.update({"realm": realm, "krb5_conf": str(conf) if conf else None})
    report.say(f"realm      {realm}" + (f" (krb5.conf: {conf})" if conf else " (no krb5.conf)"))
    kdcs = env.items("KERBEROSCHECK_KDC")
    source = "KERBEROSCHECK_KDC"
    if not kdcs:
        kdcs, source = conf_kdcs.get(realm, []), "krb5.conf"
    if not kdcs:
        kdcs, source = srv_kdcs(realm, timeout), "DNS SRV"
    report.result["kdc_source"] = source if kdcs else None
    spns = list(args.spn or []) or env.items("KERBEROSCHECK_SPNS")
    return Plan(realm, principal, keytab, password, kdcs, spns, timeout)


def check_kdcs(p: Plan, report: Report) -> None:
    if not p.kdcs:
        raise UtilError(
            "NO_KDC",
            EXIT_FAILED,
            f"No KDC found for {p.realm} (krb5.conf or _kerberos._tcp.{p.realm}).",
            "Set KERBEROSCHECK_KDC or fix krb5.conf.",
        )
    rows = [reach(*split_kdc(k), p.timeout) for k in p.kdcs]
    report.result["kdcs"] = rows
    for row in rows:
        state = f"{row['ms']} ms" if row["reachable"] else f"not reachable ({row['error']})"
        report.say(f"kdc        {row['kdc']:<32} {state}")
    if not any(r["reachable"] for r in rows):
        raise UtilError("KDC_UNREACHABLE", EXIT_FAILED, "No KDC answered on its port.",
                        "Check the firewall to the KDCs (TCP 88).")  # fmt: skip
    if not all(r["reachable"] for r in rows):
        report.warn("Some KDCs did not answer; logins fail over, but slowly.")


def login(p: Plan, cache: str, report: Report) -> bool:
    """kinit into ``cache``. False when it cannot run here."""
    extra = {"KRB5CCNAME": cache}
    if p.keytab:
        listing = run_command(["klist", "-k", "-t", "-e", str(p.keytab)], {}, None, p.timeout)
        if listing and listing[0] == 0:
            entries = parse_keytab(listing[1])
            report.result["keytab"] = entries
            names = sorted({e["principal"] for e in entries})
            report.say(f"keytab     {len(entries)} keys for {', '.join(names) or '(none)'}")
        argv, stdin = ["kinit", "-k", "-t", str(p.keytab), p.principal], None
    else:
        argv, stdin = ["kinit", p.principal], f"{p.password}\n"
    done = run_command(argv, extra, stdin, p.timeout * 4)
    if done is None:
        report.warn("kinit is not installed (MIT or Heimdal Kerberos); login skipped.")
        return False
    if done[0] != 0:
        raise kinit_error(done[1])
    report.say(f"kinit      ok as {p.principal}")
    report.result["login"] = {
        "principal": p.principal,
        "method": "keytab" if p.keytab else "password",
    }
    return True


def show_tickets(p: Plan, extra: Mapping[str, str], report: Report) -> None:
    done = run_command(["klist"], extra, None, p.timeout)
    if done is None:
        report.warn("klist is not installed; tickets not shown.")
        return
    tickets = parse_tickets(done[1])
    report.result["tickets"] = tickets
    for ticket in tickets:
        report.say(f"ticket     {ticket['service']}  until {ticket['end']}")


def service_tickets(p: Plan, extra: Mapping[str, str], report: Report) -> None:
    results = []
    for spn in p.spns:
        argv = ["kvno", spn] if os.name != "nt" else ["klist", "get", spn]
        done = run_command(argv, extra, None, p.timeout * 2)
        if done is None:
            report.warn(f"{argv[0]} is not installed; SPN {spn} not checked.")
            continue
        ok = done[0] == 0
        note = (done[1].splitlines() or [""])[-1][:200]
        results.append({"spn": spn, "ok": ok, "detail": note})
        report.say(f"spn        {spn}: {'ok' if ok else 'failed'}  {note}")
    report.result["spns"] = results
    failed = [r["spn"] for r in results if not r["ok"]]
    if failed:
        raise UtilError(
            "SPN_FAILED",
            EXIT_FAILED,
            f"No service ticket for {', '.join(failed)}.",
            "Check the SPN is registered on the service account (setspn -Q SPN on Windows).",
        )


def work(ctx: Ctx) -> None:
    p = plan(ctx)
    report = ctx.report
    check_kdcs(p, report)
    if ctx.args.no_kinit:
        return
    folder = Path(tempfile.mkdtemp(prefix="kerberoscheck-"))
    ctx.stack.callback(shutil.rmtree, folder, True)
    extra = {"KRB5CCNAME": f"FILE:{folder / 'cc'}"}
    logged_in = False
    if p.principal and (p.keytab or p.password):
        logged_in = login(p, extra["KRB5CCNAME"], report)
    elif os.name == "nt":
        extra = {}  # the logged-on user's tickets
        report.say("login      using the Windows logon session")
    else:
        report.warn("No KERBEROSCHECK_PRINCIPAL with a keytab or password; login skipped.")
    if logged_in or os.name == "nt":
        show_tickets(p, extra, report)
        if p.spns:
            service_tickets(p, extra, report)
    elif p.spns:
        report.warn("SPNs need a login first; skipped.")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--spn", action="append", help="a service principal to get a ticket for")
    parser.add_argument("--no-kinit", action="store_true", help="only find and reach the KDCs")


def check_offline(report: Report) -> None:
    default, kdcs = parse_krb5_conf(
        "[libdefaults]\ndefault_realm = A.B\n[realms]\nA.B = {\nkdc = k1\n}\n"
    )
    assert default == "A.B" and kdcs == {"A.B": ["k1"]}
    report.say("krb5.conf parsing: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Kerberos check: KDCs, port 88, kinit with a keytab, ticket expiry and SPNs.",
        work,
        argv=argv,
        environ=environ,
        shape="check",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
