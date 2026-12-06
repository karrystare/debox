"""Cloud cost peek.

How much a cloud account spent in a period, and on what: AWS Cost Explorer, Azure Cost
Management or the Google Cloud billing export in BigQuery, split by service, account (AWS
account, Azure resource group, GCP project), region or a tag. For the current month it adds
a straight-line month-end estimate, and ``--budget`` makes it exit 1 when the spend (or the
estimate) is over. Read-only.

Each AWS Cost Explorer request costs USD 0.01; one run makes one request per 100 groups.

Run it with::

    uv run costpeek.py aws                       # this month so far, by service
    uv run costpeek.py azure --period last-month --by region
    uv run costpeek.py gcp --period 2026-10 --by tag:team --budget 5000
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
import calendar  # noqa: E402
import datetime as dt  # noqa: E402
import logging  # noqa: E402
import ssl  # noqa: E402
import urllib.error  # noqa: E402
import urllib.request  # noqa: E402

EXAMPLES = (
    ("uv run costpeek.py aws", "AWS, this month so far, by service"),
    ("uv run costpeek.py azure --period last-month --by region", "Azure, last month, by region"),
    ("uv run costpeek.py gcp --period 2026-10 --by tag:team", "GCP export, October, by label"),
    ("uv run costpeek.py aws --budget 1200", "exit 1 if this month will pass 1200"),
)
ERRORS = (
    ("BAD_PERIOD", 2, "The period is not understood.", "Use this-month, last-7d, 2026-10, a..b."),
    ("NO_CREDENTIALS", 2, "No credentials for that cloud were found.", "Log in or set them."),
    ("NOT_ENABLED", 2, "Cost data is not available for the account.", "Enable Cost Explorer."),
    ("NO_TABLE", 2, "The billing export table is missing.", "Check COSTPEEK_GCP_TABLE."),
    ("DENIED", 3, "The login may not read costs.", "Grant ce:GetCostAndUsage or Cost reader."),
    ("RATE_LIMITED", 1, "The cost API is throttling.", "Wait a minute and run again."),
    ("OVER_BUDGET", 1, "The spend or the month-end estimate is over --budget.", "Look at the top."),
)
CLOUDS = ("aws", "azure", "gcp")
AZURE_ARM = "https://management.azure.com"
GCP_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
GCP_TABLE = re.compile(r"[a-z][a-z0-9-]{4,61}[a-z0-9]\.[A-Za-z0-9_]{1,1024}\.[A-Za-z0-9_]{1,1024}")
AWS_GROUPS = {"service": ("DIMENSION", "SERVICE"), "account": ("DIMENSION", "LINKED_ACCOUNT"),
              "region": ("DIMENSION", "REGION")}  # fmt: skip
AZURE_GROUPS = {"service": "ServiceName", "account": "ResourceGroupName",
                "region": "ResourceLocation"}  # fmt: skip
GCP_GROUPS = {"service": "service.description", "account": "project.id",
              "region": "location.region"}  # fmt: skip
RULES = (
    (r"NoCredentialsError|Unable to locate credentials|DefaultCredentialsError|"
     r"CredentialUnavailableError|failed to retrieve a token", "NO_CREDENTIALS", EXIT_INPUT,
     "No credentials for that cloud were found.",
     "AWS: a profile or AWS_* variables. Azure: az login or AZURE_* variables. GCP: "
     "GOOGLE_APPLICATION_CREDENTIALS or gcloud auth application-default login."),
    (r"ProfileNotFound", "NO_PROFILE", EXIT_INPUT, "The AWS profile does not exist.",
     "Check COSTPEEK_AWS_PROFILE against ~/.aws/config."),
    (r"not enabled for cost explorer|DataUnavailableException|BillingViewHealthStatus",
     "NOT_ENABLED", EXIT_INPUT, "Cost Explorer is not enabled or has no data yet.",
     "Enable it in the Billing console (the first data takes up to 24 hours)."),
    (r"AccessDenied|UnauthorizedOperation|not authorized", "DENIED", EXIT_REFUSED,
     "The credentials may not read costs.", "Allow ce:GetCostAndUsage."),
    (r"LimitExceededException|ThrottlingException|RequestLimitExceeded", "RATE_LIMITED",
     EXIT_FAILED, "Cost Explorer is throttling.", "Wait a minute and run again."),
    (r"InvalidClientTokenId|UnrecognizedClientException|ExpiredToken|RefreshError|"
     r"ClientAuthenticationError", "LOGIN_FAILED", EXIT_REFUSED,
     "The cloud refused the credentials.", "Log in again; they may have expired."),
    (r"EndpointConnectionError|ConnectTimeout|ReadTimeout|URLError|timed out",
     "UNREACHABLE", EXIT_FAILED, "The cost API did not answer.", "Check the proxy."),
)  # fmt: skip


@dataclass(frozen=True)
class Period:
    start: dt.date
    end: dt.date  # exclusive
    name: str

    @property
    def days(self) -> int:
        return (self.end - self.start).days


@dataclass
class Spend:
    groups: dict[str, float] = field(default_factory=dict)
    currency: str = ""

    def add(self, name: str, amount: float) -> None:
        key = name or "(none)"
        self.groups[key] = self.groups.get(key, 0.0) + amount

    @property
    def total(self) -> float:
        return sum(self.groups.values())


def today() -> dt.date:
    return dt.datetime.now(dt.UTC).date()


def month(year: int, number: int) -> tuple[dt.date, dt.date]:
    start = dt.date(year, number, 1)
    return start, start + dt.timedelta(days=calendar.monthrange(year, number)[1])


def parse_period(text: str, now: dt.date) -> Period:
    text = text.strip().lower()
    tomorrow = now + dt.timedelta(days=1)
    if text in ("this-month", "mtd"):
        return Period(now.replace(day=1), tomorrow, "this month so far")
    if text == "last-month":
        start, end = month(*(now.replace(day=1) - dt.timedelta(days=1)).timetuple()[:2])
        return Period(start, end, f"{start:%Y-%m}")
    if match := re.fullmatch(r"last-([0-9]{1,3})d", text):
        days = int(match.group(1))
        if days:
            return Period(tomorrow - dt.timedelta(days=days), tomorrow, f"last {days} days")
    try:
        if re.fullmatch(r"[0-9]{4}-[0-9]{2}", text):
            start, end = month(int(text[:4]), int(text[5:]))
            return Period(start, min(end, tomorrow), text)
        if ".." in text:
            first, last = (dt.date.fromisoformat(p.strip()) for p in text.split("..", 1))
            if first <= last:
                return Period(first, last + dt.timedelta(days=1), f"{first} to {last}")
    except ValueError:
        pass
    raise bad_input(
        "BAD_PERIOD",
        f"{text!r} is not a period I understand.",
        "Use this-month, last-month, last-7d, 2026-10 or 2026-10-01..2026-10-15.",
    )


def check_period(period: Period, now: dt.date) -> None:
    if period.start > now or period.days < 1:
        raise bad_input("BAD_PERIOD", "The period is in the future.", "Pick days up to today.")


def parse_group(text: str) -> tuple[str, str]:
    kind, _, tag = text.partition(":")
    if kind in ("service", "account", "region") and not tag:
        return kind, ""
    if kind == "tag" and re.fullmatch(r"[\w.:/=+@ -]{1,128}", tag):
        return "tag", tag
    raise bad_input("BAD_INPUT", f"--by {text!r} is not service, account, region or tag:KEY.")


# --- AWS Cost Explorer ---


def aws_client(env: Env) -> Any:
    boto3 = need("boto3")
    session = boto3.Session(profile_name=env.get("COSTPEEK_AWS_PROFILE"))
    return session.client("ce", region_name="us-east-1")


def aws_spend(env: Env, period: Period, group: tuple[str, str], report: Report) -> Spend:
    client, spend = aws_client(env), Spend()
    kind, tag = group
    by = {"Type": "TAG", "Key": tag} if kind == "tag" else dict(
        zip(("Type", "Key"), AWS_GROUPS[kind], strict=True))  # fmt: skip
    request: dict[str, Any] = {
        "TimePeriod": {"Start": period.start.isoformat(), "End": period.end.isoformat()},
        "Granularity": "MONTHLY", "Metrics": ["UnblendedCost"], "GroupBy": [by]}  # fmt: skip
    calls = 0
    while True:
        answer = client.get_cost_and_usage(**request)
        calls += 1
        for window in answer.get("ResultsByTime") or []:
            for row in window.get("Groups") or []:
                cost = row["Metrics"]["UnblendedCost"]
                name = row["Keys"][0]
                if kind == "tag":
                    name = name.split("$", 1)[-1]  # keys come back as "team$web"
                spend.add(name, float(cost["Amount"]))
                spend.currency = cost.get("Unit") or spend.currency
        token = answer.get("NextPageToken")
        if not token:
            break
        request["NextPageToken"] = token
    report.say(f"{calls} Cost Explorer {'request' if calls == 1 else 'requests'} "
               f"(USD {calls * 0.01:.2f})")  # fmt: skip
    report.result["aws_requests"] = calls
    return spend


# --- Azure Cost Management ---


def open_url(request: urllib.request.Request, timeout: float) -> Any:
    return urllib.request.urlopen(request, timeout=timeout, context=ssl.create_default_context())  # noqa: S310


def post_json(url: str, token: str, body: Any, timeout: float) -> Any:
    request = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST")
    request.add_header("Authorization", f"Bearer {token}")
    request.add_header("Content-Type", "application/json")
    with open_url(request, timeout) as response:
        return json.loads(response.read().decode("utf-8") or "{}")


def http_error(exc: urllib.error.HTTPError, what: str) -> UtilError:
    if exc.code in (401, 403):
        return UtilError("DENIED", EXIT_REFUSED, f"{what} refused the request (HTTP {exc.code}).",
                         "Azure: the Cost Management Reader role on the scope. GCP: BigQuery "
                         "Data Viewer on the export and Job User on the project.")  # fmt: skip
    if exc.code == 429:
        return UtilError("RATE_LIMITED", EXIT_FAILED, f"{what} is throttling (HTTP 429).",
                         "Wait a minute and run again.")  # fmt: skip
    if exc.code == 404:
        return UtilError("NO_TABLE" if what == "BigQuery" else "NO_SCOPE", EXIT_INPUT,
                         f"{what} could not find the {'table' if what == 'BigQuery' else 'scope'}.",
                         "Check COSTPEEK_GCP_TABLE." if what == "BigQuery"
                         else "Check COSTPEEK_AZURE_SCOPE.")  # fmt: skip
    return UtilError("COST_API_ERROR", EXIT_FAILED, f"{what} answered HTTP {exc.code}.",
                     "Run again; check the settings.")  # fmt: skip


def azure_token(report: Report) -> str:
    identity = need("azure.identity")
    # The chain logs every credential it tries to stderr; the outcome is reported instead.
    logging.getLogger("azure.identity").setLevel(logging.CRITICAL)
    credential = identity.DefaultAzureCredential(exclude_interactive_browser_credential=True)
    token = credential.get_token(f"{AZURE_ARM}/.default").token
    report.add_secret(token)
    return token


def azure_scope(env: Env) -> str:
    scope = (env.get("COSTPEEK_AZURE_SCOPE") or "").strip("/")
    if not scope:
        raise bad_input("MISSING_SETTING", "Azure needs the scope to read costs for.",
                        "Set COSTPEEK_AZURE_SCOPE, e.g. subscriptions/<id> or "
                        "subscriptions/<id>/resourceGroups/<name>.")  # fmt: skip
    if not re.fullmatch(r"(subscriptions|providers/Microsoft\.\w+)/[\w./:-]+", scope,
                        re.IGNORECASE):  # fmt: skip
        raise bad_input("BAD_SETTING", "COSTPEEK_AZURE_SCOPE must start with subscriptions/ "
                        "or providers/Microsoft.Billing/...")  # fmt: skip
    return scope


def azure_spend(env: Env, period: Period, group: tuple[str, str], report: Report) -> Spend:
    scope, timeout = azure_scope(env), env.seconds("COSTPEEK_TIMEOUT", 60.0)
    kind, tag = group
    grouping = ({"type": "TagKey", "name": tag} if kind == "tag"
                else {"type": "Dimension", "name": AZURE_GROUPS[kind]})  # fmt: skip
    last = period.end - dt.timedelta(days=1)
    body = {
        "type": "ActualCost",
        "timeframe": "Custom",
        "timePeriod": {"from": f"{period.start}T00:00:00Z", "to": f"{last}T23:59:59Z"},
        "dataset": {
            "granularity": "None",
            "grouping": [grouping],
            "aggregation": {"totalCost": {"name": "Cost", "function": "Sum"}},
        },
    }
    url = f"{AZURE_ARM}/{scope}/providers/Microsoft.CostManagement/query?api-version=2023-11-01"
    token, spend = azure_token(report), Spend()
    while url:
        try:
            answer = post_json(url, token, body, timeout)
        except urllib.error.HTTPError as exc:
            raise http_error(exc, "Azure Cost Management") from None
        properties = answer.get("properties") or {}
        columns = [c.get("name") for c in properties.get("columns") or []]
        cost_at = next(i for i, c in enumerate(columns) if c in ("Cost", "PreTaxCost", "totalCost"))
        name_at = next((i for i, c in enumerate(columns) if c in (grouping["name"], "TagValue")),
                       None)  # fmt: skip
        unit_at = columns.index("Currency") if "Currency" in columns else None
        for row in properties.get("rows") or []:
            spend.add(str(row[name_at]) if name_at is not None else "", float(row[cost_at]))
            if unit_at is not None:
                spend.currency = str(row[unit_at])
        url = properties.get("nextLink") or ""
    return spend


# --- GCP billing export in BigQuery ---


def gcp_token(report: Report) -> tuple[str, str | None]:
    credentials, project = need("google.auth").default(scopes=[GCP_SCOPE])
    credentials.refresh(need("google.auth.transport.requests").Request())
    token = str(credentials.token or "")
    report.add_secret(token)
    return token, project


def gcp_query(table: str, kind: str) -> str:
    """Spend plus credits (credits are negative), grouped; the table name is checked first."""
    name = ("(SELECT value FROM UNNEST(labels) WHERE key = @tag)" if kind == "tag"
            else GCP_GROUPS[kind])  # fmt: skip
    return (f"SELECT {name} AS name, currency, SUM(cost) + SUM(IFNULL((SELECT SUM(c.amount) "
            f"FROM UNNEST(credits) c), 0)) AS total FROM `{table}` "
            "WHERE usage_start_time >= TIMESTAMP(@start) AND usage_start_time < TIMESTAMP(@end) "
            "GROUP BY name, currency")  # fmt: skip


def gcp_spend(env: Env, period: Period, group: tuple[str, str], report: Report) -> Spend:
    table = env.get("COSTPEEK_GCP_TABLE") or ""
    if not GCP_TABLE.fullmatch(table):
        raise bad_input(
            "MISSING_SETTING" if not table else "BAD_SETTING",
            "COSTPEEK_GCP_TABLE must name the billing export table.",
            "e.g. my-project.billing.gcp_billing_export_v1_0123AB_CDEF45_6789GH",
        )
    token, own_project = gcp_token(report)
    project = env.get("COSTPEEK_GCP_PROJECT") or own_project or table.split(".")[0]
    timeout = env.seconds("COSTPEEK_TIMEOUT", 60.0)
    kind, tag = group
    params = [("start", "DATE", period.start.isoformat()), ("end", "DATE", period.end.isoformat())]
    if kind == "tag":
        params.append(("tag", "STRING", tag))
    body = {
        "query": gcp_query(table, kind),
        "useLegacySql": False,
        "parameterMode": "NAMED",
        "timeoutMs": int(timeout * 1000),
        "queryParameters": [
            {"name": n, "parameterType": {"type": t}, "parameterValue": {"value": v}}
            for n, t, v in params
        ],
    }
    url = f"https://bigquery.googleapis.com/bigquery/v2/projects/{quote(project)}/queries"
    try:
        answer = post_json(url, token, body, timeout)
    except urllib.error.HTTPError as exc:
        raise http_error(exc, "BigQuery") from None
    if not answer.get("jobComplete", True):
        raise UtilError("TOO_SLOW", EXIT_FAILED, "The billing query did not finish in time.",
                        "Raise COSTPEEK_TIMEOUT or pick a shorter period.")  # fmt: skip
    report.result["gcp_bytes_processed"] = int(answer.get("totalBytesProcessed") or 0)
    spend = Spend()
    for row in answer.get("rows") or []:
        name, currency, total = (cell.get("v") for cell in row["f"])
        spend.add(name or "", float(total or 0))
        spend.currency = currency or spend.currency
    return spend


SOURCES = {"aws": aws_spend, "azure": azure_spend, "gcp": gcp_spend}


def estimate(period: Period, spend: float, now: dt.date) -> float | None:
    """Straight-line month-end estimate, only for a period that is the current month."""
    start, end = month(now.year, now.month)
    if period.start != start or period.end != now + dt.timedelta(days=1):
        return None
    return spend / period.days * (end - start).days


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    cloud = (args.cloud or env.get("COSTPEEK_CLOUD") or "").lower()
    if cloud not in CLOUDS:
        raise bad_input("BAD_INPUT", "Say which cloud: aws, azure or gcp.",
                        "e.g. uv run costpeek.py aws, or set COSTPEEK_CLOUD.")  # fmt: skip
    now = today()
    period = parse_period(args.period, now)
    check_period(period, now)
    group = parse_group(args.by)
    spend = SOURCES[cloud](env, period, group, report)
    unit = spend.currency or "USD"
    total = spend.total
    ranked = sorted(spend.groups.items(), key=lambda kv: -kv[1])
    report.say(f"{cloud} {period.name} ({period.start} to {period.end - dt.timedelta(days=1)}): "
               f"{total:,.2f} {unit}")  # fmt: skip
    for name, amount in ranked[: args.top]:
        share = amount / total * 100 if total else 0.0
        report.say(f"  {name[:50]:<50} {amount:>12,.2f}  {share:5.1f}%")
    if len(ranked) > args.top:
        rest = sum(amount for _, amount in ranked[args.top :])
        report.say(f"  {f'... {len(ranked) - args.top} more':<50} {rest:>12,.2f}")
    projected = estimate(period, total, now)
    if projected is not None:
        report.say(f"month-end estimate (straight line): {projected:,.2f} {unit}")
    report.result.update({
        "cloud": cloud, "period": {"start": period.start.isoformat(),
                                   "end": (period.end - dt.timedelta(days=1)).isoformat()},
        "by": args.by, "currency": unit, "total": round(total, 2),
        "groups": [{"name": n, "cost": round(a, 2)} for n, a in ranked],
        "estimate": None if projected is None else round(projected, 2)})  # fmt: skip
    if args.budget is not None:
        judged = projected if projected is not None else total
        report.result["budget"] = args.budget
        if judged > args.budget:
            what = "will pass" if projected is not None and total <= args.budget else "is over"
            raise UtilError(
                "OVER_BUDGET",
                EXIT_FAILED,
                f"The spend {what} the budget: {judged:,.2f} > {args.budget:,.2f} {unit}.",
                "Look at the top groups above.",
            )
        report.say(f"within the budget of {args.budget:,.2f} {unit}")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "cloud", nargs="?", default="", help="aws, azure or gcp (or COSTPEEK_CLOUD)"
    )
    parser.add_argument(
        "--period",
        default="this-month",
        help="this-month, last-month, last-7d, 2026-10 or 2026-10-01..2026-10-15",
    )
    parser.add_argument("--by", default="service",
                        help="service, account, region or tag:KEY (default service)")  # fmt: skip
    parser.add_argument("--top", type=int, default=15, help="groups to list (15)")
    parser.add_argument("--budget", type=float, help="exit 1 if the spend (or estimate) is over")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Cloud cost peek: spend for a period, by service, account, region or tag.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
        rules=RULES,
    )


if __name__ == "__main__":
    sys.exit(main())
