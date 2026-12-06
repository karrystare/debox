"""Airflow status.

Asks the Airflow REST API how things stand: the health of the metadata database, scheduler,
triggerer and DAG processor, DAG files that fail to import, and the DAG runs that failed
recently with the tasks that failed in them. Works with Airflow 2 (``/api/v1``, basic auth)
and Airflow 3 (``/api/v2``, a token from ``/auth/token``) and finds out which on its own.
Exits 1 when anything is unhealthy, broken or failed, so it can sit in a scheduler.
Read-only.

Run it with::

    uv run airflowstatus.py
    uv run airflowstatus.py "orders_*" --since 7d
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
import datetime as dt  # noqa: E402
import fnmatch  # noqa: E402
import ssl  # noqa: E402
import urllib.error  # noqa: E402
import urllib.parse  # noqa: E402
import urllib.request  # noqa: E402

BAD_TASK_STATES = ("failed", "upstream_failed")
COMPONENTS = ("metadatabase", "scheduler", "triggerer", "dag_processor")

EXAMPLES = (
    ("uv run airflowstatus.py", "health, import errors and failed runs of the last 24 hours"),
    ('uv run airflowstatus.py "orders_*" --since 7d', "one family of DAGs over a week"),
    ("uv run airflowstatus.py orders_daily --limit 50", "one DAG, more runs"),
)

ERRORS = (
    ("MISSING_SETTING", 2, "AIRFLOW_URL is not set.", "Edit .env."),
    ("NOT_AIRFLOW", 2, "The URL has no Airflow REST API.", "Check AIRFLOW_URL and its path."),
    ("NO_DAG", 2, "The DAG does not exist.", "Check the name, or use a pattern."),
    ("LOGIN_FAILED", 3, "Airflow refused the login or token.", "Check the settings."),
    ("DENIED", 3, "The login may not read this.", "Ask for the Viewer role."),
    ("UNREACHABLE", 1, "Airflow did not answer.", "Check the URL and the firewall."),
    ("API_ERROR", 1, "Airflow answered with an error.", "Check the API server's logs."),
    ("UNHEALTHY", 1, "A component is unhealthy.", "See the health line."),
    ("IMPORT_ERRORS", 1, "DAG files fail to import.", "Fix the files listed."),
    ("FAILED_RUNS", 1, "DAG runs failed in the window.", "See the failed tasks."),
)


class ApiError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status, self.message = status, message


@dataclass
class Api:
    url: str
    timeout: float
    ca: Path | None
    verify: bool
    auth: str = ""  # the Authorization header value
    prefix: str = ""  # /api/v1 or /api/v2


def open_url(request: urllib.request.Request, timeout: float, context: ssl.SSLContext) -> Any:
    return urllib.request.urlopen(request, timeout=timeout, context=context)  # noqa: S310


def call(api: Api, method: str, path: str, body: Any = None, *, raw_path: bool = False) -> Any:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    target = api.url + ("" if raw_path else api.prefix) + path
    request = urllib.request.Request(target, data=data, method=method)
    request.add_header("Accept", "application/json")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    if api.auth:
        request.add_header("Authorization", api.auth)
    context = ssl.create_default_context(cafile=str(api.ca) if api.ca else None)
    if not api.verify:
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    try:
        with open_url(request, api.timeout, context) as response:
            text = response.read().decode("utf-8")
            return json.loads(text) if text.strip() else {}
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read().decode("utf-8"))
        except ValueError:
            detail = {}
        detail = detail if isinstance(detail, dict) else {}
        raise ApiError(
            exc.code, str(detail.get("detail") or detail.get("title") or exc.reason)
        ) from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise UtilError(
            "UNREACHABLE",
            EXIT_FAILED,
            f"Airflow did not answer ({reason}).",
            "Check AIRFLOW_URL and the firewall.",
        ) from None


def refused(exc: ApiError) -> UtilError:
    if exc.status == 401:
        return UtilError("LOGIN_FAILED", EXIT_REFUSED, "Airflow refused the login (401).",
                         "Check AIRFLOW_USER and _PASSWORD, or AIRFLOW_TOKEN.")  # fmt: skip
    return UtilError("DENIED", EXIT_REFUSED, f"Airflow answered 403: {exc.message}",
                     "The login needs at least the Viewer role.")  # fmt: skip


def detect(api: Api, wanted: str | None) -> str:
    """v2 (Airflow 3) or v1 (Airflow 2). /version answers, or asks for a login, when it exists."""
    for version in (wanted,) if wanted else ("v2", "v1"):
        try:
            call(api, "GET", f"/api/{version}/version", raw_path=True)
            return version
        except ApiError as exc:
            if exc.status in (401, 403):
                return version
            if exc.status != 404 or wanted:
                raise
    raise bad_input("NOT_AIRFLOW", f"{api.url} has no Airflow REST API (/api/v2 or /api/v1).",
                    "Check AIRFLOW_URL, including any path prefix.")  # fmt: skip


def login(api: Api, version: str, user: str | None, password: str | None,
          token: str | None) -> None:  # fmt: skip
    if token:
        api.auth = f"Bearer {token}"
    elif user and password and version == "v2":
        try:
            answer = call(api, "POST", "/auth/token", {"username": user, "password": password},
                          raw_path=True)  # fmt: skip
        except ApiError as exc:
            if exc.status in (400, 401, 403, 422):
                raise refused(ApiError(401, exc.message)) from None
            raise
        api.auth = f"Bearer {answer.get('access_token', '')}"
    elif user and password:
        api.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode("ascii")


def api_from(env: Env) -> tuple[Api, str | None, str | None, str | None, str | None]:
    url = env.text("AIRFLOW_URL")
    if not url:
        raise bad_input("MISSING_SETTING", "Set AIRFLOW_URL.", "Edit .env.")
    if not re.match(r"https?://", url, re.IGNORECASE):
        raise bad_input("BAD_SETTING", "AIRFLOW_URL must start with http:// or https://.")
    user, password = env.get("AIRFLOW_USER"), env.secret("AIRFLOW_PASSWORD")
    if bool(user) != bool(password):
        raise bad_input("MISSING_SETTING", "Set both AIRFLOW_USER and AIRFLOW_PASSWORD.")
    token = env.secret("AIRFLOW_TOKEN")
    wanted = env.choice("AIRFLOW_API", ("", "v1", "v2"), "") or None
    api = Api(
        url.rstrip("/"),
        env.seconds("AIRFLOW_TIMEOUT", 15.0),
        env.path("AIRFLOW_CA", must_exist=True),
        env.boolean("AIRFLOW_VERIFY", True),
    )
    return api, wanted, user, password, token


def since_time(text: str, now: dt.datetime) -> dt.datetime:
    match = re.fullmatch(r"(\d+)\s*([mhd])", text.strip().lower())
    if match:
        amount, unit = int(match.group(1)), match.group(2)
        return now - dt.timedelta(**{{"m": "minutes", "h": "hours", "d": "days"}[unit]: amount})
    try:
        moment = dt.datetime.fromisoformat(text)
    except ValueError:
        raise bad_input(
            "BAD_INPUT", f"--since {text!r} is not like 24h, 7d, 90m or a date."
        ) from None
    return moment if moment.tzinfo else moment.replace(tzinfo=dt.UTC)


def query(params: list[tuple[str, str]]) -> str:
    return "?" + urllib.parse.urlencode(params)


def segment(text: str) -> str:
    return urllib.parse.quote(text, safe="")


# --- what is read ---


def health(api: Api, version: str) -> dict[str, str]:
    path = "/monitor/health" if version == "v2" else "/health"
    answer = call(api, "GET", path)
    return {name: str((answer.get(name) or {}).get("status") or "not running")
            for name in COMPONENTS if name in answer}  # fmt: skip


def import_errors(api: Api) -> tuple[list[dict[str, str]], int]:
    answer = call(api, "GET", "/importErrors" + query([("limit", "100")]))
    rows = []
    for item in answer.get("import_errors") or []:
        lines = [ln.strip() for ln in str(item.get("stack_trace") or "").splitlines() if ln.strip()]
        rows.append({"file": str(item.get("filename", "?")), "error": lines[-1] if lines else ""})
    return rows, int(answer.get("total_entries") or len(rows))


def failed_runs(api: Api, pattern: str | None, since: dt.datetime,
                limit: int) -> tuple[list[dict[str, Any]], int]:  # fmt: skip
    exact = pattern and not any(c in pattern for c in "*?[")
    dag = segment(pattern) if exact else "~"
    params = [("state", "failed"), ("start_date_gte", since.isoformat()),
              ("order_by", "-start_date"), ("limit", str(limit if exact else 100))]  # fmt: skip
    try:
        answer = call(api, "GET", f"/dags/{dag}/dagRuns" + query(params))
    except ApiError as exc:
        if exc.status == 404 and exact:
            raise bad_input(
                "NO_DAG",
                f"There is no DAG {pattern!r}.",
                "Check the name, or use a pattern like 'orders_*'.",
            ) from None
        raise
    runs = [r for r in answer.get("dag_runs") or []
            if not pattern or fnmatch.fnmatchcase(str(r.get("dag_id")), pattern)]  # fmt: skip
    total = int(answer.get("total_entries") or 0) if exact or not pattern else len(runs)
    return runs[:limit], max(total, len(runs))


def failed_tasks(api: Api, run: dict[str, Any]) -> list[dict[str, Any]]:
    path = (f"/dags/{segment(str(run['dag_id']))}/dagRuns/{segment(str(run['dag_run_id']))}"
            "/taskInstances" + query([("state", s) for s in BAD_TASK_STATES]))  # fmt: skip
    answer = call(api, "GET", path)
    return [{"task": t.get("task_id"), "state": t.get("state"), "try": t.get("try_number"),
             "map_index": t.get("map_index", -1), "duration": t.get("duration")}
            for t in answer.get("task_instances") or []
            if t.get("state") in BAD_TASK_STATES]  # fmt: skip


def when(text: Any) -> str:
    return str(text or "")[:16].replace("T", " ") or "?"


def took(run: dict[str, Any]) -> str:
    try:
        start = dt.datetime.fromisoformat(str(run.get("start_date")))
        end = dt.datetime.fromisoformat(str(run.get("end_date")))
    except ValueError:
        return ""
    seconds = (end - start).total_seconds()
    return f", took {seconds / 60:.1f} min" if seconds >= 120 else f", took {seconds:.0f} s"


# --- the check ---


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    api, wanted, user, password, token = api_from(env)
    since = since_time(args.since, dt.datetime.now(dt.UTC))
    try:
        version = detect(api, wanted)
        api.prefix = f"/api/{version}"
        login(api, version, user, password, token)
        about = call(api, "GET", "/version")
        report.say(f"Airflow {about.get('version', '?')} at {api.url} (API {version})")
        check(api, version, args, since, report)
    except ApiError as exc:
        if exc.status in (401, 403):
            raise refused(exc) from None
        raise UtilError("API_ERROR", EXIT_FAILED, f"Airflow answered {exc.status}: {exc.message}",
                        "Check the API server's logs.") from None  # fmt: skip


def check(api: Api, version: str, args: argparse.Namespace, since: dt.datetime,
          report: Report) -> None:  # fmt: skip
    states = health(api, version)
    report.say("health: " + ", ".join(f"{k} {v}" for k, v in states.items()))
    sick = [k for k, v in states.items() if v == "unhealthy"]
    for name, state in states.items():
        if state == "not running" and name in ("triggerer", "dag_processor"):
            report.warn(f"No {name} has reported; fine if you do not run one.")
    errors, error_total = import_errors(api)
    report.say(f"import errors: {error_total}")
    for row in errors:
        report.say(f"  {row['file']}: {row['error']}")
    runs, run_total = failed_runs(api, args.dag, since, args.limit)
    report.say(f"failed runs since {since:%Y-%m-%d %H:%M} UTC"
               + (f" matching {args.dag}" if args.dag else "") + f": {run_total}")  # fmt: skip
    rows = []
    for run in runs:
        tasks = failed_tasks(api, run)
        rows.append({"dag": run.get("dag_id"), "run": run.get("dag_run_id"),
                     "start": run.get("start_date"), "end": run.get("end_date"),
                     "tasks": tasks})  # fmt: skip
        report.say(f"  {run.get('dag_id')}  {run.get('dag_run_id')}  started "
                   f"{when(run.get('start_date'))}{took(run)}")  # fmt: skip
        for task in tasks:
            mapped = f"[{task['map_index']}]" if (task["map_index"] or -1) >= 0 else ""
            tries = f" (try {task['try']})" if task["state"] == "failed" and task["try"] else ""
            report.say(f"      {task['task']}{mapped} {task['state']}{tries}")
    if run_total > len(runs):
        report.say(f"  ... and {run_total - len(runs)} more (raise --limit)")
    report.result.update({"api": version, "health": states, "import_errors": errors,
                          "import_error_count": error_total, "failed_runs": rows,
                          "failed_run_count": run_total, "since": since.isoformat()})  # fmt: skip
    verdict(sick, error_total, run_total)


def verdict(sick: list[str], error_total: int, run_total: int) -> None:
    summary = f"{len(sick)} unhealthy, {error_total} import errors, {run_total} failed runs"
    if sick:
        raise UtilError("UNHEALTHY", EXIT_FAILED, f"Unhealthy: {', '.join(sick)} ({summary}).",
                        "Check the component's logs.")  # fmt: skip
    if error_total:
        raise UtilError("IMPORT_ERRORS", EXIT_FAILED, f"DAG files fail to import ({summary}).",
                        "Fix the files listed above.")  # fmt: skip
    if run_total:
        raise UtilError("FAILED_RUNS", EXIT_FAILED, f"DAG runs failed ({summary}).",
                        "See the failed tasks above.")  # fmt: skip


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("dag", nargs="?", help="a DAG id, or a pattern like 'orders_*'")
    parser.add_argument("--since", default="24h", help="window: 90m, 24h, 7d or an ISO date "
                        "(default 24h)")  # fmt: skip
    parser.add_argument("--limit", type=int, default=20, help="failed runs to list (default 20)")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Airflow status: health, import errors and recent failed DAG runs with their tasks.",
        work,
        argv=argv,
        environ=environ,
        shape="check",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
