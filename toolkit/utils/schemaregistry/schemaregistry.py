"""Schema registry.

Looks into a Confluent-compatible Schema Registry (Confluent, Redpanda, Karapace, Apicurio's
Confluent API): every subject with its latest version, schema id and type; one subject's
versions, compatibility level and schema; and, before you register a new schema, whether
the registry would accept it as compatible with the latest version. Read-only: it never
registers or deletes anything.

Run it with::

    uv run schemaregistry.py
    uv run schemaregistry.py orders-value
    uv run schemaregistry.py orders-value --check order_v4.avsc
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
import fnmatch  # noqa: E402
import ssl  # noqa: E402
import urllib.error  # noqa: E402
import urllib.parse  # noqa: E402
import urllib.request  # noqa: E402


# --- schema registry block (keep the copies in schemaregistry and avrodecode alike) ---
class RegistryError(Exception):
    """A registry answer other than 2xx, 401 and 403: its HTTP status and error_code."""

    def __init__(self, status: int, code: int, message: str) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


@dataclass
class Registry:
    url: str
    auth: tuple[str, str] | None
    ca: Path | None
    verify: bool
    timeout: float


def registry_from(env: Env, timeout: float) -> Registry | None:
    url = env.text("SCHEMAREGISTRY_URL")
    if not url:
        return None
    if not re.match(r"https?://", url, re.IGNORECASE):
        raise bad_input("BAD_SETTING", "SCHEMAREGISTRY_URL must start with http:// or https://.")
    user = env.get("SCHEMAREGISTRY_USER")
    password = env.secret("SCHEMAREGISTRY_PASSWORD")
    if bool(user) != bool(password):
        raise bad_input("MISSING_SETTING", "Set both SCHEMAREGISTRY_USER and _PASSWORD.")
    auth = (user, password) if user and password else None
    ca = env.path("SCHEMAREGISTRY_CA", must_exist=True)
    return Registry(url.rstrip("/"), auth, ca, env.boolean("SCHEMAREGISTRY_VERIFY", True), timeout)


def open_url(request: urllib.request.Request, timeout: float, context: ssl.SSLContext) -> Any:
    return urllib.request.urlopen(request, timeout=timeout, context=context)  # noqa: S310


def call(registry: Registry, method: str, path: str, body: Any = None) -> Any:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(registry.url + path, data=data, method=method)
    request.add_header("Accept", "application/vnd.schemaregistry.v1+json, application/json")
    if data is not None:
        request.add_header("Content-Type", "application/vnd.schemaregistry.v1+json")
    if registry.auth:
        token = base64.b64encode(":".join(registry.auth).encode("utf-8")).decode("ascii")
        request.add_header("Authorization", f"Basic {token}")
    context = ssl.create_default_context(cafile=str(registry.ca) if registry.ca else None)
    if not registry.verify:
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    try:
        with open_url(request, registry.timeout, context) as response:
            return json.loads(response.read().decode("utf-8") or "null")
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise UtilError("LOGIN_FAILED" if exc.code == 401 else "DENIED", EXIT_REFUSED,
                            f"The registry answered {exc.code}.",
                            "Check SCHEMAREGISTRY_USER and _PASSWORD.") from None  # fmt: skip
        try:
            detail = json.loads(exc.read().decode("utf-8"))
        except ValueError:
            detail = {}
        detail = detail if isinstance(detail, dict) else {}
        raise RegistryError(exc.code, int(detail.get("error_code") or exc.code),
                            str(detail.get("message") or exc.reason)) from None  # fmt: skip
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise UtilError("UNREACHABLE", EXIT_FAILED, f"The registry did not answer ({reason}).",
                        "Check SCHEMAREGISTRY_URL and the firewall.") from None  # fmt: skip


def segment(text: str) -> str:
    return urllib.parse.quote(text, safe="")


# --- schema registry block: end ---


TYPES = {".avsc": "AVRO", ".proto": "PROTOBUF", ".json": "JSON"}

EXAMPLES = (
    ("uv run schemaregistry.py", "every subject: latest version, id and type"),
    ("uv run schemaregistry.py orders-value", "one subject: versions, compatibility, schema"),
    ("uv run schemaregistry.py orders-value --at 2", "an older version"),
    ("uv run schemaregistry.py orders-value --check order_v4.avsc", "would it be accepted?"),
)

ERRORS = (
    ("MISSING_SETTING", 2, "SCHEMAREGISTRY_URL is not set.", "Edit .env."),
    ("NO_SUBJECT", 2, "The subject (or version) does not exist.", "Run without a subject to list."),
    ("FILE_NOT_FOUND", 2, "The schema file does not exist.", "Check the path."),
    ("BAD_SCHEMA", 2, "The registry cannot parse the schema.", "See the message."),
    ("INCOMPATIBLE", 1, "The schema breaks the subject's compatibility rule.", "See the reasons."),
    ("LOGIN_FAILED", 3, "The registry refused the login.", "Check user and password."),
    ("DENIED", 3, "The login may not read this.", "Ask for read access to the subject."),
    ("UNREACHABLE", 1, "The registry did not answer.", "Check the URL and the firewall."),
    ("REGISTRY_ERROR", 1, "The registry answered with an error.", "Check its health."),
)


def latest(registry: Registry, subject: str) -> dict[str, Any]:
    return call(registry, "GET", f"/subjects/{segment(subject)}/versions/latest")


def kind(entry: dict[str, Any]) -> str:
    return str(entry.get("schemaType") or "AVRO")


def compatibility(registry: Registry, subject: str | None) -> str:
    path = f"/config/{segment(subject)}?defaultToGlobal=true" if subject else "/config"
    try:
        return str(call(registry, "GET", path).get("compatibilityLevel", "?"))
    except RegistryError:
        return "?"


def list_subjects(registry: Registry, pattern: str | None, report: Report) -> None:
    subjects = [s for s in call(registry, "GET", "/subjects")
                if not pattern or fnmatch.fnmatchcase(s, pattern)]  # fmt: skip
    rows = []
    for subject in sorted(subjects):
        try:
            entry = latest(registry, subject)
        except RegistryError as exc:  # e.g. every version soft-deleted
            report.warn(f"{subject}: {exc.message}")
            continue
        rows.append({"subject": subject, "version": entry.get("version"), "id": entry.get("id"),
                     "type": kind(entry)})  # fmt: skip
        report.say(f"{subject:<50} v{entry.get('version'):<4} id {entry.get('id'):<6} "
                   f"{kind(entry)}")  # fmt: skip
    level = compatibility(registry, None)
    report.say(f"{len(rows)} subjects; global compatibility {level}")
    report.result.update({"subjects": rows, "compatibility": level})


def pretty(entry: dict[str, Any]) -> str:
    text = str(entry.get("schema", ""))
    if kind(entry) == "PROTOBUF":
        return text
    try:
        return json.dumps(json.loads(text), indent=2, ensure_ascii=False)
    except ValueError:
        return text


def show_subject(registry: Registry, subject: str, version: str, report: Report) -> None:
    try:
        versions = call(registry, "GET", f"/subjects/{segment(subject)}/versions")
        entry = call(registry, "GET", f"/subjects/{segment(subject)}/versions/{version}")
    except RegistryError as exc:
        if exc.status == 404:
            raise bad_input("NO_SUBJECT", f"{subject} version {version}: {exc.message}.",
                            "Run without a subject to list them.") from None  # fmt: skip
        raise
    level = compatibility(registry, subject)
    report.say(f"{subject}: versions {versions}, compatibility {level}")
    report.say(f"version {entry.get('version')}, id {entry.get('id')}, {kind(entry)}:")
    for line in pretty(entry).splitlines():
        report.say(f"  {line}")
    report.result.update({"subject": subject, "versions": versions, "compatibility": level,
                          "version": entry.get("version"), "id": entry.get("id"),
                          "type": kind(entry), "schema": entry.get("schema"),
                          "references": entry.get("references") or []})  # fmt: skip


def check_schema(registry: Registry, subject: str, path: Path, given: str | None,
                 report: Report) -> None:  # fmt: skip
    if not path.is_file():
        raise bad_input("FILE_NOT_FOUND", f"{path} does not exist.")
    schema_type = (given or TYPES.get(path.suffix.lower(), "AVRO")).upper()
    body: dict[str, Any] = {"schema": path.read_text(encoding="utf-8-sig")}
    if schema_type != "AVRO":
        body["schemaType"] = schema_type
    try:
        answer = call(registry, "POST", f"/compatibility/subjects/{segment(subject)}"
                      "/versions/latest?verbose=true", body)  # fmt: skip
    except RegistryError as exc:
        if exc.status == 404 and exc.code == 40401:
            report.say(f"{subject} does not exist yet: the first version is always accepted.")
            report.result.update({"subject": subject, "compatible": True, "new_subject": True})
            return
        if exc.status == 422:
            raise bad_input("BAD_SCHEMA", f"The registry cannot use this schema: {exc.message}",
                            "Fix the schema file.") from None  # fmt: skip
        raise
    ok = bool(answer.get("is_compatible"))
    reasons = [str(m) for m in answer.get("messages") or []]
    level = compatibility(registry, subject)
    report.say(f"{path.name} vs {subject} latest ({level}): "
               + ("compatible" if ok else "NOT compatible"))  # fmt: skip
    for reason in reasons:
        report.say(f"  {reason}")
    report.result.update({"subject": subject, "compatible": ok, "compatibility": level,
                          "type": schema_type, "messages": reasons})  # fmt: skip
    if not ok:
        raise UtilError("INCOMPATIBLE", EXIT_FAILED, f"{path.name} is not compatible with "
                        f"{subject} under {level}.", "See the reasons above.")  # fmt: skip


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    registry = registry_from(env, env.seconds("SCHEMAREGISTRY_TIMEOUT", 15.0))
    if registry is None:
        raise bad_input("MISSING_SETTING", "Set SCHEMAREGISTRY_URL.", "Edit .env.")
    if args.check and not args.subject:
        raise bad_input("MISSING_INPUT", "Name the subject to check against.")
    try:
        dispatch(registry, args, report)
    except RegistryError as exc:
        raise UtilError("REGISTRY_ERROR", EXIT_FAILED,
                        f"The registry answered {exc.status}: {exc.message}",
                        "Check the registry's health and logs.") from None  # fmt: skip


def dispatch(registry: Registry, args: argparse.Namespace, report: Report) -> None:
    if args.check:
        check_schema(registry, args.subject, Path(args.check).expanduser(), args.type, report)
    elif args.subject and not any(c in args.subject for c in "*?"):
        show_subject(registry, args.subject, args.at or "latest", report)
    else:
        list_subjects(registry, args.subject, report)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("subject", nargs="?", help="a subject, or a pattern like 'orders*'")
    parser.add_argument("--at", metavar="VERSION", help="version to show (default latest)")
    parser.add_argument("--check", metavar="FILE", help="test this schema for compatibility")
    parser.add_argument("--type", choices=("AVRO", "PROTOBUF", "JSON"),
                        help="schema type of --check (default by extension)")  # fmt: skip


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Schema registry: subjects, versions and a compatibility check before you register.",
        work,
        argv=argv,
        environ=environ,
        shape="check",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
