"""Queue depth.

Lists the queues of a broker with the messages waiting in each, the messages delivered but
not yet acknowledged (in flight) and the number of consumers. Reads RabbitMQ through its
management API, ActiveMQ Classic and Artemis through the web console's Jolokia endpoint, and
Amazon SQS through the AWS API. ``--warn N`` fails when a queue has N or more messages
waiting, and ``--require-consumers`` when a queue has messages but no one reading it, so it
can sit in a scheduler. Read-only: nothing is consumed.

Run it with::

    uv run queuedepth.py
    uv run queuedepth.py "orders.*" --warn 1000 --require-consumers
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

TYPES = ("rabbitmq", "activemq", "artemis", "sqs")
RABBIT_COLUMNS = (
    "name,vhost,state,messages_ready,messages_unacknowledged,consumers,"
    "message_stats.publish_details.rate,message_stats.deliver_get_details.rate"
)
CLASSIC_MBEAN = (
    "org.apache.activemq:type=Broker,brokerName=*,destinationType=Queue,destinationName=*"
)
CLASSIC_ATTRS = ("QueueSize", "InFlightCount", "ConsumerCount", "EnqueueCount", "DequeueCount")
ARTEMIS_MBEAN = (
    "org.apache.activemq.artemis:broker=*,component=addresses,address=*,"
    "subcomponent=queues,routing-type=*,queue=*"
)
ARTEMIS_ATTRS = (
    "MessageCount",
    "DeliveringCount",
    "ConsumerCount",
    "MessagesAdded",
    "MessagesAcknowledged",
)
SQS_ATTRS = (
    "ApproximateNumberOfMessages",
    "ApproximateNumberOfMessagesNotVisible",
    "ApproximateNumberOfMessagesDelayed",
)
_OBJECT_KEY = re.compile(r'([\w.-]+)=("(?:[^"\\]|\\.)*"|[^,]*)')

RULES = (
    (r"NoCredentialsError|Unable to locate credentials", "NO_CREDENTIALS", EXIT_INPUT,
     "No AWS credentials were found.", "Set AWS_PROFILE, or AWS_ACCESS_KEY_ID and _SECRET."),
    (r"NoRegionError|must specify a region", "MISSING_SETTING", EXIT_INPUT,
     "No AWS region is set.", "Set QUEUEDEPTH_REGION or AWS_REGION."),
    (r"InvalidClientTokenId|SignatureDoesNotMatch|UnrecognizedClient|ExpiredToken",
     "LOGIN_FAILED", EXIT_REFUSED, "AWS refused the credentials.", "Check the keys or profile."),
    (r"AccessDenied|not authorized", "DENIED", EXIT_REFUSED,
     "The credentials may not read SQS.", "Allow sqs:ListQueues and sqs:GetQueueAttributes."),
    (r"EndpointConnectionError|ConnectTimeout|ReadTimeout", "UNREACHABLE", EXIT_FAILED,
     "AWS did not answer.", "Check the region, QUEUEDEPTH_URL and the proxy."),
)  # fmt: skip

EXAMPLES = (
    ("uv run queuedepth.py", "every queue, deepest first"),
    ('uv run queuedepth.py "orders.*" --hide-empty', "a family of queues with messages"),
    ("uv run queuedepth.py --warn 1000 --require-consumers", "fail when a queue backs up"),
)

ERRORS = (
    ("MISSING_SETTING", 2, "QUEUEDEPTH_TYPE or QUEUEDEPTH_URL is not set.", "Edit .env."),
    ("NO_VHOST", 2, "The RabbitMQ virtual host does not exist.", "Check QUEUEDEPTH_VHOST."),
    ("NO_CREDENTIALS", 2, "No AWS credentials were found.", "Set AWS_PROFILE or keys."),
    ("NOT_FOUND", 2, "The URL has no management API or Jolokia.", "Check QUEUEDEPTH_URL."),
    ("LOGIN_FAILED", 3, "The broker refused the login.", "Check user and password."),
    ("DENIED", 3, "The login may not read queues.", "RabbitMQ: the monitoring tag."),
    ("UNREACHABLE", 1, "The broker did not answer.", "Check the URL and the firewall."),
    ("DEPTH", 1, "A queue is at or over --warn.", "See the queues marked."),
    ("NO_CONSUMERS", 1, "A queue has messages and no consumers.", "Start its consumers."),
)


@dataclass
class Queue:
    name: str
    scope: str  # vhost, broker or region
    waiting: int
    in_flight: int
    consumers: int | None  # SQS does not know its consumers
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class Conn:
    kind: str
    url: str
    user: str | None
    password: str | None
    vhost: str | None
    region: str | None
    ca: Path | None
    verify: bool
    timeout: float


def conn_from(env: Env, kind: str | None) -> Conn:
    chosen = kind or env.choice("QUEUEDEPTH_TYPE", ("", *TYPES), "")
    if not chosen:
        raise bad_input("MISSING_SETTING", "Set QUEUEDEPTH_TYPE (rabbitmq, activemq, artemis, "
                        "sqs) or pass --type.", "Edit .env.")  # fmt: skip
    url = env.text("QUEUEDEPTH_URL").rstrip("/")
    if chosen != "sqs" and not url:
        raise bad_input("MISSING_SETTING", "Set QUEUEDEPTH_URL.", "Edit .env.")
    if url and not re.match(r"https?://", url, re.IGNORECASE):
        raise bad_input("BAD_SETTING", "QUEUEDEPTH_URL must start with http:// or https://.")
    user, password = env.get("QUEUEDEPTH_USER"), env.secret("QUEUEDEPTH_PASSWORD")
    return Conn(
        chosen,
        url,
        user,
        password,
        env.get("QUEUEDEPTH_VHOST"),
        env.get("QUEUEDEPTH_REGION"),
        env.path("QUEUEDEPTH_CA", must_exist=True),
        env.boolean("QUEUEDEPTH_VERIFY", True),
        env.seconds("QUEUEDEPTH_TIMEOUT", 15.0),
    )


# --- HTTP (RabbitMQ and Jolokia) ---


def open_url(request: urllib.request.Request, timeout: float, context: ssl.SSLContext) -> Any:
    return urllib.request.urlopen(request, timeout=timeout, context=context)  # noqa: S310


def http_json(conn: Conn, url: str, body: Any = None) -> Any:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(url, data=data, method="POST" if data else "GET")
    request.add_header("Accept", "application/json")
    if data is not None:
        request.add_header("Content-Type", "application/json")
        # Jolokia in ActiveMQ and Artemis refuses requests whose Origin it does not trust.
        request.add_header("Origin", re.match(r"https?://[^/]+", url, re.IGNORECASE).group(0))
    if conn.user and conn.password:
        token = base64.b64encode(f"{conn.user}:{conn.password}".encode()).decode("ascii")
        request.add_header("Authorization", f"Basic {token}")
    context = ssl.create_default_context(cafile=str(conn.ca) if conn.ca else None)
    if not conn.verify:
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    try:
        with open_url(request, conn.timeout, context) as response:
            return json.loads(response.read().decode("utf-8") or "null")
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            raise UtilError("LOGIN_FAILED", EXIT_REFUSED, "The broker refused the login (401).",
                            "Check QUEUEDEPTH_USER and _PASSWORD; RabbitMQ also needs the "
                            "monitoring or management tag.") from None  # fmt: skip
        if exc.code == 403:
            raise UtilError("DENIED", EXIT_REFUSED, "The broker answered 403.",
                            "Give the login read access to the queues.") from None  # fmt: skip
        if exc.code == 404:
            raise bad_input("NOT_FOUND", f"Nothing at {url} (404).",
                            "Check QUEUEDEPTH_URL and QUEUEDEPTH_VHOST.") from None  # fmt: skip
        raise UtilError("BROKER_ERROR", EXIT_FAILED, f"The broker answered {exc.code}.",
                        "Check the broker's logs.") from None  # fmt: skip
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise UtilError("UNREACHABLE", EXIT_FAILED, f"The broker did not answer ({reason}).",
                        "Check QUEUEDEPTH_URL and the firewall.") from None  # fmt: skip


def rabbitmq(conn: Conn) -> list[Queue]:
    vhost = urllib.parse.quote(conn.vhost, safe="") if conn.vhost else ""
    url = f"{conn.url}/api/queues" + (f"/{vhost}" if vhost else "") + f"?columns={RABBIT_COLUMNS}"
    try:
        rows = http_json(conn, url)
    except UtilError as exc:
        if exc.code == "NOT_FOUND" and conn.vhost:
            raise bad_input("NO_VHOST", f"There is no virtual host {conn.vhost!r}.",
                            "Check QUEUEDEPTH_VHOST.") from None  # fmt: skip
        raise
    queues = []
    for row in rows or []:
        stats = row.get("message_stats") or {}
        queues.append(Queue(
            str(row.get("name")), str(row.get("vhost", "/")), int(row.get("messages_ready") or 0),
            int(row.get("messages_unacknowledged") or 0), int(row.get("consumers") or 0),
            {"state": row.get("state"),
             "publish_rate": (stats.get("publish_details") or {}).get("rate"),
             "deliver_rate": (stats.get("deliver_get_details") or {}).get("rate")},
        ))  # fmt: skip
    return queues


def object_keys(name: str) -> dict[str, str]:
    """``org.apache.activemq.artemis:broker="b",queue="q"`` -> {"broker": "b", "queue": "q"}."""
    _, _, props = name.partition(":")
    return {key: value.strip('"') for key, value in _OBJECT_KEY.findall(props)}


def jolokia_url(conn: Conn) -> str:
    if conn.url.rstrip("/").endswith("jolokia"):
        return conn.url.rstrip("/") + "/"
    return conn.url + ("/console/jolokia/" if conn.kind == "artemis" else "/api/jolokia/")


def jolokia(conn: Conn) -> list[Queue]:
    artemis = conn.kind == "artemis"
    mbean, attrs = (ARTEMIS_MBEAN, ARTEMIS_ATTRS) if artemis else (CLASSIC_MBEAN, CLASSIC_ATTRS)
    answer = http_json(conn, jolokia_url(conn), {"type": "read", "mbean": mbean,
                                                 "attribute": list(attrs)})  # fmt: skip
    status = int(answer.get("status") or 0) if isinstance(answer, dict) else 0
    if status == 404 or (status == 200 and not answer.get("value")):
        return []  # no queues yet
    if status in (401, 403):
        raise UtilError("DENIED", EXIT_REFUSED, "Jolokia refused the read.",
                        "Give the login the console's viewer or admin role.")  # fmt: skip
    if status != 200:
        raise UtilError("BROKER_ERROR", EXIT_FAILED, f"Jolokia answered {status}: "
                        f"{first(answer.get('error'))}", "Check the broker's logs.")  # fmt: skip
    queues = []
    for name, values in answer["value"].items():
        keys = object_keys(name)
        values = values or {}
        if artemis:
            waiting = int(values.get("MessageCount") or 0)
            in_flight = int(values.get("DeliveringCount") or 0)
            queues.append(
                Queue(
                    keys.get("queue", "?"),
                    keys.get("broker", ""),
                    max(0, waiting - in_flight),
                    in_flight,
                    int(values.get("ConsumerCount") or 0),
                    {
                        "address": keys.get("address"),
                        "added": values.get("MessagesAdded"),
                        "acknowledged": values.get("MessagesAcknowledged"),
                    },
                )
            )
        else:
            queues.append(Queue(keys.get("destinationName", "?"), keys.get("brokerName", ""),
                                int(values.get("QueueSize") or 0),
                                int(values.get("InFlightCount") or 0),
                                int(values.get("ConsumerCount") or 0),
                                {"enqueued": values.get("EnqueueCount"),
                                 "dequeued": values.get("DequeueCount")}))  # fmt: skip
    return queues


def first(text: Any) -> str:
    lines = str(text or "").strip().splitlines()
    return lines[0][:200] if lines else ""


# --- SQS ---


def sqs_client(conn: Conn) -> Any:
    boto3 = need("boto3")
    config = need("botocore.config").Config(
        connect_timeout=conn.timeout, read_timeout=conn.timeout, retries={"max_attempts": 2}
    )
    return boto3.client("sqs", region_name=conn.region, endpoint_url=conn.url or None,
                        config=config)  # fmt: skip


def sqs(conn: Conn, pattern: str | None) -> list[Queue]:
    client = sqs_client(conn)
    prefix = re.split(r"[*?\[]", pattern)[0] if pattern else ""
    urls: list[str] = []
    for page in client.get_paginator("list_queues").paginate(
            **({"QueueNamePrefix": prefix} if prefix else {})):  # fmt: skip
        urls.extend(page.get("QueueUrls") or [])
    region = client.meta.region_name or ""
    queues = []
    for url in urls:
        name = url.rstrip("/").rsplit("/", 1)[-1]
        if pattern and not fnmatch.fnmatchcase(name, pattern):
            continue
        attrs = client.get_queue_attributes(QueueUrl=url, AttributeNames=list(SQS_ATTRS))
        values = attrs.get("Attributes") or {}
        queues.append(Queue(name, region, int(values.get(SQS_ATTRS[0], 0)),
                            int(values.get(SQS_ATTRS[1], 0)), None,
                            {"delayed": int(values.get(SQS_ATTRS[2], 0)), "url": url}))  # fmt: skip
    return queues


# --- the check ---


def read_queues(conn: Conn, pattern: str | None) -> list[Queue]:
    if conn.kind == "rabbitmq":
        found = rabbitmq(conn)
    elif conn.kind == "sqs":
        found = sqs(conn, pattern)
    else:
        found = jolokia(conn)
    return [q for q in found if not pattern or fnmatch.fnmatchcase(q.name, pattern)]


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    conn = conn_from(env, args.type)
    queues = read_queues(conn, args.pattern)
    shown = [q for q in queues if q.waiting or q.in_flight or not args.hide_empty]
    shown.sort(key=(lambda q: (q.scope, q.name)) if args.sort == "name"
               else (lambda q: (-q.waiting, -q.in_flight, q.name)))  # fmt: skip
    where = conn.url or f"SQS {conn.region or 'default region'}"
    report.say(f"{conn.kind} at {where}: {len(queues)} queues"
               + (f" matching {args.pattern}" if args.pattern else ""))  # fmt: skip
    over = [q for q in queues if args.warn is not None and q.waiting >= args.warn]
    idle = [q for q in queues if q.waiting and q.consumers == 0]
    if shown:
        width = max(12, *(len(q.name) for q in shown))
        report.say(f"  {'queue':<{width}}  {'waiting':>9}  {'in flight':>9}  {'consumers':>9}")
    for q in shown:
        notes = []
        if q in over:
            notes.append(f"over {args.warn}")
        if q in idle:
            notes.append("no consumer")
        consumers = "-" if q.consumers is None else str(q.consumers)
        report.say(f"  {q.name:<{width}}  {q.waiting:>9}  {q.in_flight:>9}  {consumers:>9}"
                   + (f"  {', '.join(notes)}" if notes else ""))  # fmt: skip
    if args.hide_empty and len(shown) < len(queues):
        report.say(f"  ({len(queues) - len(shown)} empty queues hidden)")
    report.say(f"total {sum(q.waiting for q in queues)} waiting, "
               f"{sum(q.in_flight for q in queues)} in flight")  # fmt: skip
    report.result.update({"type": conn.kind, "queues": [
        {"name": q.name, "scope": q.scope, "waiting": q.waiting, "in_flight": q.in_flight,
         "consumers": q.consumers, **q.extra} for q in shown],
        "count": len(queues), "over_warn": [q.name for q in over],
        "without_consumers": [q.name for q in idle]})  # fmt: skip
    if over:
        raise UtilError("DEPTH", EXIT_FAILED, f"{len(over)} queues have {args.warn} or more "
                        f"messages waiting: {', '.join(q.name for q in over[:10])}.",
                        "Check their consumers.")  # fmt: skip
    if args.require_consumers and idle:
        raise UtilError("NO_CONSUMERS", EXIT_FAILED, f"{len(idle)} queues have messages and no "
                        f"consumers: {', '.join(q.name for q in idle[:10])}.",
                        "Start their consumers.")  # fmt: skip


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("pattern", nargs="?", help="queue name or pattern like 'orders.*'")
    parser.add_argument("--type", choices=TYPES, help="broker type (default QUEUEDEPTH_TYPE)")
    parser.add_argument("--warn", type=int, metavar="N", help="fail when N or more wait")
    parser.add_argument("--require-consumers", action="store_true",
                        help="fail when a queue has messages and no consumers")  # fmt: skip
    parser.add_argument("--hide-empty", action="store_true", help="leave out empty queues")
    parser.add_argument("--sort", choices=("depth", "name"), default="depth",
                        help="deepest first (default) or by name")  # fmt: skip


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Queue depth: waiting, in-flight and consumers per queue (RabbitMQ, ActiveMQ, SQS).",
        work,
        argv=argv,
        environ=environ,
        shape="check",
        add_arguments=add_arguments,
        rules=RULES,
    )


if __name__ == "__main__":
    sys.exit(main())
