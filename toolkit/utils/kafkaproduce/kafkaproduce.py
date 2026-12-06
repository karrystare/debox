"""Kafka produce.

Sends test messages to a Kafka topic from a file or the command line, with keys, headers and
a chosen partition, and waits until the brokers confirm each one (``acks=all``). A file is
either plain lines (one message per line), JSON lines (each line a JSON value, sent compact)
or envelopes (each line ``{"key": ..., "value": ..., "headers": {...}, "partition": n}``).
Every line is checked before the first message goes out, and ``--dry-run`` shows what would
be sent without connecting.

Run it with::

    uv run kafkaproduce.py --topic orders --value '{"id": 1}' --key 1
    uv run kafkaproduce.py --topic orders samples.jsonl --format envelope
    uv run kafkaproduce.py --topic orders samples.txt --dry-run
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

# --- kafka connection block (copied from kafkatail; keep the copies alike) ---
SECURITY = ("plaintext", "ssl", "sasl_plaintext", "sasl_ssl")
MECHANISMS = ("plain", "scram-sha-256", "scram-sha-512")

RULES = (
    (
        r"SASL authentication|Authentication failed|_AUTHENTICATION|SSL handshake",
        "LOGIN_FAILED",
        EXIT_REFUSED,
        "The broker refused the login",
        "Check the KAFKAPRODUCE_USER, _PASSWORD, _MECHANISM and _SECURITY settings.",
    ),
    (
        r"AUTHORIZATION_FAILED|not authorized",
        "DENIED",
        EXIT_REFUSED,
        "The login is not allowed to do this",
        "Ask for the ACLs the README lists.",
    ),
    (
        r"_TRANSPORT|_ALL_BROKERS_DOWN|Timed out|_TIMED_OUT|_RESOLVE|Failed to resolve",
        "CANNOT_CONNECT",
        EXIT_FAILED,
        "No broker answered",
        "Check KAFKAPRODUCE_BOOTSTRAP and KAFKAPRODUCE_SECURITY; try portscan on the brokers.",
    ),
)


def kafka_config(env: Env, timeout: float) -> dict[str, Any]:
    env.require("KAFKAPRODUCE_BOOTSTRAP")
    user = env.get("KAFKAPRODUCE_USER")
    security = env.choice("KAFKAPRODUCE_SECURITY", SECURITY, "sasl_ssl" if user else "plaintext")
    mechanism = env.choice("KAFKAPRODUCE_MECHANISM", MECHANISMS, "plain")
    config: dict[str, Any] = {
        "bootstrap.servers": env.text("KAFKAPRODUCE_BOOTSTRAP"),
        "security.protocol": security.upper(),
        "client.id": f"debox-kit-{SCRIPT_NAME}",
        "socket.timeout.ms": int(timeout * 1000),
    }
    if security.startswith("sasl"):
        env.require("KAFKAPRODUCE_USER", "KAFKAPRODUCE_PASSWORD")
        config |= {
            "sasl.mechanism": mechanism.upper(),
            "sasl.username": user,
            "sasl.password": env.secret("KAFKAPRODUCE_PASSWORD"),
        }
    elif user:
        raise bad_input(
            "BAD_SETTING",
            f"KAFKAPRODUCE_USER is set but KAFKAPRODUCE_SECURITY={security} has no login.",
        )
    if security in ("ssl", "sasl_ssl"):
        ca = env.path("KAFKAPRODUCE_CA", must_exist=True)
        cert = env.path("KAFKAPRODUCE_CLIENT_CERT", must_exist=True)
        key = env.path("KAFKAPRODUCE_CLIENT_KEY", must_exist=True)
        if ca:
            config["ssl.ca.location"] = str(ca)
        if bool(cert) != bool(key):
            raise bad_input("MISSING_SETTING", "Set both KAFKAPRODUCE_CLIENT_CERT and _CLIENT_KEY.")
        if cert and key:
            config |= {"ssl.certificate.location": str(cert), "ssl.key.location": str(key)}
            password = env.secret("KAFKAPRODUCE_CLIENT_KEY_PASSWORD")
            if password:
                config["ssl.key.password"] = password
        if not env.boolean("KAFKAPRODUCE_VERIFY", True):
            config |= {
                "enable.ssl.certificate.verification": False,
                "ssl.endpoint.identification.algorithm": "none",
            }
    return config


def kafka_admin() -> Any:
    """confluent_kafka.admin (a submodule the package does not import on its own)."""
    need("confluent_kafka")
    return importlib.import_module("confluent_kafka.admin")


def wait(future: Any, timeout: float) -> Any:
    """A confluent_kafka future's result; its KafkaException carries the broker's error name."""
    return future.result(timeout=timeout)


# --- kafka connection block: end ---


FORMATS = ("lines", "jsonl", "envelope")
MAX_MESSAGES = 100_000
SHOWN = 1000  # deliveries kept in the JSON result

EXAMPLES = (
    ("uv run kafkaproduce.py --topic orders --value '{\"id\": 1}' --key 1", "one message"),
    ("uv run kafkaproduce.py --topic orders samples.jsonl --format envelope", "keys and headers"),
    ("uv run kafkaproduce.py --topic orders samples.txt --count 100", "the file 100 times"),
    ("uv run kafkaproduce.py --topic orders samples.txt --dry-run", "check, send nothing"),
)

ERRORS = (
    ("MISSING_SETTING", 2, "KAFKAPRODUCE_BOOTSTRAP or the topic is not set.", "Edit .env."),
    ("MISSING_INPUT", 2, "No file and no --value.", "Name a file or use --value."),
    ("FILE_NOT_FOUND", 2, "The file does not exist.", "Check the path."),
    ("BAD_LINE", 2, "A line of the file cannot be read; nothing was sent.", "Fix that line."),
    ("TOO_MANY", 2, f"More than {MAX_MESSAGES} messages.", "Lower --count or split the file."),
    ("NO_TOPIC", 2, "The topic does not exist.", "Check the name (topics are not auto-created)."),
    ("NOT_DELIVERED", 1, "Some messages were not confirmed.", "See the errors per message."),
    ("LOGIN_FAILED", 3, "The broker refused the login.", "Check user, password and mechanism."),
    ("DENIED", 3, "The login may not write to the topic.", "Ask for Write on the topic."),
    ("CANNOT_CONNECT", 1, "No broker answered.", "Check bootstrap, security and the firewall."),
)


@dataclass
class Message:
    value: bytes | None
    key: bytes | None = None
    headers: dict[str, str] = field(default_factory=dict)
    partition: int | None = None
    line: int = 0


def encode(value: Any) -> bytes | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value.encode("utf-8")
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def parse_headers(items: list[str]) -> dict[str, str]:
    headers = {}
    for item in items:
        name, sep, value = item.partition("=")
        if not sep or not name.strip():
            raise bad_input("BAD_SETTING", f"--header {item!r} is not name=value.")
        headers[name.strip()] = value
    return headers


def from_envelope(data: Any, number: int) -> Message:
    if not isinstance(data, dict) or "value" not in data:
        raise bad_input(
            "BAD_LINE",
            f'Line {number}: an envelope needs a "value".',
            'e.g. {"key": "1", "value": {"id": 1}, "headers": {"source": "test"}}',
        )
    unknown = set(data) - {"key", "value", "headers", "partition"}
    headers = data.get("headers") or {}
    partition = data.get("partition")
    if unknown or not isinstance(headers, dict) or not (
            partition is None or (isinstance(partition, int) and partition >= 0)):  # fmt: skip
        raise bad_input("BAD_LINE", f"Line {number}: use only key, value, headers (an object) "
                        "and partition (a number).")  # fmt: skip
    return Message(
        encode(data["value"]),
        encode(data.get("key")),
        {str(k): str(v) for k, v in headers.items()},
        partition,
        number,
    )


def read_messages(text: str, kind: str) -> list[Message]:
    messages = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if kind == "lines":
            messages.append(Message(line.encode("utf-8"), line=number))
            continue
        try:
            data = json.loads(line)
        except ValueError as exc:
            raise bad_input("BAD_LINE", f"Line {number} is not JSON: {exc.msg}.",
                            "Nothing was sent.") from None  # fmt: skip
        messages.append(from_envelope(data, number) if kind == "envelope"
                        else Message(encode(data), line=number))  # fmt: skip
    return messages


def file_format(path: Path, given: str | None) -> str:
    if given:
        return given
    return "jsonl" if path.suffix.lower() in (".jsonl", ".ndjson") else "lines"


def build(ctx: Ctx) -> list[Message]:
    env, args = ctx.env, ctx.args
    key, headers = encode(args.key), parse_headers(args.header or [])
    if args.count < 1:
        raise bad_input("BAD_SETTING", "--count must be 1 or more.")
    if args.value is not None:
        messages = [Message(encode(args.value))]
    else:
        name = args.file or env.text("KAFKAPRODUCE_FILE")
        if not name:
            raise bad_input("MISSING_INPUT", "Name a file or use --value.")
        path = Path(name).expanduser()
        if not path.is_file():
            raise bad_input("FILE_NOT_FOUND", f"{path} does not exist.")
        messages = read_messages(path.read_text(encoding="utf-8-sig"),
                                 file_format(path, args.format))  # fmt: skip
    for message in messages:
        message.key = message.key if message.key is not None else key
        message.headers = headers | message.headers
        if args.partition is not None and message.partition is None:
            message.partition = args.partition
    total = len(messages) * args.count
    if not messages:
        raise bad_input("MISSING_INPUT", "The file holds no messages.")
    if total > MAX_MESSAGES:
        raise bad_input("TOO_MANY", f"{total} messages is more than {MAX_MESSAGES}.")
    return messages * args.count


def make_producer(config: dict[str, Any]) -> Any:
    return need("confluent_kafka").Producer(config)


def check_topic(producer: Any, topic: str, timeout: float) -> None:
    # Asking for one topic by name makes brokers with auto.create.topics.enable create it.
    metadata = producer.list_topics(timeout=timeout)
    found = metadata.topics.get(topic)
    error = found.error if found is not None else None
    if found is None or (error is not None and "UNKNOWN_TOPIC" in str(error.name())):
        raise bad_input("NO_TOPIC", f"Topic {topic} does not exist.",
                        "kafkaproduce never creates topics.")  # fmt: skip
    if error is not None:
        raise UtilError("DENIED" if "AUTHORIZATION" in str(error.name()) else "TOPIC_ERROR",
                        EXIT_REFUSED, f"Topic {topic}: {error.str()}",
                        "Ask for Write and Describe on the topic.")  # fmt: skip


def preview(data: bytes | None, width: int = 60) -> str:
    text = "null" if data is None else data.decode("utf-8", "replace")
    return text if len(text) <= width else text[: width - 3] + "..."


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    topic = args.topic or env.text("KAFKAPRODUCE_TOPIC")
    if not topic:
        raise bad_input("MISSING_SETTING", "Name the topic (--topic or KAFKAPRODUCE_TOPIC).")
    messages = build(ctx)
    if args.dry_run:
        for m in messages[:20]:
            report.say(f"line {m.line}: key={preview(m.key, 20)} {preview(m.value)}")
        report.result.update({"topic": topic, "dry_run": True, "messages": len(messages)})
        report.say(f"{len(messages)} messages would go to {topic}; nothing was sent.")
        return
    timeout = env.seconds("KAFKAPRODUCE_TIMEOUT", 15.0)
    config = kafka_config(env, timeout) | {"acks": "all",
                                           "message.timeout.ms": int(timeout * 1000)}  # fmt: skip
    producer = make_producer(config)
    check_topic(producer, topic, timeout)
    done: list[dict[str, Any]] = []

    def delivered(error: Any, message: Any) -> None:
        if error is not None:
            done.append({"error": error.str() if hasattr(error, "str") else str(error)})
        else:
            done.append({"partition": message.partition(), "offset": message.offset()})

    started = time.perf_counter()
    for m in messages:
        extra = {"partition": m.partition} if m.partition is not None else {}
        producer.produce(topic, value=m.value, key=m.key, headers=list(m.headers.items()) or None,
                         on_delivery=delivered, **extra)  # fmt: skip
        producer.poll(0)
    left = producer.flush(timeout)
    seconds = time.perf_counter() - started
    failed = [d for d in done if "error" in d]
    ok = len(done) - len(failed)
    for d in done[:20]:
        report.say(f"  {d['error']}" if "error" in d else f"  p{d['partition']}@{d['offset']}")
    report.say(f"{ok} of {len(messages)} messages confirmed on {topic} in {seconds:.2f} s.")
    for error in sorted({d["error"] for d in failed}):
        report.warn(error)
    report.result.update({"topic": topic, "sent": ok, "failed": len(failed) + left,
                          "seconds": round(seconds, 3), "deliveries": done[:SHOWN]})  # fmt: skip
    if any("authoriz" in d["error"].lower() for d in failed):
        raise UtilError("DENIED", EXIT_REFUSED, f"The login may not write to {topic}.",
                        "Ask for Write on the topic.")  # fmt: skip
    if failed or left:
        raise UtilError("NOT_DELIVERED", EXIT_FAILED,
                        f"{len(failed) + left} of {len(messages)} messages not confirmed.",
                        "See the warnings.")  # fmt: skip


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", nargs="?", help="messages, one per line (KAFKAPRODUCE_FILE)")
    parser.add_argument("--topic", help="topic to write to (KAFKAPRODUCE_TOPIC)")
    parser.add_argument("--value", help="send this one message instead of a file")
    parser.add_argument("--key", help="key for every message (envelopes may set their own)")
    parser.add_argument("--header", action="append", help="name=value header (repeat)")
    parser.add_argument("--partition", type=int, help="partition (default: by key)")
    parser.add_argument("--format", choices=FORMATS, help="file format (default by extension)")
    parser.add_argument("--count", type=int, default=1, help="send everything this many times")
    parser.add_argument("--dry-run", action="store_true", help="check and show, send nothing")


def check_offline(report: Report) -> None:
    kafka = need("confluent_kafka")
    assert read_messages('{"value": 1, "key": "k"}', "envelope")[0].key == b"k"
    report.say(f"confluent-kafka {kafka.version()[0]}: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Kafka produce: send test messages with keys and headers, confirmed by the brokers.",
        work,
        argv=argv,
        environ=environ,
        shape="check",
        add_arguments=add_arguments,
        self_check=check_offline,
        rules=RULES,
    )


if __name__ == "__main__":
    sys.exit(main())
