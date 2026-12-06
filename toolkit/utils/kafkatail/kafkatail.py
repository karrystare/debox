"""Kafka tail.

Prints the messages on a Kafka topic, so "did my event arrive, and what did it look like?"
takes one command. Start from the beginning, the end, the last N messages per partition, an
offset, a point in time or an age such as 15m (minutes ago); keep only messages that contain
some text or whose JSON field has a value; and see each message's partition, offset, time,
key, headers and value. JSON is pretty printed, and Avro in the Confluent wire format is
decoded with the schema from your Schema Registry. Read-only: it joins with a throwaway
consumer group and never commits an offset, so it cannot move any real consumer.

Run it with::

    uv run kafkatail.py orders
    uv run kafkatail.py orders --from 15m --where status=FAILED
    uv run kafkatail.py orders --from end --follow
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
import io  # noqa: E402
import logging  # noqa: E402
import ssl  # noqa: E402
import struct  # noqa: E402
import urllib.request  # noqa: E402
import uuid  # noqa: E402
from datetime import UTC, datetime, timedelta  # noqa: E402

SECURITY = ("plaintext", "ssl", "sasl_plaintext", "sasl_ssl")
MECHANISMS = ("plain", "scram-sha-256", "scram-sha-512")
_AGE = re.compile(r"^-?(\d+)([smhd])$")
_AGE_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}

EXAMPLES = (
    ("uv run kafkatail.py orders", "the last 10 messages of each partition"),
    ("uv run kafkatail.py orders --from 15m --where status=FAILED", "recent failures only"),
    ("uv run kafkatail.py orders --from 2026-12-05T08:00:00Z --max 5", "from a point in time"),
    ("uv run kafkatail.py orders --partitions 2 --from 41870 --max 1", "one message by offset"),
    ("uv run kafkatail.py orders --from end --follow", "wait for new messages (Ctrl+C stops)"),
)

ERRORS = (
    ("MISSING_INPUT", 2, "No topic given.", "uv run kafkatail.py <topic> (or KAFKATAIL_TOPIC)"),
    ("MISSING_SETTING", 2, "KAFKATAIL_BOOTSTRAP (or a login value) is not set.", "Edit .env."),
    (
        "BAD_FROM",
        2,
        "--from is not a position this utility knows.",
        "Use beginning, end, end-N, an offset, an ISO time or an age like 15m.",
    ),
    ("NO_TOPIC", 2, "The topic does not exist (or this login cannot see it).", "Check the name."),
    ("NO_PARTITION", 2, "A partition in --partitions does not exist.", "The message lists them."),
    ("LOGIN_FAILED", 3, "The broker refused the login.", "Check user, password and mechanism."),
    ("DENIED", 3, "The login may not read this topic.", "Ask for Read and Describe on the topic."),
    ("CANNOT_CONNECT", 1, "No broker answered.", "Check bootstrap, security and the firewall."),
)

RULES = (
    (
        r"SASL authentication|Authentication failed|_AUTHENTICATION|SSL handshake",
        "LOGIN_FAILED",
        EXIT_REFUSED,
        "The broker refused the login",
        "Check KAFKATAIL_USER, KAFKATAIL_PASSWORD, KAFKATAIL_MECHANISM and KAFKATAIL_SECURITY.",
    ),
    (
        r"AUTHORIZATION_FAILED|not authorized",
        "DENIED",
        EXIT_REFUSED,
        "The login may not read this topic",
        "Ask for Read and Describe on the topic.",
    ),
    (
        r"_TRANSPORT|_ALL_BROKERS_DOWN|Timed out|_TIMED_OUT|_RESOLVE|Failed to resolve",
        "CANNOT_CONNECT",
        EXIT_FAILED,
        "No broker answered",
        "Check KAFKATAIL_BOOTSTRAP and KAFKATAIL_SECURITY; try portscan on the brokers.",
    ),
)


def consumer_config(env: Env, timeout: float) -> dict[str, Any]:
    env.require("KAFKATAIL_BOOTSTRAP")
    user = env.get("KAFKATAIL_USER")
    security = env.choice("KAFKATAIL_SECURITY", SECURITY, "sasl_ssl" if user else "plaintext")
    mechanism = env.choice("KAFKATAIL_MECHANISM", MECHANISMS, "plain")
    config: dict[str, Any] = {
        "bootstrap.servers": env.text("KAFKATAIL_BOOTSTRAP"),
        "security.protocol": security.upper(),
        "group.id": f"kit-kafkatail-{uuid.uuid4().hex[:12]}",
        "client.id": "debox-kit-kafkatail",
        "enable.auto.commit": False,
        "enable.auto.offset.store": False,
        "auto.offset.reset": "earliest",
        "socket.timeout.ms": int(timeout * 1000),
        "session.timeout.ms": max(6000, int(timeout * 1000)),
    }
    if security.startswith("sasl"):
        env.require("KAFKATAIL_USER", "KAFKATAIL_PASSWORD")
        config |= {
            "sasl.mechanism": mechanism.upper(),
            "sasl.username": user,
            "sasl.password": env.secret("KAFKATAIL_PASSWORD"),
        }
    elif user:
        raise bad_input(
            "BAD_SETTING", f"KAFKATAIL_USER is set but KAFKATAIL_SECURITY={security} has no login."
        )
    if security in ("ssl", "sasl_ssl"):
        ca = env.path("KAFKATAIL_CA", must_exist=True)
        cert = env.path("KAFKATAIL_CLIENT_CERT", must_exist=True)
        key = env.path("KAFKATAIL_CLIENT_KEY", must_exist=True)
        if ca:
            config["ssl.ca.location"] = str(ca)
        if bool(cert) != bool(key):
            raise bad_input("MISSING_SETTING", "Set both KAFKATAIL_CLIENT_CERT and _CLIENT_KEY.")
        if cert and key:
            config |= {"ssl.certificate.location": str(cert), "ssl.key.location": str(key)}
            password = env.secret("KAFKATAIL_CLIENT_KEY_PASSWORD")
            if password:
                config["ssl.key.password"] = password
        if not env.boolean("KAFKATAIL_VERIFY", True):
            config |= {
                "enable.ssl.certificate.verification": False,
                "ssl.endpoint.identification.algorithm": "none",
            }
    return config


def make_consumer(config: dict[str, Any]) -> Any:
    return need("confluent_kafka").Consumer(config)


def fetch_schema(url: str, schema_id: int, auth: tuple[str, str] | None, ca: Path | None) -> Any:
    """The Avro schema for ``schema_id`` from a Confluent-compatible Schema Registry."""
    request = urllib.request.Request(f"{url.rstrip('/')}/schemas/ids/{schema_id}")
    if auth:
        token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
        request.add_header("Authorization", f"Basic {token}")
    context = ssl.create_default_context(cafile=str(ca) if ca else None)
    with urllib.request.urlopen(request, timeout=15, context=context) as response:  # noqa: S310
        return json.loads(json.loads(response.read().decode("utf-8"))["schema"])


@dataclass
class Decoder:
    registry: str | None
    auth: tuple[str, str] | None
    ca: Path | None
    report: Report
    schemas: dict[int, Any] = field(default_factory=dict)
    warned: bool = False

    def decode(self, raw: bytes | None) -> dict[str, Any]:
        if raw is None:
            return {"format": "null", "value": None}
        if len(raw) > 5 and raw[0] == 0:
            schema_id = struct.unpack(">I", raw[1:5])[0]
            if not self.registry:
                if not self.warned:
                    self.report.warn(
                        "Avro messages found; set KAFKATAIL_REGISTRY_URL to decode them."
                    )
                    self.warned = True
                return {"format": "avro?", "schema_id": schema_id, "value": raw.hex()}
            fastavro = need("fastavro")
            if schema_id not in self.schemas:
                schema = fetch_schema(self.registry, schema_id, self.auth, self.ca)
                self.schemas[schema_id] = fastavro.parse_schema(schema)
            value = fastavro.schemaless_reader(io.BytesIO(raw[5:]), self.schemas[schema_id])
            return {"format": "avro", "schema_id": schema_id, "value": value}
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return {"format": "binary", "value": raw.hex()}
        if "\x00" in text:
            return {"format": "binary", "value": raw.hex()}
        try:
            return {"format": "json", "value": json.loads(text)}
        except ValueError:
            return {"format": "text", "value": text}


def start_offsets(
    consumer: Any, topic: str, partitions: list[int], start: str, timeout: float
) -> dict[int, tuple[int, int]]:
    """partition -> (first offset to read, high watermark when we started)."""
    tp = need("confluent_kafka").TopicPartition
    marks = {p: consumer.get_watermark_offsets(tp(topic, p), timeout=timeout) for p in partitions}
    text = start.strip().lower()
    when: datetime | None = None
    if text in ("beginning", "earliest"):
        return {p: (low, high) for p, (low, high) in marks.items()}
    if text in ("end", "latest"):
        return {p: (high, high) for p, (low, high) in marks.items()}
    if match := re.fullmatch(r"end-(\d+)", text):
        back = int(match.group(1))
        return {p: (max(low, high - back), high) for p, (low, high) in marks.items()}
    if re.fullmatch(r"\d+", text):
        return {p: (min(max(int(text), low), high), high) for p, (low, high) in marks.items()}
    if match := _AGE.match(text):
        when = datetime.now(UTC) - timedelta(**{_AGE_UNITS[match.group(2)]: int(match.group(1))})
    else:
        try:
            when = datetime.fromisoformat(start.strip().replace("Z", "+00:00"))
        except ValueError:
            raise bad_input(
                "BAD_FROM",
                f"Cannot read --from {start!r}.",
                "Use beginning, end, end-N, an offset, an ISO time or an age like 15m.",
            ) from None
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
    stamp = int(when.timestamp() * 1000)
    found = consumer.offsets_for_times([tp(topic, p, stamp) for p in partitions], timeout=timeout)
    result: dict[int, tuple[int, int]] = {}
    for item in found:
        low, high = marks[item.partition]
        result[item.partition] = (high if item.offset < 0 else item.offset, high)
    return result


def lookup(value: Any, path: str) -> Any:
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def matches(entry: dict[str, Any], grep: str | None, where: list[tuple[str, str]]) -> bool:
    if grep:
        text = json.dumps([entry.get("key"), entry["value"]], default=str, ensure_ascii=False)
        if grep.lower() not in text.lower():
            return False
    for path, wanted in where:
        found = lookup(entry["value"], path)
        if found is None or str(found).lower() != wanted.lower():
            return False
    return True


def _text(raw: bytes | None) -> str | None:
    if raw is None:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.hex()


def as_entry(message: Any, decoder: Decoder) -> dict[str, Any]:
    kind, stamp = message.timestamp()
    entry: dict[str, Any] = {
        "partition": message.partition(),
        "offset": message.offset(),
        "timestamp": (
            datetime.fromtimestamp(stamp / 1000, UTC).isoformat(timespec="milliseconds")
            if kind and stamp > 0
            else None
        ),
        "key": _text(message.key()),
        "headers": {k: _text(v) for k, v in (message.headers() or [])},
    }
    entry |= decoder.decode(message.value())
    return entry


def show(entry: dict[str, Any], report: Report) -> None:
    head = f"p{entry['partition']}@{entry['offset']}  {entry['timestamp'] or '-'}"
    if entry["key"] is not None:
        head += f"  key={entry['key']}"
    if entry["headers"]:
        head += "  headers=" + ",".join(f"{k}={v}" for k, v in entry["headers"].items())
    report.say(f"{head}  [{entry['format']}]")
    value = entry["value"]
    if isinstance(value, (dict, list)):
        for line in json.dumps(value, indent=2, ensure_ascii=False, default=str).splitlines():
            report.say(f"  {line}")
    else:
        report.say(f"  {value}")


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    topic = args.topic or env.text("KAFKATAIL_TOPIC")
    if not topic:
        raise bad_input("MISSING_INPUT", "Name a topic.", "uv run kafkatail.py <topic>")
    timeout = env.seconds("KAFKATAIL_TIMEOUT", 10.0)
    limit = args.max if args.max is not None else env.integer("KAFKATAIL_MAX", 100, 1, 1_000_000)
    start = args.start or env.text("KAFKATAIL_FROM", "end-10")
    where: list[tuple[str, str]] = []
    for item in args.where or []:
        path, sep, value = item.partition("=")
        if not sep or not path.strip():
            raise bad_input("BAD_SETTING", f"--where {item!r} must look like field=value.")
        where.append((path.strip(), value.strip()))
    config = consumer_config(env, timeout)
    auth = None
    if env.get("KAFKATAIL_REGISTRY_USER"):
        auth = (
            env.text("KAFKATAIL_REGISTRY_USER"),
            env.secret("KAFKATAIL_REGISTRY_PASSWORD") or "",
        )
    decoder = Decoder(env.get("KAFKATAIL_REGISTRY_URL"), auth, env.path("KAFKATAIL_CA"), report)

    errors: list[str] = []  # librdkafka reports login failures here, not in the exception
    config["error_cb"] = lambda error: errors.append(
        f"{error.name()}: {error.str()}" if hasattr(error, "name") else str(error)
    )
    logger = logging.getLogger("kit.kafkatail")  # librdkafka logs go here, not to stderr
    logger.addHandler(logging.NullHandler())
    logger.propagate = False
    config["logger"] = logger
    consumer = make_consumer(config)
    ctx.stack.callback(consumer.close)
    try:
        metadata = consumer.list_topics(topic, timeout=timeout).topics.get(topic)
    except need("confluent_kafka").KafkaException as exc:
        with contextlib.suppress(Exception):
            consumer.poll(0.2)  # error_cb only runs while polling
        raise RuntimeError("; ".join([*list(dict.fromkeys(errors))[:5], str(exc)])) from None
    if metadata is None or metadata.error is not None:
        detail = metadata.error.str() if metadata is not None else "missing"
        if "authoriz" in detail.lower():
            raise UtilError("DENIED", EXIT_REFUSED, f"No access to topic {topic}: {detail}.")
        raise bad_input("NO_TOPIC", f"Topic {topic} does not exist ({detail}).")
    available = sorted(metadata.partitions)
    wanted_text = args.partitions or env.text("KAFKATAIL_PARTITIONS")
    partitions = available
    if wanted_text:
        try:
            partitions = [int(p) for p in wanted_text.split(",") if p.strip()]
        except ValueError:
            raise bad_input("BAD_SETTING", "Partitions must be numbers, e.g. 0,2.") from None
        missing = [p for p in partitions if p not in available]
        if missing:
            raise bad_input(
                "NO_PARTITION",
                f"No partition {missing} in {topic}; it has {available[0]}-{available[-1]}.",
            )
    positions = start_offsets(consumer, topic, partitions, start, timeout)
    tp = need("confluent_kafka").TopicPartition
    consumer.assign([tp(topic, p, first) for p, (first, _) in positions.items()])
    pending = {p for p, (first, high) in positions.items() if first < high}
    report.say(
        f"{topic}: partitions {','.join(map(str, partitions))}, from {start}, "
        f"{sum(h - f for f, h in positions.values()):,} messages behind the end"
    )
    report.say("")

    messages: list[dict[str, Any]] = []
    seen = 0
    group_warned = False
    idle_since = time.monotonic()
    while len(messages) < limit and (pending or args.follow):
        message = consumer.poll(0.5)
        if message is None:
            if not args.follow and time.monotonic() - idle_since > timeout:
                report.warn(f"No message for {timeout:g} s; stopped before the end.")
                break
            continue
        idle_since = time.monotonic()
        if message.error() is not None:
            error = message.error()
            codes = need("confluent_kafka").KafkaError
            if error.code() == codes._PARTITION_EOF:
                continue
            if error.code() == codes.GROUP_AUTHORIZATION_FAILED:
                # librdkafka looks up the group even for assigned partitions; we never use it.
                if not group_warned:
                    report.warn("No rights on consumer groups; reading without one.")
                    group_warned = True
                continue
            raise need("confluent_kafka").KafkaException(error)
        seen += 1
        partition, offset = message.partition(), message.offset()
        if partition in pending and offset + 1 >= positions[partition][1]:
            pending.discard(partition)
        entry = as_entry(message, decoder)
        if matches(entry, args.grep, where):
            messages.append(entry)
            show(entry, report)
    report.result.update(
        {
            "topic": topic,
            "partitions": partitions,
            "from": start,
            "start_offsets": {str(p): first for p, (first, _) in positions.items()},
            "read": seen,
            "messages": messages,
        }
    )
    if not messages:
        report.warn(
            "No message matched."
            if seen
            else "No message to read; try --from beginning or --follow."
        )
    report.say(f"{len(messages):,} shown of {seen:,} read")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("topic", nargs="?", help="the topic (KAFKATAIL_TOPIC)")
    parser.add_argument(
        "--from",
        dest="start",
        help="beginning, end, end-N, an offset, an ISO time or an age like 15m (default end-10)",
    )
    parser.add_argument("--partitions", help="partitions to read, e.g. 0,2 (default all)")
    parser.add_argument("--max", type=int, help="messages to print at most (default 100)")
    parser.add_argument("--grep", help="keep messages whose key or value contains this text")
    parser.add_argument(
        "--where", action="append", help="keep messages whose JSON/Avro field equals a value"
    )
    parser.add_argument("--follow", action="store_true", help="keep waiting for new messages")


def check_offline(report: Report) -> None:
    kafka = need("confluent_kafka")
    need("fastavro")
    report.say(f"confluent-kafka {kafka.version()[0]}, librdkafka {kafka.libversion()[0]}: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Kafka tail: print a topic's messages from an offset, a time or the end.",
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
