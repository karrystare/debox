"""Kafka topics.

Shows the topics of a Kafka cluster with their partition count, replication factor and the
settings people ask about (retention, cleanup policy, min.insync.replicas, message size,
compression), and checks their health: partitions without a leader, partitions whose
replicas are out of sync, partitions with fewer in-sync replicas than ``min.insync.replicas``
(producers using ``acks=all`` fail there), partitions not on their preferred leader, and
brokers leading far more partitions than the others. Read-only.

Run it with::

    uv run kafkatopics.py
    uv run kafkatopics.py "orders*" --internal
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

import fnmatch  # noqa: E402

# --- kafka connection block (copied from kafkatail; keep the copies alike) ---
SECURITY = ("plaintext", "ssl", "sasl_plaintext", "sasl_ssl")
MECHANISMS = ("plain", "scram-sha-256", "scram-sha-512")

RULES = (
    (
        r"SASL authentication|Authentication failed|_AUTHENTICATION|SSL handshake",
        "LOGIN_FAILED",
        EXIT_REFUSED,
        "The broker refused the login",
        "Check the KAFKATOPICS_USER, _PASSWORD, _MECHANISM and _SECURITY settings.",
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
        "Check KAFKATOPICS_BOOTSTRAP and KAFKATOPICS_SECURITY; try portscan on the brokers.",
    ),
)


def kafka_config(env: Env, timeout: float) -> dict[str, Any]:
    env.require("KAFKATOPICS_BOOTSTRAP")
    user = env.get("KAFKATOPICS_USER")
    security = env.choice("KAFKATOPICS_SECURITY", SECURITY, "sasl_ssl" if user else "plaintext")
    mechanism = env.choice("KAFKATOPICS_MECHANISM", MECHANISMS, "plain")
    config: dict[str, Any] = {
        "bootstrap.servers": env.text("KAFKATOPICS_BOOTSTRAP"),
        "security.protocol": security.upper(),
        "client.id": f"debox-kit-{SCRIPT_NAME}",
        "socket.timeout.ms": int(timeout * 1000),
    }
    if security.startswith("sasl"):
        env.require("KAFKATOPICS_USER", "KAFKATOPICS_PASSWORD")
        config |= {
            "sasl.mechanism": mechanism.upper(),
            "sasl.username": user,
            "sasl.password": env.secret("KAFKATOPICS_PASSWORD"),
        }
    elif user:
        raise bad_input(
            "BAD_SETTING",
            f"KAFKATOPICS_USER is set but KAFKATOPICS_SECURITY={security} has no login.",
        )
    if security in ("ssl", "sasl_ssl"):
        ca = env.path("KAFKATOPICS_CA", must_exist=True)
        cert = env.path("KAFKATOPICS_CLIENT_CERT", must_exist=True)
        key = env.path("KAFKATOPICS_CLIENT_KEY", must_exist=True)
        if ca:
            config["ssl.ca.location"] = str(ca)
        if bool(cert) != bool(key):
            raise bad_input("MISSING_SETTING", "Set both KAFKATOPICS_CLIENT_CERT and _CLIENT_KEY.")
        if cert and key:
            config |= {"ssl.certificate.location": str(cert), "ssl.key.location": str(key)}
            password = env.secret("KAFKATOPICS_CLIENT_KEY_PASSWORD")
            if password:
                config["ssl.key.password"] = password
        if not env.boolean("KAFKATOPICS_VERIFY", True):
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


EXAMPLES = (
    ("uv run kafkatopics.py", "every topic, with problems flagged"),
    ('uv run kafkatopics.py "orders*"', "topics matching a pattern"),
    ("uv run kafkatopics.py --internal", "include __consumer_offsets and friends"),
)

ERRORS = (
    ("MISSING_SETTING", 2, "KAFKATOPICS_BOOTSTRAP (or a login value) is not set.", "Edit .env."),
    ("NO_TOPIC", 2, "No topic matches the pattern.", "Check the pattern and the login's ACLs."),
    ("UNHEALTHY", 1, "Offline, under-replicated or under-min-ISR partitions.", "See the list."),
    ("LOGIN_FAILED", 3, "The broker refused the login.", "Check user, password and mechanism."),
    ("DENIED", 3, "The login may not describe the cluster.", "Ask for Describe on the topics."),
    ("CANNOT_CONNECT", 1, "No broker answered.", "Check bootstrap, security and the firewall."),
)

KEY_CONFIGS = ("retention.ms", "retention.bytes", "cleanup.policy", "min.insync.replicas",
               "max.message.bytes", "compression.type")  # fmt: skip
SKEW = 1.5  # a broker leading 50% more than its fair share is worth a look


def make_admin(config: dict[str, Any]) -> Any:
    return kafka_admin().AdminClient(config)


def read_configs(admin: Any, names: list[str], timeout: float, report: Report) -> dict:
    """topic -> {name: (value, is_default)}; empty when the login may not describe configs."""
    module = kafka_admin()
    resources = [module.ConfigResource(module.ResourceType.TOPIC, name) for name in names]
    found: dict[str, dict[str, tuple[str | None, bool]]] = {}
    for resource, future in admin.describe_configs(resources, request_timeout=timeout).items():
        try:
            entries = wait(future, timeout)
        except need("confluent_kafka").KafkaException as exc:
            report.warn(f"{resource.name}: configs not readable ({str(exc).split(':')[0]})")
            continue
        found[resource.name] = {k: (entries[k].value, bool(entries[k].is_default))
                                for k in KEY_CONFIGS if k in entries}  # fmt: skip
    return found


def topic_health(name: str, topic: Any, min_isr: int) -> dict[str, Any]:
    parts = sorted(topic.partitions.values(), key=lambda p: p.id)
    offline = [p.id for p in parts if p.leader < 0]
    under = [p.id for p in parts if len(p.isrs) < len(p.replicas)]
    below = [p.id for p in parts if p.leader >= 0 and len(p.isrs) < min_isr]
    moved = [p.id for p in parts if p.leader >= 0 and p.replicas and p.leader != p.replicas[0]]
    factor = max((len(p.replicas) for p in parts), default=0)
    return {"topic": name, "partitions": len(parts), "replication": factor,
            "offline": offline, "under_replicated": under, "under_min_isr": below,
            "not_preferred_leader": moved}  # fmt: skip


def leader_skew(topics: list[Any], brokers: list[int]) -> dict[int, int]:
    counts = dict.fromkeys(brokers, 0)
    for topic in topics:
        for part in topic.partitions.values():
            if part.leader >= 0:
                counts[part.leader] = counts.get(part.leader, 0) + 1
    return counts


def selected(metadata: Any, pattern: str | None, internal: bool) -> list[str]:
    names = [n for n in metadata.topics if internal or not n.startswith("__")]
    names = [n for n in names if not pattern or fnmatch.fnmatchcase(n, pattern)]
    return sorted(names)


def show_config(values: dict[str, tuple[str | None, bool]]) -> str:
    return ", ".join(f"{k}={v}" + ("" if default else "*") for k, (v, default) in values.items())


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    timeout = env.seconds("KAFKATOPICS_TIMEOUT", 15.0)
    pattern = args.pattern or env.text("KAFKATOPICS_PATTERN") or None
    internal = args.internal or env.boolean("KAFKATOPICS_INTERNAL", False)
    admin = make_admin(kafka_config(env, timeout))
    metadata = admin.list_topics(timeout=timeout)
    names = selected(metadata, pattern, internal)
    if not names:
        raise bad_input(
            "NO_TOPIC",
            f"No topic matches {pattern or '*'}.",
            "Check the pattern and that this login can describe the topics.",
        )
    configs = read_configs(admin, names, timeout, report)
    rows, problems = [], 0
    for name in names:
        topic = metadata.topics[name]
        if topic.error is not None:
            report.warn(f"{name}: {topic.error.str()}")
            rows.append({"topic": name, "error": topic.error.str()})
            continue
        values = configs.get(name, {})
        min_isr = int((values.get("min.insync.replicas") or ("1", True))[0] or 1)
        row = topic_health(name, topic, min_isr) | {"config": {k: v for k, (v, _) in
                                                              values.items()}}  # fmt: skip
        rows.append(row)
        report.say(f"{name}  {row['partitions']} partitions x{row['replication']}  "
                   f"{show_config(values)}")  # fmt: skip
        for key, text in (("offline", "no leader"), ("under_replicated", "replicas out of sync"),
                          ("under_min_isr", f"fewer than {min_isr} in-sync replicas")):  # fmt: skip
            if row[key]:
                problems += 1
                report.warn(f"{name}: partitions {row[key]} have {text}")
        if row["not_preferred_leader"]:
            report.warn(f"{name}: partitions {row['not_preferred_leader']} are not on their "
                        "preferred leader")  # fmt: skip
    leaders = leader_skew([metadata.topics[n] for n in names], sorted(metadata.brokers))
    fair = sum(leaders.values()) / max(len(leaders), 1)
    heavy = sorted(b for b, n in leaders.items() if len(leaders) > 1 and n > fair * SKEW + 1)
    if heavy:
        report.warn(f"leader skew: brokers {heavy} lead more than {SKEW:g}x their share "
                    f"({fair:.1f}): {leaders}")  # fmt: skip
    report.say(f"{len(names)} topics, {len(metadata.brokers)} brokers, leaders per broker "
               f"{leaders}" + ("  (* = set on the topic)" if configs else ""))  # fmt: skip
    report.result.update({"topics": rows, "brokers": len(metadata.brokers),
                          "leaders": {str(b): n for b, n in leaders.items()},
                          "skewed_brokers": heavy})  # fmt: skip
    if problems:
        raise UtilError("UNHEALTHY", EXIT_FAILED, f"{problems} partition problems found.",
                        "See the warnings.")  # fmt: skip


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("pattern", nargs="?", help="topic name pattern, e.g. 'orders*'")
    parser.add_argument("--internal", action="store_true", help="include internal topics (__*)")


def check_offline(report: Report) -> None:
    kafka = need("confluent_kafka")
    report.say(f"confluent-kafka {kafka.version()[0]}: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Kafka topics: partitions, replication, key configs and partition health.",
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
