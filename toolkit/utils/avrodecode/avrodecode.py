"""Avro decode.

Turns the bytes of one Kafka message (or any Avro data) into readable JSON. It understands
the Confluent wire format (a zero byte and a 4-byte schema id before the data) and takes the
schema from an ``.avsc`` file or from your Schema Registry; Avro object container files
(``.avro``, as written by Spark, Hive or NiFi) with their own schema; and Protobuf, whose
fields are shown by number with their wire types, so no ``.proto`` compiler is needed. Give
the bytes as a file, as hex or as base64 (as kafkatail prints them).

Run it with::

    uv run avrodecode.py message.bin --schema order.avsc
    uv run avrodecode.py --hex 000000000b02a4013c...
    uv run avrodecode.py part-0000.avro --max 5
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
import binascii  # noqa: E402
import io  # noqa: E402
import ssl  # noqa: E402
import struct  # noqa: E402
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
    url = env.text("AVRODECODE_REGISTRY_URL")
    if not url:
        return None
    if not re.match(r"https?://", url, re.IGNORECASE):
        raise bad_input(
            "BAD_SETTING", "AVRODECODE_REGISTRY_URL must start with http:// or https://."
        )
    user = env.get("AVRODECODE_REGISTRY_USER")
    password = env.secret("AVRODECODE_REGISTRY_PASSWORD")
    if bool(user) != bool(password):
        raise bad_input("MISSING_SETTING", "Set both AVRODECODE_REGISTRY_USER and _PASSWORD.")
    auth = (user, password) if user and password else None
    ca = env.path("AVRODECODE_REGISTRY_CA", must_exist=True)
    return Registry(
        url.rstrip("/"), auth, ca, env.boolean("AVRODECODE_REGISTRY_VERIFY", True), timeout
    )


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
                            "Check AVRODECODE_REGISTRY_USER and _PASSWORD.") from None  # fmt: skip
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
                        "Check AVRODECODE_REGISTRY_URL and the firewall.") from None  # fmt: skip


def segment(text: str) -> str:
    return urllib.parse.quote(text, safe="")


# --- schema registry block: end ---


CONTAINER_MAGIC = b"Obj\x01"
WIRE = {0: "varint", 1: "fixed64", 2: "bytes", 5: "fixed32"}
MAX_DEPTH = 8

EXAMPLES = (
    ("uv run avrodecode.py message.bin --schema order.avsc", "framed or raw Avro, schema file"),
    ("uv run avrodecode.py --hex 000000000b02a401...", "schema from the registry by its id"),
    ("uv run avrodecode.py --base64 AAAAAAsCpAE8...", "a value as kafkatail prints it"),
    ("uv run avrodecode.py part-0000.avro --max 5", "an Avro container file"),
    ("uv run avrodecode.py --hex 0000000007000801 --format protobuf", "Protobuf fields"),
)

ERRORS = (
    ("MISSING_INPUT", 2, "No bytes given.", "Name a file or use --hex or --base64."),
    ("FILE_NOT_FOUND", 2, "The file does not exist.", "Check the path."),
    ("BAD_INPUT", 2, "The hex or base64 text cannot be read.", "Copy the whole value."),
    ("NOT_FRAMED", 2, "No Confluent framing and no schema.", "Give --schema to read raw Avro."),
    ("NEED_SCHEMA", 2, "Framed data but no schema.", "Give --schema or AVRODECODE_REGISTRY_URL."),
    ("BAD_SCHEMA", 2, "The schema file cannot be read.", "Check that it is Avro JSON."),
    ("NO_SCHEMA_ID", 2, "The registry has no schema with this id.", "Check registry and bytes."),
    ("DECODE_FAILED", 1, "The bytes do not match the schema.", "Check the schema version."),
    ("LOGIN_FAILED", 3, "The registry refused the login.", "Check user and password."),
    ("UNREACHABLE", 1, "The registry did not answer.", "Check the URL and the firewall."),
    ("REGISTRY_ERROR", 1, "The registry answered with an error.", "Check its health."),
)


def read_input(ctx: Ctx) -> bytes:
    args, env = ctx.args, ctx.env
    if args.hex:
        text = re.sub(r"\s+", "", args.hex).removeprefix("0x")
        try:
            return bytes.fromhex(text)
        except ValueError:
            raise bad_input("BAD_INPUT", "--hex is not hexadecimal.") from None
    if args.base64:
        text = re.sub(r"\s+", "", args.base64)
        try:
            alphabet = "-_" if re.search(r"[-_]", text) else "+/"
            return base64.b64decode(text + "=" * (-len(text) % 4), altchars=alphabet.encode(),
                                    validate=True)  # fmt: skip
        except (binascii.Error, ValueError):
            raise bad_input("BAD_INPUT", "--base64 is not base64.") from None
    name = args.file or env.text("AVRODECODE_FILE")
    if not name:
        raise bad_input("MISSING_INPUT", "Name a file or use --hex or --base64.")
    path = Path(name).expanduser()
    if not path.is_file():
        raise bad_input("FILE_NOT_FOUND", f"{path} does not exist.")
    return path.read_bytes()


def varint(data: bytes, i: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        if i >= len(data) or shift > 63:
            raise ValueError("truncated varint")
        byte = data[i]
        value |= (byte & 0x7F) << shift
        i, shift = i + 1, shift + 7
        if not byte & 0x80:
            return value, i


def zigzag(value: int) -> int:
    return (value >> 1) ^ -(value & 1)


def guess(chunk: bytes, depth: int) -> Any:
    """A length-delimited field: text, a nested message or raw bytes, whichever fits."""
    try:
        text = chunk.decode("utf-8")
        if text.isprintable() or not chunk:
            return text
    except UnicodeDecodeError:
        pass
    if depth < MAX_DEPTH:
        try:
            return proto_fields(chunk, depth + 1)
        except ValueError:
            pass
    return chunk.hex()


def proto_fields(data: bytes, depth: int = 0) -> list[dict[str, Any]]:
    fields, i = [], 0
    while i < len(data):
        key, i = varint(data, i)
        number, wire = key >> 3, key & 7
        if number == 0 or wire not in WIRE:
            raise ValueError(f"not Protobuf at byte {i}")
        if wire == 0:
            value, i = varint(data, i)
        elif wire in (1, 5):
            size = 8 if wire == 1 else 4
            if i + size > len(data):
                raise ValueError("truncated fixed field")
            value = struct.unpack("<Q" if size == 8 else "<I", data[i : i + size])[0]
            i += size
        else:
            size, i = varint(data, i)
            if i + size > len(data):
                raise ValueError("truncated bytes field")
            value, i = guess(data[i : i + size], depth), i + size
        fields.append({"field": number, "wire": WIRE[wire], "value": value})
    return fields


def message_indexes(payload: bytes) -> tuple[list[int], bytes]:
    """Confluent Protobuf framing: which message of the .proto file, before the data."""
    count, i = varint(payload, 0)
    count = zigzag(count)
    if count == 0:
        return [0], payload[i:]
    indexes = []
    for _ in range(count):
        value, i = varint(payload, i)
        indexes.append(zigzag(value))
    return indexes, payload[i:]


def plain(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [plain(v) for v in value]
    if isinstance(value, bytes | bytearray):
        return bytes(value).hex()
    if value is None or isinstance(value, bool | int | float | str):
        return value
    return str(value)  # Decimal, datetime, date, UUID


def load_schema(path: Path) -> Any:
    if not path.is_file():
        raise bad_input("FILE_NOT_FOUND", f"{path} does not exist.")
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except ValueError as exc:
        raise bad_input("BAD_SCHEMA", f"{path.name} is not JSON: {exc}.") from None


def avro(payload: bytes, schema: Any, report: Report) -> Any:
    fastavro = need("fastavro")
    try:
        parsed = fastavro.parse_schema(schema)
    except Exception as exc:  # fastavro raises several types for a bad schema
        raise bad_input("BAD_SCHEMA", f"The schema is not valid Avro ({exc}).") from None
    buffer = io.BytesIO(payload)
    try:
        value = fastavro.schemaless_reader(buffer, parsed)
    except (EOFError, ValueError, IndexError, UnicodeDecodeError, struct.error) as exc:
        raise UtilError(
            "DECODE_FAILED",
            EXIT_FAILED,
            f"The bytes do not fit the schema ({type(exc).__name__}).",
            "Is it the right schema version?",
        ) from None
    left = len(payload) - buffer.tell()
    if left:
        report.warn(f"{left} bytes left after the record: the schema may not be the writer's.")
    return value


def protobuf(payload: bytes) -> Any:
    try:
        return proto_fields(payload)
    except ValueError as exc:
        raise UtilError("DECODE_FAILED", EXIT_FAILED, f"The bytes are not Protobuf ({exc}).",
                        "Check the bytes and --format.") from None  # fmt: skip


def container(data: bytes, limit: int, report: Report) -> dict[str, Any]:
    fastavro = need("fastavro")
    try:
        reader = fastavro.reader(io.BytesIO(data))
        records, total = [], 0
        for record in reader:
            total += 1
            if len(records) < limit:
                records.append(plain(record))
    except (EOFError, ValueError, IndexError, UnicodeDecodeError, struct.error) as exc:
        raise UtilError("DECODE_FAILED", EXIT_FAILED, f"The container file is damaged "
                        f"({type(exc).__name__}).", "Check the file.") from None  # fmt: skip
    report.say(f"Avro container: {total} records, codec {reader.codec}; first {len(records)}:")
    return {"framing": "container", "format": "avro", "schema": reader.writer_schema,
            "codec": reader.codec, "records": total, "value": records}  # fmt: skip


def from_registry(registry: Registry, schema_id: int) -> tuple[str, Any]:
    try:
        answer = call(registry, "GET", f"/schemas/ids/{schema_id}")
    except RegistryError as exc:
        if exc.status == 404:
            raise bad_input("NO_SCHEMA_ID", f"The registry has no schema id {schema_id}.",
                            "Is this the registry the producer used?") from None  # fmt: skip
        raise UtilError("REGISTRY_ERROR", EXIT_FAILED,
                        f"The registry answered {exc.status}: {exc.message}") from None  # fmt: skip
    kind = str(answer.get("schemaType") or "AVRO").upper()
    text = str(answer.get("schema", ""))
    return kind, (json.loads(text) if kind in ("AVRO", "JSON") else text)


def framed(data: bytes, ctx: Ctx, schema_path: Path | None) -> dict[str, Any]:
    schema_id = struct.unpack(">I", data[1:5])[0]
    payload = data[5:]
    out: dict[str, Any] = {"framing": "confluent", "schema_id": schema_id}
    kind, schema = ctx.args.format, None
    if schema_path is not None and kind != "protobuf":
        if schema_path.suffix.lower() == ".proto":
            kind = "protobuf"
        else:
            kind, schema = "avro", load_schema(schema_path)
    elif kind != "protobuf":
        registry = registry_from(ctx.env, ctx.env.seconds("AVRODECODE_TIMEOUT", 15.0))
        if registry is None:
            raise bad_input("NEED_SCHEMA", f"The bytes name schema id {schema_id}; give "
                            "--schema or set AVRODECODE_REGISTRY_URL.")  # fmt: skip
        found, schema = from_registry(registry, schema_id)
        kind = {"AVRO": "avro", "PROTOBUF": "protobuf"}.get(found, "json")
        out["schema"] = schema
    if kind == "protobuf":
        indexes, body = message_indexes(payload)
        return out | {"format": "protobuf", "message_indexes": indexes, "value": protobuf(body)}
    if kind == "json":
        try:
            return out | {"format": "json", "value": json.loads(payload.decode("utf-8"))}
        except (UnicodeDecodeError, ValueError):
            raise UtilError("DECODE_FAILED", EXIT_FAILED, "The JSON Schema payload is not "
                            "JSON.") from None  # fmt: skip
    return out | {"format": "avro", "value": plain(avro(payload, schema, ctx.report))}


def work(ctx: Ctx) -> None:
    args, env, report = ctx.args, ctx.env, ctx.report
    data = read_input(ctx)
    if not data:
        raise bad_input("MISSING_INPUT", "There are no bytes to decode.")
    schema_name = args.schema or env.text("AVRODECODE_SCHEMA")
    schema_path = Path(schema_name).expanduser() if schema_name else None
    if data.startswith(CONTAINER_MAGIC):
        result = container(data, args.max, report)
    elif len(data) >= 5 and data[0] == 0:
        result = framed(data, ctx, schema_path)
    elif args.format == "protobuf":
        result = {"framing": "none", "format": "protobuf", "value": protobuf(data)}
    elif schema_path is not None:
        value = avro(data, load_schema(schema_path), report)
        result = {"framing": "none", "format": "avro", "value": plain(value)}
    else:
        raise bad_input("NOT_FRAMED", "The bytes have no Confluent framing (first byte "
                        f"0x{data[0]:02x}, not 0x00).",
                        "Give --schema to read raw Avro, or --format protobuf.")  # fmt: skip
    head = f"{result['framing']} {result['format']}"
    if "schema_id" in result:
        head += f", schema id {result['schema_id']}"
    if "message_indexes" in result:
        head += f", message index {result['message_indexes']}"
    report.say(head + f", {len(data)} bytes")
    for line in json.dumps(result["value"], indent=2, ensure_ascii=False).splitlines():
        report.say(line)
    report.result.update(result)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", nargs="?", help="a file with the bytes (AVRODECODE_FILE)")
    parser.add_argument("--hex", help="the bytes as hex")
    parser.add_argument("--base64", help="the bytes as base64")
    parser.add_argument("--schema", help="an .avsc schema file (AVRODECODE_SCHEMA)")
    parser.add_argument("--format", choices=("avro", "protobuf"), help="force the data format")
    parser.add_argument("--max", type=int, default=20, help="container records to show")


def check_offline(report: Report) -> None:
    fastavro = need("fastavro")
    assert proto_fields(bytes.fromhex("0801120161")) == [
        {"field": 1, "wire": "varint", "value": 1},
        {"field": 2, "wire": "bytes", "value": "a"},
    ]
    report.say(f"fastavro {fastavro.__version__}: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Avro decode: Confluent-framed Avro or Protobuf, or an Avro file, as JSON.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
