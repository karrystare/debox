"""Bucket audit.

Checks how each S3 bucket is set up: whether it is public (bucket policy or ACL), the
Block Public Access settings, default encryption, versioning and MFA delete, lifecycle
rules, object ownership and access logging, and gives each a verdict. Exits 1 when a bucket
is public, and with ``--strict`` on any warning too. Settings the credentials may not read,
or the storage does not support, are shown as unknown. Read-only.

Run it with::

    uv run bucketaudit.py                 # every bucket you can list
    uv run bucketaudit.py data-prod logs --strict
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

# --- s3 block (copied in s3du, s3synccheck, objectfind, bucketaudit, presign; keep alike) ---
# The settings use the S3_ names of the s3 connection check, so one .env serves all of them
# (presign, which signs for three clouds, reads them as PRESIGN_S3_...).
S3_RULES = (
    (r"InvalidAccessKeyId|InvalidClientTokenId|SignatureDoesNotMatch|ExpiredToken|"
     r"RequestExpired|InvalidToken", "LOGIN_FAILED", EXIT_REFUSED,
     "S3 refused the credentials.", "Check S3_ACCESS_KEY_ID and S3_SECRET_ACCESS_KEY."),
    (r"NoSuchBucket", "NO_BUCKET", EXIT_INPUT, "The bucket does not exist.",
     "Check the bucket name and S3_ENDPOINT."),
    (r"AuthorizationHeaderMalformed|PermanentRedirect|IllegalLocationConstraint", "WRONG_REGION",
     EXIT_INPUT, "The bucket lives in another region.", "Set S3_REGION to its region."),
    (r"AccessDenied|\(403\)|Forbidden|not authorized", "DENIED", EXIT_REFUSED,
     "The credentials may not do this.", "Check the IAM and bucket policies."),
    (r"NoCredentialsError|Unable to locate credentials|PartialCredentialsError",
     "NO_CREDENTIALS", EXIT_INPUT, "No AWS credentials were found.",
     "Set S3_ACCESS_KEY_ID and S3_SECRET_ACCESS_KEY, or S3_PROFILE."),
    (r"ProfileNotFound|config profile .* could not be found", "NO_PROFILE", EXIT_INPUT,
     "The AWS profile does not exist.", "Check S3_PROFILE against ~/.aws/config."),
    (r"SSLError|CERTIFICATE_VERIFY_FAILED", "TLS_FAILED", EXIT_INPUT,
     "The TLS connection failed.", "Check S3_ENDPOINT (http or https) and S3_CA."),
    (r"EndpointConnectionError|Could not connect to the endpoint|ConnectTimeout|ReadTimeout",
     "UNREACHABLE", EXIT_FAILED, "S3 did not answer.", "Check S3_ENDPOINT and the proxy."),
)  # fmt: skip
UNITS = {"": 1, "B": 1, "K": 1024, "KB": 1024, "M": 1024**2, "MB": 1024**2, "G": 1024**3,
         "GB": 1024**3, "T": 1024**4, "TB": 1024**4}  # fmt: skip


def s3_client(env: Env, prefix: str = "S3") -> Any:
    """A boto3 S3 client from the <prefix>_ACCESS_KEY_ID, ... settings."""
    boto3, config_module = need("boto3"), need("botocore.config")
    key, secret = env.get(f"{prefix}_ACCESS_KEY_ID"), env.secret(f"{prefix}_SECRET_ACCESS_KEY")
    if bool(key) != bool(secret):
        raise bad_input(
            "MISSING_SETTING", f"Set both {prefix}_ACCESS_KEY_ID and {prefix}_SECRET_ACCESS_KEY."
        )
    endpoint = env.get(f"{prefix}_ENDPOINT")
    if endpoint and not re.match(r"https?://[^/]+", endpoint, re.IGNORECASE):
        raise bad_input("BAD_SETTING", f"{prefix}_ENDPOINT must look like https://host:9000.")
    session_args: dict[str, Any] = {"region_name": env.get(f"{prefix}_REGION")}
    if key:
        session_args.update(aws_access_key_id=key, aws_secret_access_key=secret,
                            aws_session_token=env.secret(f"{prefix}_SESSION_TOKEN"))  # fmt: skip
    else:
        session_args["profile_name"] = env.get(f"{prefix}_PROFILE")
    timeout = env.seconds(f"{prefix}_TIMEOUT", 15.0)
    path_style = env.boolean(f"{prefix}_PATH_STYLE", bool(endpoint))
    config = config_module.Config(
        connect_timeout=timeout, read_timeout=timeout, user_agent_extra="debox-kit",
        signature_version="s3v4",
        retries={"max_attempts": 3, "mode": "standard"},
        s3={"addressing_style": "path" if path_style else "auto"})  # fmt: skip
    ca = env.path(f"{prefix}_CA", must_exist=True)
    session = boto3.Session(**session_args)
    return session.client("s3", endpoint_url=endpoint or None, config=config,
                          verify=str(ca) if ca else None)  # fmt: skip


def split_target(text: str) -> tuple[str, str]:
    """``s3://bucket/some/prefix`` or ``bucket/some/prefix`` -> ("bucket", "some/prefix")."""
    rest = re.sub(r"^s3a?://", "", text.strip(), flags=re.IGNORECASE)
    bucket, _, prefix = rest.partition("/")
    if not bucket:
        raise bad_input("BAD_INPUT", f"{text!r} names no bucket.", "Use s3://bucket/prefix.")
    return bucket, prefix


def objects(client: Any, bucket: str, prefix: str) -> Any:
    """Every object under the prefix, one page of 1000 at a time."""
    for page in client.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        yield from page.get("Contents") or []


def parse_size(text: str) -> int:
    match = re.fullmatch(r"\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?B?)\s*", text.upper())
    if not match:
        raise bad_input("BAD_INPUT", f"{text!r} is not a size like 500, 20MB or 1.5GB.")
    return int(float(match.group(1)) * UNITS[match.group(2)])


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


# --- s3 block: end ---


PUBLIC_GROUPS = ("http://acs.amazonaws.com/groups/global/AllUsers",
                 "http://acs.amazonaws.com/groups/global/AuthenticatedUsers")  # fmt: skip
NOT_SET = ("NoSuchPublicAccessBlockConfiguration", "NoSuchBucketPolicy",
           "ServerSideEncryptionConfigurationNotFoundError", "NoSuchLifecycleConfiguration",
           "OwnershipControlsNotFoundError")  # fmt: skip
UNSUPPORTED = ("NotImplemented", "XNotImplemented", "MethodNotAllowed", "UnsupportedOperation")
DENIED_CODES = ("AccessDenied", "AllAccessDisabled", "Forbidden", "403")
LEVELS = ("ok", "info", "unknown", "warn", "fail")

EXAMPLES = (
    ("uv run bucketaudit.py", "every bucket you can list"),
    ("uv run bucketaudit.py data-prod logs", "named buckets"),
    ("uv run bucketaudit.py --strict --json", "for a scheduler: warnings fail too"),
)

ERRORS = (
    ("PUBLIC", 1, "A bucket is public.", "Turn on Block Public Access or fix its policy."),
    ("WARNINGS", 1, "--strict and a bucket has warnings.", "See the warn lines."),
    ("NO_BUCKET", 2, "The bucket does not exist.", "Check the name and S3_ENDPOINT."),
    ("LOGIN_FAILED", 3, "S3 refused the credentials.", "Check the keys."),
    ("DENIED", 3, "The credentials may not list buckets.", "Allow s3:ListAllMyBuckets."),
    ("UNREACHABLE", 1, "S3 did not answer.", "Check S3_ENDPOINT and the proxy."),
)


@dataclass
class Finding:
    check: str
    level: str
    detail: str


class NotSet(Exception):
    """The setting is simply not configured on the bucket."""


def error_code(exc: BaseException) -> str:
    response = getattr(exc, "response", None) or {}
    return str((response.get("Error") or {}).get("Code") or "")


def read(call: Any, **kwargs: Any) -> Any:
    """The answer, or NotSet; unknown settings raise a Finding-ready reason."""
    try:
        return call(**kwargs)
    except Exception as exc:  # noqa: BLE001 - sorted by the S3 error code below
        code = error_code(exc)
        if code in NOT_SET:
            raise NotSet(code) from None
        if code in DENIED_CODES:
            raise LookupError("the credentials may not read it") from None
        if code in UNSUPPORTED:
            raise LookupError("this storage does not support it") from None
        if code == "NoSuchBucket":
            raise
        if code:
            raise LookupError(f"S3 answered {code}") from None
        raise


def check_public(client: Any, bucket: str) -> list[Finding]:
    found = []
    try:
        status = read(client.get_bucket_policy_status, Bucket=bucket)
        public = bool((status.get("PolicyStatus") or {}).get("IsPublic"))
        found.append(
            Finding(
                "policy",
                "fail" if public else "ok",
                "the bucket policy makes it public" if public else "not public",
            )
        )
    except NotSet:
        found.append(Finding("policy", "ok", "no bucket policy"))
    except LookupError as why:
        found.append(Finding("policy", "unknown", str(why)))
    try:
        acl = read(client.get_bucket_acl, Bucket=bucket)
        open_to = sorted({g["Grantee"]["URI"].rsplit("/", 1)[-1] for g in acl.get("Grants") or []
                          if (g.get("Grantee") or {}).get("URI") in PUBLIC_GROUPS})  # fmt: skip
        found.append(
            Finding(
                "acl",
                "fail" if open_to else "ok",
                f"grants to {', '.join(open_to)}" if open_to else "private",
            )
        )
    except (NotSet, LookupError) as why:
        found.append(Finding("acl", "unknown", str(why) or "not set"))
    return found


def check_block(client: Any, bucket: str) -> Finding:
    try:
        config = read(client.get_public_access_block, Bucket=bucket)
    except NotSet:
        return Finding("block public access", "warn", "off")
    except LookupError as why:
        return Finding("block public access", "unknown", str(why))
    flags = config.get("PublicAccessBlockConfiguration") or {}
    off = [name for name in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy",
                             "RestrictPublicBuckets") if not flags.get(name)]  # fmt: skip
    return Finding("block public access", "warn" if off else "ok",
                   f"off: {', '.join(off)}" if off else "all four on")  # fmt: skip


def check_encryption(client: Any, bucket: str) -> Finding:
    try:
        config = read(client.get_bucket_encryption, Bucket=bucket)
    except NotSet:
        return Finding("encryption", "warn", "no default encryption")
    except LookupError as why:
        return Finding("encryption", "unknown", str(why))
    rules = (config.get("ServerSideEncryptionConfiguration") or {}).get("Rules") or [{}]
    default = rules[0].get("ApplyServerSideEncryptionByDefault") or {}
    algorithm = str(default.get("SSEAlgorithm") or "?")
    key = default.get("KMSMasterKeyID")
    return Finding("encryption", "ok", algorithm + (f" with key {key}" if key else ""))


def check_versioning(client: Any, bucket: str) -> tuple[Finding, str]:
    try:
        config = read(client.get_bucket_versioning, Bucket=bucket)
    except (NotSet, LookupError) as why:
        return Finding("versioning", "unknown", str(why) or "not set"), ""
    status = str(config.get("Status") or "Off")
    mfa = " (MFA delete on)" if config.get("MFADelete") == "Enabled" else ""
    level = "ok" if status == "Enabled" else "warn"
    return Finding("versioning", level, status.lower() + mfa), status


def check_lifecycle(client: Any, bucket: str, versioning: str) -> Finding:
    try:
        rules = read(client.get_bucket_lifecycle_configuration, Bucket=bucket).get("Rules") or []
    except NotSet:
        rules = []
    except LookupError as why:
        return Finding("lifecycle", "unknown", str(why))
    enabled = [r for r in rules if r.get("Status") == "Enabled"]
    trims_old = any("NoncurrentVersionExpiration" in r for r in enabled)
    if versioning == "Enabled" and not trims_old:
        return Finding("lifecycle", "warn", f"{len(enabled)} rules; old versions are kept forever")
    return Finding("lifecycle", "ok" if enabled else "info", f"{len(enabled)} rules enabled")


def check_ownership(client: Any, bucket: str) -> Finding:
    try:
        config = read(client.get_bucket_ownership_controls, Bucket=bucket)
    except NotSet:
        return Finding("object ownership", "info", "not set (ACLs apply)")
    except LookupError as why:
        return Finding("object ownership", "unknown", str(why))
    rules = (config.get("OwnershipControls") or {}).get("Rules") or [{}]
    owner = str(rules[0].get("ObjectOwnership") or "?")
    return Finding("object ownership", "ok" if owner == "BucketOwnerEnforced" else "info", owner)


def check_logging(client: Any, bucket: str) -> Finding:
    try:
        config = read(client.get_bucket_logging, Bucket=bucket)
    except (NotSet, LookupError) as why:
        return Finding("access logging", "unknown", str(why) or "not set")
    target = config.get("LoggingEnabled") or {}
    if not target:
        return Finding("access logging", "info", "off")
    return Finding(
        "access logging",
        "ok",
        f"to s3://{target.get('TargetBucket')}/{target.get('TargetPrefix', '')}",
    )


def audit(client: Any, bucket: str) -> list[Finding]:
    versioning, status = check_versioning(client, bucket)
    return [*check_public(client, bucket), check_block(client, bucket),
            check_encryption(client, bucket), versioning, check_lifecycle(client, bucket, status),
            check_ownership(client, bucket), check_logging(client, bucket)]  # fmt: skip


def worst(findings: list[Finding]) -> str:
    return max((f.level for f in findings), key=LEVELS.index, default="ok")


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    client = s3_client(env)
    buckets = args.buckets or [b["Name"] for b in client.list_buckets().get("Buckets") or []]
    rows, public, warned = [], [], []
    for bucket in buckets:
        findings = audit(client, bucket)
        verdict = worst(findings)
        report.say(f"{bucket}: {verdict.upper()}")
        for f in findings:
            if args.all or f.level not in ("ok",):
                report.say(f"  {f.level:<8} {f.check:<20} {f.detail}")
        if verdict == "fail":
            public.append(bucket)
        elif verdict == "warn":
            warned.append(bucket)
        rows.append({"bucket": bucket, "verdict": verdict,
                     "checks": [{"check": f.check, "level": f.level, "detail": f.detail}
                                for f in findings]})  # fmt: skip
    report.say(f"{len(buckets)} buckets: {len(public)} public, {len(warned)} with warnings")
    report.result.update({"buckets": rows, "public": public, "warnings": warned})
    if public:
        raise UtilError(
            "PUBLIC",
            EXIT_FAILED,
            f"Public: {', '.join(public)}.",
            "Turn on Block Public Access, or fix the bucket policy and ACL.",
        )
    if args.strict and warned:
        raise UtilError("WARNINGS", EXIT_FAILED, f"Warnings on: {', '.join(warned)}.",
                        "See the warn lines above.")  # fmt: skip


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("buckets", nargs="*", help="bucket names (default: every bucket)")
    parser.add_argument("--strict", action="store_true", help="warnings exit 1 too")
    parser.add_argument("--all", action="store_true", help="show the checks that passed too")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Bucket audit: public access, encryption, versioning and lifecycle per S3 bucket.",
        work,
        argv=argv,
        environ=environ,
        shape="check",
        add_arguments=add_arguments,
        rules=S3_RULES,
    )


if __name__ == "__main__":
    sys.exit(main())
