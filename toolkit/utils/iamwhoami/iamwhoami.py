"""IAM who am I.

Says who your credentials are on AWS, Azure and Google Cloud: the account, user or role
(AWS), the tenant, user or app and the subscriptions you can see (Azure), the service
account or user and the project (GCP), where the credentials came from, and a few
read-only permission probes. Tokens and keys are never printed. Nothing is changed.

Run it with::

    uv run iamwhoami.py            # every cloud with credentials
    uv run iamwhoami.py aws        # one cloud; its failure is the exit code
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
import logging  # noqa: E402
import ssl  # noqa: E402
import urllib.error  # noqa: E402
import urllib.parse  # noqa: E402
import urllib.request  # noqa: E402

CLOUDS = ("aws", "azure", "gcp")
AZURE_ARM = "https://management.azure.com"
GCP_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
GCP_PERMISSIONS = ("resourcemanager.projects.get", "iam.serviceAccounts.list",
                   "storage.buckets.list", "compute.instances.list", "bigquery.datasets.create",
                   "logging.logEntries.list")  # fmt: skip
CLAIMS = ("tid", "oid", "upn", "unique_name", "preferred_username", "appid", "azp", "idtyp",
          "name", "xms_mirid")  # fmt: skip

EXAMPLES = (
    ("uv run iamwhoami.py", "every cloud that has credentials here"),
    ("uv run iamwhoami.py aws", "AWS only: account, ARN and probes"),
    ("uv run iamwhoami.py gcp --json", "GCP identity and granted permissions as JSON"),
)

ERRORS = (
    ("NO_CREDENTIALS", 2, "No cloud credentials were found.", "Log in or set the variables."),
    ("LOGIN_FAILED", 3, "The cloud refused the credentials.", "Log in again; they may be stale."),
    ("UNREACHABLE", 1, "The cloud did not answer.", "Check the proxy and the firewall."),
)


@dataclass
class Answer:
    cloud: str
    identity: dict[str, Any] = field(default_factory=dict)
    probes: list[dict[str, str]] = field(default_factory=list)
    error: UtilError | None = None


def no_credentials(cloud: str, hint: str) -> UtilError:
    return UtilError("NO_CREDENTIALS", EXIT_INPUT, f"No {cloud} credentials were found.", hint)


def login_failed(cloud: str, detail: str) -> UtilError:
    return UtilError("LOGIN_FAILED", EXIT_REFUSED, f"{cloud} refused the credentials ({detail}).",
                     "Log in again; the session or keys may have expired.")  # fmt: skip


# --- HTTP for Azure and GCP REST calls ---


def open_url(request: urllib.request.Request, timeout: float) -> Any:
    return urllib.request.urlopen(request, timeout=timeout, context=ssl.create_default_context())  # noqa: S310


def http_json(url: str, token: str, timeout: float, body: Any = None, form: bool = False) -> Any:
    if form:
        data = urllib.parse.urlencode(body).encode()
    else:
        data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method="POST" if data else "GET")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        request.add_header("Content-Type", "application/x-www-form-urlencoded" if form
                           else "application/json")  # fmt: skip
    with open_url(request, timeout) as response:
        return json.loads(response.read().decode("utf-8") or "{}")


def http_status(exc: BaseException) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return "denied" if exc.code in (401, 403) else f"error {exc.code}"
    return f"error {type(exc).__name__}"


# --- AWS ---


def aws_session(profile: str | None, region: str | None) -> Any:
    return need("boto3").Session(profile_name=profile, region_name=region)


def aws_kind(arn: str) -> str:
    if arn.endswith(":root"):
        return "root user"
    for marker, kind in ((":assumed-role/", "assumed role"), (":user/", "IAM user"),
                         (":federated-user/", "federated user")):  # fmt: skip
        if marker in arn:
            return kind
    return "principal"


def aws_probe(name: str, call: Any, describe: Any) -> dict[str, str]:
    try:
        return {"probe": name, "result": "ok", "detail": describe(call())}
    except Exception as exc:  # noqa: BLE001 - every failure becomes a probe result
        code = str(((getattr(exc, "response", None) or {}).get("Error") or {}).get("Code") or "")
        denied = re.search(r"AccessDenied|UnauthorizedOperation|Forbidden", code or str(exc))
        return {"probe": name, "result": "denied" if denied else "error",
                "detail": code or type(exc).__name__}  # fmt: skip


def aws(env: Env, report: Report) -> Answer:
    botocore_exceptions = need("botocore.exceptions")
    session = aws_session(env.get("IAMWHOAMI_AWS_PROFILE"), env.get("IAMWHOAMI_AWS_REGION"))
    try:
        if session.get_credentials() is None:
            raise no_credentials("AWS", "Set AWS_PROFILE or AWS_ACCESS_KEY_ID, or log in with "
                                 "aws sso login.")  # fmt: skip
        sts = session.client("sts", region_name=session.region_name or "us-east-1")
        me = sts.get_caller_identity()
    except botocore_exceptions.ProfileNotFound:
        raise bad_input("NO_PROFILE", "IAMWHOAMI_AWS_PROFILE is not in ~/.aws/config.") from None
    except botocore_exceptions.ClientError as exc:
        raise login_failed("AWS", str(exc.response.get("Error", {}).get("Code"))) from None
    except (botocore_exceptions.NoCredentialsError, botocore_exceptions.TokenRetrievalError,
            botocore_exceptions.SSOTokenLoadError) as exc:  # fmt: skip
        raise login_failed("AWS", type(exc).__name__) from None
    arn = str(me.get("Arn"))
    method = getattr(session.get_credentials(), "method", "") or ""
    region = session.region_name or "us-east-1"
    answer = Answer("aws", {"account": me.get("Account"), "arn": arn, "user_id": me.get("UserId"),
                            "kind": aws_kind(arn), "source": method, "region": region})  # fmt: skip
    iam, s3, ec2 = (session.client(name, region_name=region) for name in ("iam", "s3", "ec2"))
    answer.probes = [
        aws_probe("iam:ListAccountAliases", iam.list_account_aliases,
                  lambda r: ", ".join(r.get("AccountAliases") or []) or "no alias"),
        aws_probe("s3:ListAllMyBuckets", s3.list_buckets,
                  lambda r: f"{len(r.get('Buckets') or [])} buckets"),
        aws_probe("ec2:DescribeRegions", ec2.describe_regions,
                  lambda r: f"{len(r.get('Regions') or [])} regions"),
    ]  # fmt: skip
    return answer


# --- Azure ---


def azure_credential() -> Any:
    identity = need("azure.identity")
    # The chain logs every credential it tries to stderr; the outcome is reported instead.
    logging.getLogger("azure.identity").setLevel(logging.CRITICAL)
    return identity.DefaultAzureCredential(exclude_interactive_browser_credential=True)


def jwt_claims(token: str) -> dict[str, Any]:
    """The middle part of a JWT, unverified: only for saying who the token is for."""
    try:
        payload = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError):
        return {}


def azure(env: Env, report: Report) -> Answer:
    exceptions = need("azure.core.exceptions")
    identity = need("azure.identity")
    timeout = env.seconds("IAMWHOAMI_TIMEOUT", 15.0)
    try:
        token = azure_credential().get_token(f"{AZURE_ARM}/.default").token
    except identity.CredentialUnavailableError:
        raise no_credentials("Azure", "Run az login, or set AZURE_CLIENT_ID, AZURE_TENANT_ID "
                             "and AZURE_CLIENT_SECRET.") from None  # fmt: skip
    except exceptions.ClientAuthenticationError as exc:
        if "failed to retrieve a token from the included credentials" in str(exc):
            raise no_credentials("Azure", "Run az login, or set AZURE_CLIENT_ID, "
                                 "AZURE_TENANT_ID and AZURE_CLIENT_SECRET.") from None  # fmt: skip
        raise login_failed("Azure", first_line(str(exc))) from None
    report.add_secret(token)
    claims = jwt_claims(token)
    who = (claims.get("upn") or claims.get("preferred_username") or claims.get("unique_name")
           or claims.get("appid") or claims.get("oid"))  # fmt: skip
    kind = (
        "app"
        if claims.get("idtyp") == "app"
        or ("appid" in claims and "upn" not in claims and "unique_name" not in claims)
        else "user"
    )
    if "xms_mirid" in claims:
        kind = "managed identity"
    answer = Answer("azure", {"who": who, "kind": kind, "tenant": claims.get("tid"),
                              "object_id": claims.get("oid"),
                              "claims": {k: claims[k] for k in CLAIMS if k in claims}})  # fmt: skip
    try:
        subs = http_json(f"{AZURE_ARM}/subscriptions?api-version=2022-12-01", token, timeout)
        names = [f"{s.get('displayName')} ({s.get('subscriptionId')}, {s.get('state')})"
                 for s in subs.get("value") or []]  # fmt: skip
        answer.identity["subscriptions"] = names
        answer.probes.append({"probe": "list subscriptions", "result": "ok",
                              "detail": f"{len(names)} subscriptions"})  # fmt: skip
    except (urllib.error.URLError, OSError, ValueError) as exc:
        answer.probes.append({"probe": "list subscriptions", "result": http_status(exc),
                              "detail": ""})  # fmt: skip
    return answer


# --- GCP ---


def gcp_default(scopes: list[str]) -> tuple[Any, str | None]:
    return need("google.auth").default(scopes=scopes)


def gcp_refresh(credentials: Any) -> None:
    credentials.refresh(need("google.auth.transport.requests").Request())


def gcp(env: Env, report: Report) -> Answer:
    exceptions = need("google.auth.exceptions")
    timeout = env.seconds("IAMWHOAMI_TIMEOUT", 15.0)
    try:
        credentials, project = gcp_default([GCP_SCOPE])
        gcp_refresh(credentials)
    except exceptions.DefaultCredentialsError:
        raise no_credentials("GCP", "Set GOOGLE_APPLICATION_CREDENTIALS, or run gcloud auth "
                             "application-default login.") from None  # fmt: skip
    except exceptions.RefreshError as exc:
        raise login_failed("GCP", first_line(str(exc))) from None
    token = str(credentials.token or "")
    report.add_secret(token)
    project = (
        env.get("IAMWHOAMI_GCP_PROJECT")
        or project
        or getattr(credentials, "quota_project_id", None)
    )
    email = getattr(credentials, "service_account_email", None)
    if not email or email == "default":
        with contextlib.suppress(urllib.error.URLError, OSError, ValueError):
            info = http_json("https://oauth2.googleapis.com/tokeninfo", "", timeout,
                             {"access_token": token}, form=True)  # fmt: skip
            email = info.get("email") or email
    kind = {"Credentials": "user"}.get(type(credentials).__name__, type(credentials).__name__)
    if type(credentials).__module__.endswith("service_account"):
        kind = "service account"
    elif "compute_engine" in type(credentials).__module__:
        kind = "metadata server (attached service account)"
    elif (
        "external_account" in type(credentials).__module__
        or "identity_pool" in type(credentials).__module__
    ):
        kind = "workload identity federation"
    answer = Answer("gcp", {"who": email or "?", "kind": kind, "project": project})
    if not project:
        report.warn("GCP: no project; set IAMWHOAMI_GCP_PROJECT to test permissions.")
        return answer
    url = f"https://cloudresourcemanager.googleapis.com/v1/projects/{project}:testIamPermissions"
    try:
        granted = set(http_json(url, token, timeout, {"permissions": list(GCP_PERMISSIONS)})
                      .get("permissions") or [])  # fmt: skip
        answer.probes = [{"probe": p, "result": "ok" if p in granted else "denied", "detail": ""}
                         for p in GCP_PERMISSIONS]  # fmt: skip
    except (urllib.error.URLError, OSError, ValueError) as exc:
        answer.probes.append({"probe": "testIamPermissions", "result": http_status(exc),
                              "detail": project})  # fmt: skip
    return answer


# --- the check ---


def first_line(text: str) -> str:
    lines = text.strip().splitlines()
    return lines[0][:200] if lines else ""


ASK = {"aws": aws, "azure": azure, "gcp": gcp}


def describe(answer: Answer) -> str:
    who = answer.identity
    if answer.cloud == "aws":
        return (f"{who['arn']} ({who['kind']}) in account {who['account']}, "
                f"credentials from {who['source'] or 'the default chain'}")  # fmt: skip
    if answer.cloud == "azure":
        return f"{who['who']} ({who['kind']}) in tenant {who['tenant']}, object {who['object_id']}"
    return f"{who['who']} ({who['kind']}), project {who['project'] or 'not set'}"


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    named = bool(args.clouds)
    wanted = args.clouds or env.items("IAMWHOAMI_CLOUDS", CLOUDS)
    for cloud in wanted:
        if cloud not in CLOUDS:
            raise bad_input("BAD_INPUT", f"Unknown cloud {cloud!r}; use aws, azure or gcp.")
    answers = []
    for cloud in wanted:
        try:
            answer = ASK[cloud](env, report)
        except UtilError as exc:
            answer = Answer(cloud, error=exc)
        except Exception as exc:  # noqa: BLE001 - one cloud's failure must not hide the others
            answer = Answer(
                cloud,
                error=UtilError(
                    "UNEXPECTED", EXIT_FAILED, f"{type(exc).__name__}: {first_line(str(exc))}"
                ),
            )
        answers.append(answer)
        if answer.error:
            report.say(f"{cloud}: {answer.error.code}: {answer.error.message}")
            continue
        report.say(f"{cloud}: {describe(answer)}")
        for name in answer.identity.get("subscriptions", []):
            report.say(f"  subscription {name}")
        for probe in answer.probes:
            detail = f" ({probe['detail']})" if probe["detail"] else ""
            report.say(f"  {probe['result']:<8} {probe['probe']}{detail}")
    report.result.update({"clouds": [
        {"cloud": a.cloud, "identity": a.identity, "probes": a.probes,
         "error": {"code": a.error.code, "message": a.error.message} if a.error else None}
        for a in answers]})  # fmt: skip
    verdict(answers, named)


def verdict(answers: list[Answer], named: bool) -> None:
    failed = [a for a in answers if a.error]
    if named and failed:
        worst = max(failed, key=lambda a: a.error.exit_code if a.error else 0)
        raise worst.error  # type: ignore[misc]
    if all(a.error for a in answers):
        refused = [a for a in answers if a.error and a.error.code == "LOGIN_FAILED"]
        if refused:
            raise refused[0].error  # type: ignore[misc]
        raise UtilError("NO_CREDENTIALS", EXIT_INPUT, "No cloud credentials were found here.",
                        "Log in to AWS, Azure or GCP, or set their variables.")  # fmt: skip
    for answer in failed:
        if answer.error and answer.error.code not in ("NO_CREDENTIALS",):
            raise answer.error


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("clouds", nargs="*", help="aws, azure or gcp (default: all three)")


def check_offline(report: Report) -> None:
    for module in ("boto3", "azure.identity", "google.auth", "google.auth.transport.requests"):
        need(module)
    assert aws_kind("arn:aws:sts::1:assumed-role/Admin/me") == "assumed role"
    report.say("aws, azure and gcp libraries: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "IAM who am I: your identity on AWS, Azure and GCP, with permission probes.",
        work,
        argv=argv,
        environ=environ,
        shape="check",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
