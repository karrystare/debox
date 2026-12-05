"""Amazon S3 (and S3-compatible storage) connection check.

Signs in with AWS credentials, opens a bucket and lists objects (or lists buckets when no
bucket is set) and, on request, prints the caller identity, the bucket region and what the
credentials may see; with ``S3_WRITE_TEST=1`` it also uploads and deletes a small object.
Works with MinIO, Ceph RGW, Cloudflare R2, Wasabi, Backblaze B2 and other S3 APIs through
``S3_ENDPOINT``. Self-contained: needs only this file, ``.env`` and ``pyproject.toml``.
Run it with::

    uv run s3.py            # login check and listing
    uv run s3.py --all      # plus identity, region and visible buckets
    uv run s3.py --json     # machine-readable output

Credentials come from the .env keys, or, when those are empty, from S3_PROFILE or the usual
AWS chain (AWS_* environment variables, ~/.aws, SSO, instance or task role).

Exit codes: 0 ok, 1 network or other failure, 2 invalid settings, 3 login or permission
problem, 4 driver problem.
"""

from __future__ import annotations

# --- kit common: begin (generated from toolkit/template/kit_common.py; do not edit) ---
# Shared by every toolkit script. Edit toolkit/template/kit_common.py, then run
# `uv run python toolkit/template/sync_common.py` to copy it into each script.
import argparse
import contextlib
import importlib
import json
import os
import re
import socket
import sys
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote

EXIT_OK, EXIT_FAILED, EXIT_SETTINGS, EXIT_AUTH, EXIT_DRIVER = 0, 1, 2, 3, 4
NETWORK_HINT = (
    "Check the host and port, and whether a firewall, proxy or VPN blocks the connection."
)
TLS_HINT = "Point the CA setting at the CA bundle that signed the server certificate."
SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_ENV = SCRIPT_DIR / ".env"
MIN_SCRUB_LENGTH = 3  # shorter "secrets" would blank out ordinary letters

_ENV_LINE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
_PLACEHOLDER = re.compile(r"^<[^<>]+>$")
_TRUE = ("1", "true", "yes", "on")

# (regex searched in "<ExceptionType>: <message>", code, exit code, message, hint)
Rule = tuple[str, str, int, str, str]


class CheckError(Exception):
    """A failure with a code, an exit code and a hint. Never contains a secret."""

    def __init__(self, code: str, exit_code: int, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code
        self.message = message
        self.hint = hint


def _unquote(raw: str) -> str:
    raw = raw.strip()
    if raw[:1] in ("'", '"'):
        end = raw.find(raw[0], 1)
        if end > 0 and (raw[end + 1 :].strip() == "" or raw[end + 1 :].lstrip().startswith("#")):
            return raw[1:end]
    return re.split(r"\s+#", raw, maxsplit=1)[0].strip()


def load_env(path: Path, environ: MutableMapping[str, str]) -> None:
    """Read KEY=VALUE lines into ``environ``.

    Real environment variables win. Within the file a later line for the same key replaces an
    earlier one, so uncommenting a line at the end of .env takes effect. Values may be quoted;
    a quoted value may be followed by a comment: KEY="a #b" # note gives `a #b`.
    """
    if not path.is_file():
        return
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _ENV_LINE.match(stripped)
        if match:
            values[match.group(1)] = _unquote(match.group(2))
    for key, value in values.items():
        if key not in environ:
            environ[key] = value


def bad_setting(code: str, message: str, hint: str = "Edit .env.") -> CheckError:
    return CheckError(code, EXIT_SETTINGS, message, hint)


def local_path(value: str | None) -> str | None:
    """Relative paths in .env are relative to this script's folder, not the current one."""
    if not value:
        return value
    path = Path(value).expanduser()
    return str(path if path.is_absolute() else SCRIPT_DIR / path)


class Env:
    """Typed access to settings. Every error exits 2 and names the key, never its value."""

    def __init__(self, environ: Mapping[str, str]) -> None:
        self._environ = environ
        self.secrets: list[str] = []

    def _raw(self, key: str) -> str:
        value = (self._environ.get(key) or "").strip()
        if _PLACEHOLDER.match(value):
            raise bad_setting("PLACEHOLDER_SETTING", f"{key} still has its placeholder value.")
        return value

    def get(self, key: str, default: str | None = None) -> str | None:
        return self._raw(key) or default

    def secret(self, key: str) -> str | None:
        """Like get, but not stripped, and the value is scrubbed from every message."""
        value = self._environ.get(key) or ""
        if _PLACEHOLDER.match(value.strip()):
            raise bad_setting("PLACEHOLDER_SETTING", f"{key} still has its placeholder value.")
        if value:
            self.secrets.append(value)
        return value or None

    def require(self, *keys: str) -> None:
        missing = [key for key in keys if not self._raw(key)]
        if missing:
            raise bad_setting("MISSING_SETTING", f"Missing settings: {', '.join(missing)}.")

    def integer(self, key: str, default: int, low: int = 0, high: int = 2**31) -> int:
        raw = self._raw(key)
        if not raw:
            return default
        if not raw.lstrip("-").isdigit() or not low <= int(raw) <= high:
            raise bad_setting("BAD_SETTING", f"{key} must be a whole number from {low} to {high}.")
        return int(raw)

    def port(self, key: str, default: int) -> int:
        return self.integer(key, default, 1, 65535)

    def seconds(self, key: str, default: float) -> float:
        raw = self._raw(key)
        if not raw:
            return default
        try:
            value = float(raw)
        except ValueError:
            value = 0.0
        if value <= 0:
            raise bad_setting("BAD_SETTING", f"{key} must be a number of seconds above 0.")
        return value

    def flag(self, key: str) -> bool:
        return self._raw(key).lower() in _TRUE

    def choice(self, key: str, choices: Sequence[str], default: str) -> str:
        value = (self._raw(key) or default).lower()
        if value not in choices:
            raise bad_setting("BAD_SETTING", f"{key} must be one of: {', '.join(choices)}.")
        return value

    def path(self, key: str, *, must_exist: bool = True) -> str | None:
        value = local_path(self._raw(key) or None)
        if value and must_exist and not Path(value).exists():
            raise bad_setting("FILE_NOT_FOUND", f"{key} points to a file that does not exist.")
        return value


def parse_endpoints(raw: str, default_port: int) -> list[tuple[str, int]]:
    """``h1:p1,h2,[::1]:p3`` -> [(h1, p1), (h2, default), (::1, p3)]."""
    endpoints = []
    for part in (p.strip() for p in raw.split(",")):
        if not part:
            continue
        match = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?|([^:\s]+)(?::(\d+))?", part)
        if not match:
            raise bad_setting("BAD_HOST", f"Cannot read host {part!r}.")
        host = match.group(1) or match.group(3)
        port_text = match.group(2) or match.group(4)
        port = int(port_text) if port_text else default_port
        if not 0 < port < 65536:
            raise bad_setting("BAD_PORT", f"Port {port} is out of range.")
        endpoints.append((host, port))
    if not endpoints:
        raise bad_setting("MISSING_SETTING", "No host given.")
    return endpoints


def check_tcp(endpoints: Sequence[tuple[str, int]], timeout: float, report: Report) -> None:
    """Open and close a TCP connection to each endpoint, so network problems show first.

    Passes when at least one endpoint answers; the others become warnings.
    """
    failures = []
    reachable = []
    for host, port in endpoints:
        try:
            socket.create_connection((host, port), timeout=timeout).close()
            reachable.append(f"{host}:{port}")
        except TimeoutError:
            failures.append((f"{host}:{port}", "no answer", "TCP_TIMEOUT"))
        except socket.gaierror:
            failures.append((f"{host}:{port}", "host name not found", "DNS_FAILED"))
        except OSError as exc:
            failures.append((f"{host}:{port}", type(exc).__name__, "TCP_FAILED"))
    if not reachable:
        detail = "; ".join(f"{where}: {why}" for where, why, _ in failures)
        raise CheckError(failures[0][2], EXIT_FAILED, f"Cannot reach {detail}.", NETWORK_HINT)
    for where, why, _ in failures:
        report.warnings.append(f"{where} is not reachable ({why}).")
    report.step("network", ", ".join(reachable) + " reachable")


def scrub(text: str, secrets: Sequence[str]) -> str:
    for secret in sorted(secrets, key=len, reverse=True):
        if secret and len(secret) >= MIN_SCRUB_LENGTH:
            text = text.replace(secret, "***")
            if quote(secret, safe="") != secret:
                text = text.replace(quote(secret, safe=""), "***")
    return text


COMMON_RULES: tuple[Rule, ...] = (
    (
        r"CERTIFICATE_VERIFY_FAILED|certificate verify failed|self[- ]signed certificate",
        "TLS_CERT",
        EXIT_SETTINGS,
        "The server's TLS certificate is not trusted.",
        TLS_HINT,
    ),
    (
        r"WRONG_VERSION_NUMBER|wrong version number|UNSUPPORTED_PROTOCOL|unsupported protocol",
        "TLS_MISMATCH",
        EXIT_SETTINGS,
        "TLS is on at one end and off at the other.",
        "Check the TLS setting and the port: the server may expect plain text, or the reverse.",
    ),
    (
        r"hostname mismatch|doesn't match|does not match .*certificate",
        "TLS_HOSTNAME",
        EXIT_SETTINGS,
        "The certificate is for another host name.",
        "Connect with the name the certificate was issued for.",
    ),
    (
        r"gaierror|Name or service not known|nodename nor servname|getaddrinfo failed|"
        r"No address associated|Temporary failure in name resolution|could not translate host",
        "DNS_FAILED",
        EXIT_FAILED,
        "The host name could not be resolved.",
        "Check the host name, or use an IP address.",
    ),
    (
        r"ConnectionRefused|Connection refused|actively refused",
        "TCP_REFUSED",
        EXIT_FAILED,
        "The connection was refused.",
        NETWORK_HINT,
    ),
    (
        r"TimeoutError|timed out|Timeout",
        "TIMEOUT",
        EXIT_FAILED,
        "The connection timed out.",
        NETWORK_HINT,
    ),
    (
        r"ConnectionResetError|Connection reset|EOF occurred|unexpected eof|closed the connection",
        "CONNECTION_CLOSED",
        EXIT_FAILED,
        "The server closed the connection.",
        "A TLS mismatch or a firewall can do this. Check the TLS setting and the port.",
    ),
)


def classify_error(exc: BaseException, rules: Sequence[Rule], secrets: Sequence[str]) -> CheckError:
    """Turn a driver or network exception into a CheckError with a hint."""
    if isinstance(exc, CheckError):
        return exc
    text = scrub(f"{type(exc).__name__}: {exc}".strip(), secrets)
    first = text.splitlines()[0] if text else type(exc).__name__
    for pattern, code, exit_code, message, hint in (*rules, *COMMON_RULES):
        if re.search(pattern, text, re.IGNORECASE):
            return CheckError(code, exit_code, f"{message} Driver says: {first}", hint)
    return CheckError("UNEXPECTED", EXIT_FAILED, first)


def require_driver(import_name: str, script: str) -> Any:
    """Import a driver, never this script: a tool named like its driver (redis.py) would
    otherwise import itself, because Python puts the script's folder first on sys.path."""
    saved = sys.path[:]
    sys.path[:] = [p for p in sys.path if Path(p or ".").resolve() != SCRIPT_DIR]
    try:
        return importlib.import_module(import_name)
    except ImportError:
        raise CheckError(
            "DRIVER_MISSING",
            EXIT_DRIVER,
            f"The {import_name} package is not installed.",
            f"Run with `uv run {script}`, not `python {script}`.",
        ) from None
    finally:
        sys.path[:] = saved


@dataclass
class Item:
    name: str
    value: Any
    status: Literal["ok", "not visible", "error"] = "ok"


@dataclass
class Report:
    steps: list[dict[str, str]] = field(default_factory=list)
    info: list[Item] = field(default_factory=list)
    permissions: list[Item] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: CheckError | None = None

    def step(self, name: str, detail: str = "", status: str = "ok") -> None:
        self.steps.append({"name": name, "status": status, "detail": detail})


def probe(
    items: list[Item],
    name: str,
    fn: Callable[[], Any],
    *,
    denied: Sequence[str] = (),
    rules: Sequence[Rule] = (),
    secrets: Sequence[str] = (),
) -> None:
    """Run one info or permission probe. Denied means "not visible"; nothing here is fatal."""
    try:
        items.append(Item(name, fn()))
    except Exception as exc:  # noqa: BLE001 - each probe stands alone
        text = f"{type(exc).__name__}: {exc}"
        if any(re.search(p, text, re.IGNORECASE) for p in denied):
            items.append(Item(name, None, "not visible"))
        else:
            items.append(Item(name, classify_error(exc, rules, secrets).message, "error"))


def rows_value(rows: Sequence[Sequence[Any]]) -> Any:
    if len(rows) == 1 and len(rows[0]) == 1:
        return rows[0][0]
    if rows and all(len(r) == 1 for r in rows):
        return [r[0] for r in rows]
    return [list(r) for r in rows]


def sql_value(conn: Any, sql: str, params: Sequence[Any] | None = None) -> Any:
    """Run one query on a DB-API connection: a single value, a list, or a list of rows."""
    cursor = conn.cursor()
    try:
        if params is None:
            cursor.execute(sql)
        else:
            cursor.execute(sql, params)
        return rows_value([tuple(r) for r in cursor.fetchall()])
    finally:
        with contextlib.suppress(Exception):
            cursor.close()


def _format_value(value: Any) -> str:
    if isinstance(value, dict):
        value = [f"{k}: {v}" for k, v in value.items()]
    if isinstance(value, (list, tuple)):
        if not value:
            return "(none)"
        return "\n      " + "\n      ".join(
            ", ".join(map(str, v)) if isinstance(v, (list, tuple)) else str(v) for v in value
        )
    return str(value)


def print_human(report: Report) -> None:
    for step in report.steps:
        detail = f": {step['detail']}" if step["detail"] else ""
        print(f"[{step['status']}] {step['name']}{detail}")
    for title, items in (("Info", report.info), ("Permissions", report.permissions)):
        if not items:
            continue
        print(f"\n{title}")
        for item in items:
            if item.status == "error":
                shown = f"error: {item.value}"
            elif item.status == "not visible":
                shown = "not visible"
            else:
                shown = _format_value(item.value)
            print(f"  {item.name}: {shown}")
    for warning in report.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    if report.error:
        print(f"error: {report.error.code}: {report.error.message}", file=sys.stderr)
        if report.error.hint:
            print(f"hint: {report.error.hint}", file=sys.stderr)


def print_json(report: Report, exit_code: int) -> None:
    error = report.error
    data = {
        "ok": error is None,
        "exit_code": exit_code,
        "steps": report.steps,
        "info": [asdict(i) for i in report.info],
        "permissions": [asdict(i) for i in report.permissions],
        "warnings": report.warnings,
        "error": (
            {"code": error.code, "message": error.message, "hint": error.hint} if error else None
        ),
    }
    print(json.dumps(data, indent=2, default=str))
    if error:
        print(f"error: {error.code}: {error.message}", file=sys.stderr)


@dataclass
class Ctx:
    env: Env
    report: Report
    args: argparse.Namespace
    stack: contextlib.ExitStack
    show_info: bool
    show_perms: bool
    driver: Any = None

    def probe(self, items: list[Item], name: str, fn: Callable[[], Any], **kw: Any) -> None:
        kw.setdefault("secrets", self.env.secrets)
        probe(items, name, fn, **kw)


def run(
    description: str,
    check: Callable[[Ctx], None],
    *,
    argv: list[str] | None,
    environ: MutableMapping[str, str] | None,
    rules: Sequence[Rule] = (),
    driver: Any = None,
    extra_args: Callable[[argparse.ArgumentParser], None] | None = None,
) -> int:
    """Parse flags, load .env, run ``check`` and print the report. Returns the exit code."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--info", action="store_true", help="print identity and server info")
    parser.add_argument("--perms", action="store_true", help="print what the account may do")
    parser.add_argument("--all", action="store_true", help="same as --info --perms")
    parser.add_argument("--json", action="store_true", help="print JSON on stdout")
    parser.add_argument("--env", type=Path, help="settings file (default: .env next to the script)")
    if extra_args:
        extra_args(parser)
    args = parser.parse_args(argv)
    environ = os.environ if environ is None else environ
    load_env(args.env or DEFAULT_ENV, environ)
    env = Env(environ)
    report = Report()
    stack = contextlib.ExitStack()
    ctx = Ctx(
        env=env,
        report=report,
        args=args,
        stack=stack,
        show_info=args.info or args.all or (environ.get("SHOW_INFO") or "").lower() in _TRUE,
        show_perms=args.perms
        or args.all
        or (environ.get("SHOW_PERMISSIONS") or "").lower() in _TRUE,
        driver=driver,
    )
    try:
        check(ctx)
    except CheckError as exc:
        report.error = exc
    except Exception as exc:  # noqa: BLE001 - classified, never a traceback with secrets
        report.error = classify_error(exc, rules, env.secrets)
    finally:
        # ExitStack runs every callback even if one fails; a failed close never hides
        # the result.
        with contextlib.suppress(Exception):
            stack.close()
    report.warnings = [scrub(w, env.secrets) for w in report.warnings]
    exit_code = report.error.exit_code if report.error else EXIT_OK
    if args.json:
        print_json(report, exit_code)
    else:
        print_human(report)
    return exit_code


# --- kit common: end ---

import time  # noqa: E402
from urllib.parse import urlsplit  # noqa: E402

RULES: tuple[Rule, ...] = (
    (
        r"InvalidAccessKeyId|InvalidClientTokenId|AWS Access Key Id you provided does not exist",
        "AUTH_FAILED",
        EXIT_AUTH,
        "The access key does not exist.",
        "Check S3_ACCESS_KEY_ID (and S3_ENDPOINT for non-AWS storage).",
    ),
    (
        r"SignatureDoesNotMatch|request signature we calculated does not match",
        "BAD_SECRET",
        EXIT_AUTH,
        "The secret key is wrong.",
        "Check S3_SECRET_ACCESS_KEY.",
    ),
    (
        r"ExpiredToken|RequestExpired|token has expired|Token has expired",
        "TOKEN_EXPIRED",
        EXIT_AUTH,
        "The temporary credentials or SSO session have expired.",
        "Get fresh credentials (aws sso login, or a new session token).",
    ),
    (
        r"AuthorizationHeaderMalformed|PermanentRedirect|IllegalLocationConstraint|"
        r"\(301\)|wrong region|region .* is wrong",
        "WRONG_REGION",
        EXIT_SETTINGS,
        "The bucket lives in another region.",
        "Set S3_REGION to the bucket's region.",
    ),
    (
        r"NoSuchBucket|\(404\) when calling the HeadBucket|Not Found",
        "NO_BUCKET",
        EXIT_SETTINGS,
        "The bucket does not exist.",
        "Check S3_BUCKET (and S3_ENDPOINT).",
    ),
    (
        r"AccessDenied|\(403\)|Forbidden|not authorized",
        "ACCESS_DENIED",
        EXIT_AUTH,
        "The credentials may not do this on the bucket.",
        "Ask for s3:ListBucket on the bucket (and s3:PutObject / s3:DeleteObject for the "
        "write test); check bucket policies and VPC endpoint policies too.",
    ),
    (
        r"NoCredentialsError|Unable to locate credentials|PartialCredentialsError",
        "NO_CREDENTIALS",
        EXIT_SETTINGS,
        "No AWS credentials were found.",
        "Set S3_ACCESS_KEY_ID and S3_SECRET_ACCESS_KEY, or S3_PROFILE.",
    ),
    (
        r"ProfileNotFound|config profile .* could not be found",
        "NO_PROFILE",
        EXIT_SETTINGS,
        "The AWS profile does not exist.",
        "Check S3_PROFILE against ~/.aws/config.",
    ),
    (
        r"SSLError|CERTIFICATE_VERIFY_FAILED",
        "TLS_FAILED",
        EXIT_SETTINGS,
        "The TLS connection failed.",
        "Check S3_ENDPOINT (http or https) and S3_CA.",
    ),
    (
        r"EndpointConnectionError|Could not connect to the endpoint|ConnectTimeout",
        "CANNOT_CONNECT",
        EXIT_FAILED,
        "Could not reach the S3 endpoint.",
        NETWORK_HINT,
    ),
)
DENIED = (r"AccessDenied", r"\(403\)", r"Forbidden", r"NotImplemented", r"not authorized")
LIST_LIMIT = 50


def read_settings(env: Env) -> dict[str, Any]:
    key_id = env.get("S3_ACCESS_KEY_ID")
    secret = env.secret("S3_SECRET_ACCESS_KEY")
    if bool(key_id) != bool(secret):
        raise bad_setting(
            "MISSING_SETTING", "Set both S3_ACCESS_KEY_ID and S3_SECRET_ACCESS_KEY, or neither."
        )
    endpoint = env.get("S3_ENDPOINT")
    region = env.get("S3_REGION")
    if endpoint:
        parts = urlsplit(endpoint)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise bad_setting("BAD_SETTING", "S3_ENDPOINT must look like https://host:9000.")
        target = (parts.hostname, parts.port or (443 if parts.scheme == "https" else 80))
    else:
        target = (f"s3.{region}.amazonaws.com" if region else "s3.amazonaws.com", 443)
    bucket = env.get("S3_BUCKET")
    if bucket and ("/" in bucket or bucket.startswith("s3:")):
        raise bad_setting(
            "BAD_SETTING", "S3_BUCKET is the bucket name only; put folders in S3_PREFIX."
        )
    write_test = env.flag("S3_WRITE_TEST")
    if write_test and not bucket:
        raise bad_setting("MISSING_SETTING", "S3_WRITE_TEST needs S3_BUCKET.")
    return {
        "key_id": key_id,
        "secret": secret,
        "token": env.secret("S3_SESSION_TOKEN"),
        "profile": env.get("S3_PROFILE"),
        "region": region,
        "endpoint": endpoint,
        "target": target,
        "bucket": bucket,
        "prefix": (env.get("S3_PREFIX") or "").lstrip("/"),
        "path_style": env.flag("S3_PATH_STYLE") or bool(endpoint and not env.get("S3_PATH_STYLE")),
        "verify": env.path("S3_CA") or None,
        "write_test": write_test,
        "timeout": env.seconds("S3_TIMEOUT", 10.0),
    }


def make_client(driver: Any, settings: dict[str, Any]) -> tuple[Any, Any, dict]:
    session_kwargs: dict[str, Any] = {}
    if settings["key_id"]:
        session_kwargs |= {
            "aws_access_key_id": settings["key_id"],
            "aws_secret_access_key": settings["secret"],
            "aws_session_token": settings["token"],
        }
    elif settings["profile"]:
        session_kwargs["profile_name"] = settings["profile"]
    if settings["region"]:
        session_kwargs["region_name"] = settings["region"]
    session = driver.Session(**session_kwargs)
    config = driver.config.Config(
        connect_timeout=settings["timeout"],
        read_timeout=settings["timeout"],
        retries={"max_attempts": 1},
        user_agent_extra="debox-kit",
        s3={"addressing_style": "path" if settings["path_style"] else "auto"},
    )
    kwargs: dict[str, Any] = {"config": config}
    if settings["endpoint"]:
        kwargs["endpoint_url"] = settings["endpoint"]
    if settings["verify"]:
        kwargs["verify"] = settings["verify"]
    return session, session.client("s3", **kwargs), kwargs


def _load_driver() -> Any:
    import importlib

    boto3 = require_driver("boto3", "s3.py")
    boto3.config = importlib.import_module("botocore.config")
    return boto3


def check(ctx: Ctx) -> None:
    settings = read_settings(ctx.env)
    where = settings["endpoint"] or f"AWS {settings['region'] or '(region from AWS config)'}"
    source = "keys" if settings["key_id"] else settings["profile"] or "AWS default chain"
    bucket = settings["bucket"]
    ctx.report.step("settings", f"{source} @ {where}" + (f", bucket {bucket}" if bucket else ""))
    check_tcp([settings["target"]], settings["timeout"], ctx.report)
    driver = ctx.driver or _load_driver()
    session, s3, kwargs = make_client(driver, settings)
    ctx.stack.callback(s3.close)
    buckets: list[str] | None = None
    if bucket:
        open_bucket(s3, bucket)
        ctx.report.step(
            "login", f"boto3 {getattr(driver, '__version__', '?')}: bucket {bucket} open"
        )
        listing = s3.list_objects_v2(
            Bucket=bucket, Prefix=settings["prefix"], Delimiter="/", MaxKeys=LIST_LIMIT
        )
        folders = [p["Prefix"] for p in listing.get("CommonPrefixes", [])]
        objects = [o["Key"] for o in listing.get("Contents", [])]
        more = " (more)" if listing.get("IsTruncated") else ""
        ctx.report.step(
            "list",
            f"{bucket}/{settings['prefix']}: {len(folders)} folders, {len(objects)} objects{more}",
        )
    else:
        buckets = [b["Name"] for b in s3.list_buckets().get("Buckets", [])]
        ctx.report.step("login", f"boto3 {getattr(driver, '__version__', '?')}")
        ctx.report.step("list buckets", f"{len(buckets)} visible")
        folders, objects = [], []
    if ctx.show_info:
        if not settings["endpoint"]:
            ctx.probe(ctx.report.info, "identity", lambda: _identity(session, kwargs), rules=RULES)
        if bucket:
            ctx.probe(
                ctx.report.info,
                "bucket_region",
                lambda: (
                    s3.get_bucket_location(Bucket=bucket).get("LocationConstraint") or "us-east-1"
                ),
                denied=DENIED,
                rules=RULES,
            )
            ctx.probe(
                ctx.report.info,
                "versioning",
                lambda: s3.get_bucket_versioning(Bucket=bucket).get("Status") or "off",
                denied=DENIED,
                rules=RULES,
            )
    if ctx.show_perms:
        if bucket:
            entries = folders + objects
            ctx.report.permissions.append(Item("entries", entries[:LIST_LIMIT] or "(empty)"))
            ctx.probe(
                ctx.report.permissions,
                "visible_buckets",
                lambda: [b["Name"] for b in s3.list_buckets().get("Buckets", [])][:LIST_LIMIT],
                denied=DENIED,
                rules=RULES,
            )
        else:
            ctx.report.permissions.append(
                Item("visible_buckets", (buckets or [])[:LIST_LIMIT] or "(none)")
            )
    if settings["write_test"]:
        ctx.report.step("write test", write_test(s3, bucket, settings["prefix"]))
    elif ctx.show_perms and bucket:
        ctx.report.permissions.append(Item("write_test", "skipped (set S3_WRITE_TEST=1)"))


def open_bucket(s3: Any, bucket: str) -> None:
    """HeadBucket; on a bare 403 (HEAD answers carry no error code) ask again with a
    ListObjects call, whose error says whether the key, the secret or the policy is wrong."""
    try:
        s3.head_bucket(Bucket=bucket)
    except Exception as exc:
        if "(403)" not in str(exc):
            raise
        s3.list_objects_v2(Bucket=bucket, MaxKeys=1)
        raise


def write_test(s3: Any, bucket: str, prefix: str) -> str:
    key = f"{prefix}.debox-kit-{int(time.time())}.tmp"
    s3.put_object(Bucket=bucket, Key=key, Body=b"debox kit write test\n")
    s3.delete_object(Bucket=bucket, Key=key)
    return f"uploaded and deleted {key}"


def _identity(session: Any, kwargs: dict[str, Any]) -> str:
    sts_kwargs = {k: v for k, v in kwargs.items() if k == "verify"}
    sts = session.client("sts", **sts_kwargs)
    try:
        return sts.get_caller_identity()["Arn"]
    finally:
        sts.close()


def main(
    argv: list[str] | None = None,
    *,
    driver: Any = None,
    environ: MutableMapping[str, str] | None = None,
) -> int:
    return run(
        "Amazon S3 connection check.",
        check,
        argv=argv,
        environ=environ,
        rules=RULES,
        driver=driver,
    )


if __name__ == "__main__":
    sys.exit(main())
