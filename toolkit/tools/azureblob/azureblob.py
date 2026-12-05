"""Azure Blob Storage connection check.

Signs in with a connection string, an account key, a SAS token or Microsoft Entra ID, opens
a container and lists blobs (or lists containers when no container is set) and, on
request, prints the account facts and what the credentials may see; with
``AZBLOB_WRITE_TEST=1`` it also uploads and deletes a small blob. Works with Data Lake
Storage Gen2 accounts and the Azurite emulator. Self-contained: needs only this file,
``.env`` and ``pyproject.toml``. Run it with::

    uv run azureblob.py            # login check and listing
    uv run azureblob.py --all      # plus account facts and visible containers
    uv run azureblob.py --json     # machine-readable output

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
        r"AADSTS\d+|ClientAuthenticationError|CredentialUnavailableError",
        "ENTRA_LOGIN_FAILED",
        EXIT_AUTH,
        "Microsoft Entra ID did not give a token.",
        "Check AZBLOB_TENANT_ID, AZBLOB_CLIENT_ID and AZBLOB_CLIENT_SECRET (or az login).",
    ),
    (
        r"AuthenticationFailed|Server failed to authenticate the request|"
        r"Signature did not match|sig.* is not valid|Signed expiry time",
        "AUTH_FAILED",
        EXIT_AUTH,
        "The key, SAS token or connection string was not accepted (or the SAS expired).",
        "Check AZBLOB_KEY / AZBLOB_SAS / AZBLOB_CONNECTION_STRING; SAS tokens expire.",
    ),
    (
        r"AuthorizationPermissionMismatch|AuthorizationResourceTypeMismatch|"
        r"AuthorizationFailure|not authorized to perform this operation|"
        r"KeyBasedAuthenticationNotPermitted",
        "ACCESS_DENIED",
        EXIT_AUTH,
        "The credentials may not do this (role, SAS permissions, firewall, or keys disabled).",
        "Entra ID needs a data role such as Storage Blob Data Reader (Contributor to write); "
        "a SAS needs list/read (write/delete) rights; check the account's network rules.",
    ),
    (
        r"ContainerNotFound|The specified container does not exist",
        "NO_CONTAINER",
        EXIT_SETTINGS,
        "The container does not exist.",
        "Check AZBLOB_CONTAINER.",
    ),
    (
        r"ResourceNotFound|AccountIsDisabled|InvalidUri|getaddrinfo failed|"
        r"Name or service not known",
        "NO_ACCOUNT",
        EXIT_SETTINGS,
        "The storage account was not found.",
        "Check AZBLOB_ACCOUNT_URL (https://<account>.blob.core.windows.net).",
    ),
    (
        r"Connection string is either blank or malformed|Connection string missing",
        "BAD_CONNECTION_STRING",
        EXIT_SETTINGS,
        "The connection string is not valid.",
        "Copy it again from the portal (Access keys) or use AZBLOB_ACCOUNT_URL and a key.",
    ),
    (
        r"ServiceRequestError|Failed to establish a new connection|Connection refused",
        "CANNOT_CONNECT",
        EXIT_FAILED,
        "Could not reach the storage account.",
        NETWORK_HINT,
    ),
)
DENIED = (
    r"AuthorizationPermissionMismatch",
    r"AuthorizationFailure",
    r"AuthorizationResourceTypeMismatch",
)
AUTH_MODES = ("connection-string", "key", "sas", "entra")
LIST_LIMIT = 50


def read_settings(env: Env) -> dict[str, Any]:
    conn = env.secret("AZBLOB_CONNECTION_STRING")
    key = env.secret("AZBLOB_KEY")
    sas = env.secret("AZBLOB_SAS")
    default = "connection-string" if conn else "key" if key else "sas" if sas else "entra"
    auth = env.choice("AZBLOB_AUTH", AUTH_MODES, default)
    url = env.get("AZBLOB_ACCOUNT_URL")
    if auth == "connection-string":
        env.require("AZBLOB_CONNECTION_STRING")
        url = url or _conn_value(conn or "", "BlobEndpoint") or _url_from_conn(conn or "")
    else:
        env.require("AZBLOB_ACCOUNT_URL")
        if auth == "key":
            env.require("AZBLOB_KEY")
        elif auth == "sas":
            env.require("AZBLOB_SAS")
    parts = urlsplit(url or "")
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise bad_setting(
            "BAD_SETTING",
            "AZBLOB_ACCOUNT_URL must look like https://<account>.blob.core.windows.net.",
        )
    if parts.query:
        raise bad_setting("BAD_SETTING", "Put the SAS token in AZBLOB_SAS, not in the URL.")
    container = env.get("AZBLOB_CONTAINER")
    write_test = env.flag("AZBLOB_WRITE_TEST")
    if write_test and not container:
        raise bad_setting("MISSING_SETTING", "AZBLOB_WRITE_TEST needs AZBLOB_CONTAINER.")
    settings = {
        "auth": auth,
        "conn": conn,
        "key": key,
        "sas": (sas or "").lstrip("?"),
        "url": url.rstrip("/") if url else url,
        "endpoint": (parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)),
        "account": _account_name(conn, parts),
        "tenant": env.get("AZBLOB_TENANT_ID"),
        "client_id": env.get("AZBLOB_CLIENT_ID"),
        "client_secret": env.secret("AZBLOB_CLIENT_SECRET"),
        "container": container,
        "prefix": (env.get("AZBLOB_PREFIX") or "").lstrip("/"),
        "write_test": write_test,
        "timeout": env.seconds("AZBLOB_TIMEOUT", 10.0),
    }
    if auth == "entra" and (settings["client_id"] or settings["client_secret"]):
        env.require("AZBLOB_TENANT_ID", "AZBLOB_CLIENT_ID", "AZBLOB_CLIENT_SECRET")
    return settings


def _conn_value(conn: str, name: str) -> str | None:
    for part in conn.split(";"):
        key, _, value = part.partition("=")
        if key.strip().lower() == name.lower():
            return value.strip()
    return None


def _url_from_conn(conn: str) -> str | None:
    account = _conn_value(conn, "AccountName")
    if not account:
        return None
    protocol = _conn_value(conn, "DefaultEndpointsProtocol") or "https"
    suffix = _conn_value(conn, "EndpointSuffix") or "core.windows.net"
    return f"{protocol}://{account}.blob.{suffix}"


def _account_name(conn: str | None, parts: Any) -> str | None:
    if conn and _conn_value(conn, "AccountName"):
        return _conn_value(conn, "AccountName")
    host = parts.hostname or ""
    if ".blob." in host:
        return host.split(".", 1)[0]
    path = parts.path.strip("/")  # Azurite: http://127.0.0.1:10000/devstoreaccount1
    return path.split("/", 1)[0] or None


def _load_driver() -> Any:
    import importlib
    import types

    blob = require_driver("azure.storage.blob", "azureblob.py")
    return types.SimpleNamespace(
        __version__=getattr(blob, "__version__", "?"),
        BlobServiceClient=blob.BlobServiceClient,
        identity=lambda: importlib.import_module("azure.identity"),
    )


def make_service(driver: Any, settings: dict[str, Any]) -> Any:
    kwargs: dict[str, Any] = {"connection_timeout": settings["timeout"], "user_agent": "debox-kit"}
    auth = settings["auth"]
    if auth == "connection-string":
        return driver.BlobServiceClient.from_connection_string(settings["conn"], **kwargs)
    if auth == "key":
        credential: Any = {"account_name": settings["account"], "account_key": settings["key"]}
    elif auth == "sas":
        credential = settings["sas"]
    elif settings["client_id"]:
        credential = driver.identity().ClientSecretCredential(
            settings["tenant"], settings["client_id"], settings["client_secret"]
        )
    else:
        credential = driver.identity().DefaultAzureCredential(
            exclude_interactive_browser_credential=True
        )
    return driver.BlobServiceClient(settings["url"], credential=credential, **kwargs)


def check(ctx: Ctx) -> None:
    settings = read_settings(ctx.env)
    container = settings["container"]
    target = settings["url"] + (f"/{container}" if container else "")
    ctx.report.step("settings", f"{settings['auth']} @ {target}")
    check_tcp([settings["endpoint"]], settings["timeout"], ctx.report)
    driver = ctx.driver or _load_driver()
    service = make_service(driver, settings)
    ctx.stack.callback(service.close)
    containers: list[str] | None = None
    entries: list[str] = []
    if container:
        client = service.get_container_client(container)
        props = client.get_container_properties()
        ctx.report.step(
            "login", f"azure-storage-blob {driver.__version__}: container {container} open"
        )
        for item in client.walk_blobs(name_starts_with=settings["prefix"] or None, delimiter="/"):
            entries.append(item.name)
            if len(entries) >= LIST_LIMIT:
                break
        ctx.report.step("list", f"{container}/{settings['prefix']}: {len(entries)} entries")
    else:
        containers = []
        for item in service.list_containers(results_per_page=LIST_LIMIT):
            containers.append(item.name)
            if len(containers) >= LIST_LIMIT:
                break
        ctx.report.step("login", f"azure-storage-blob {driver.__version__}")
        ctx.report.step("list containers", f"{len(containers)} visible")
        props = None
    if ctx.show_info:
        ctx.report.info.append(Item("account", settings["account"]))
        ctx.probe(ctx.report.info, "account_info", lambda: _account_info(service), denied=DENIED)
        if props is not None:
            ctx.report.info.append(
                Item("public_access", getattr(props, "public_access", None) or "off")
            )
            lease = getattr(props, "lease", None)
            ctx.report.info.append(Item("lease_state", getattr(lease, "state", None)))
    if ctx.show_perms:
        if container:
            ctx.report.permissions.append(Item("entries", entries or "(empty)"))
            ctx.probe(
                ctx.report.permissions,
                "visible_containers",
                lambda: [c.name for c in service.list_containers(results_per_page=LIST_LIMIT)][
                    :LIST_LIMIT
                ],
                denied=DENIED,
                rules=RULES,
            )
        else:
            ctx.report.permissions.append(Item("visible_containers", containers or "(none)"))
    if settings["write_test"]:
        ctx.report.step("write test", write_test(service, container, settings["prefix"]))
    elif ctx.show_perms and container:
        ctx.report.permissions.append(Item("write_test", "skipped (set AZBLOB_WRITE_TEST=1)"))


def _account_info(service: Any) -> str:
    info = service.get_account_information()
    hns = " (Data Lake Gen2)" if info.get("is_hns_enabled") else ""
    return f"{info.get('account_kind')} {info.get('sku_name')}{hns}"


def write_test(service: Any, container: str, prefix: str) -> str:
    name = f"{prefix}.debox-kit-{int(time.time())}.tmp"
    blob = service.get_blob_client(container, name)
    blob.upload_blob(b"debox kit write test\n", overwrite=True)
    blob.delete_blob()
    return f"uploaded and deleted {name}"


def main(
    argv: list[str] | None = None,
    *,
    driver: Any = None,
    environ: MutableMapping[str, str] | None = None,
) -> int:
    return run(
        "Azure Blob Storage connection check.",
        check,
        argv=argv,
        environ=environ,
        rules=RULES,
        driver=driver,
    )


if __name__ == "__main__":
    sys.exit(main())
