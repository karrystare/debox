"""Microsoft Exchange connection check (EWS for on-premises / OWA servers, or Microsoft Graph).

``EXCHANGE_MODE=ews`` logs in to Exchange Web Services, the API behind Outlook on the web
(OWA) on Exchange Server 2013-2019 and Subscription Edition, with NTLM, basic or OAuth, and
opens the mailbox: inbox count, server version and, on request, the top-level folders.
``EXCHANGE_MODE=graph`` gets an app token from Microsoft Entra ID (client credentials) or
uses a token you give, and reads the mailbox through Microsoft Graph. It never sends,
moves or deletes mail. Self-contained: needs only this file, ``.env`` and ``pyproject.toml``.
Run it with::

    uv run exchange.py            # login check and inbox count
    uv run exchange.py --all      # plus server facts and folders
    uv run exchange.py --json     # machine-readable output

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

import warnings  # noqa: E402
from urllib.parse import quote as url_quote  # noqa: E402
from urllib.parse import urlsplit  # noqa: E402

RULES: tuple[Rule, ...] = (
    (
        r"AADSTS7000215|AADSTS7000222|invalid_client",
        "BAD_CLIENT_SECRET",
        EXIT_AUTH,
        "Entra ID refused the client secret (wrong or expired).",
        "Create a new client secret for the app registration and set EXCHANGE_CLIENT_SECRET.",
    ),
    (
        r"AADSTS700016|AADSTS90002|AADSTS900023|unauthorized_client",
        "BAD_APP",
        EXIT_SETTINGS,
        "Entra ID does not know this app or tenant.",
        "Check EXCHANGE_TENANT_ID and EXCHANGE_CLIENT_ID.",
    ),
    (
        r"ErrorAccessDenied|ErrorImpersonateUserDenied|Access is denied|"
        r"ErrorNonExistentMailbox.*permission|does not have permission|"
        r"Authorization_RequestDenied|AccessDenied",
        "ACCESS_DENIED",
        EXIT_AUTH,
        "The account may not open this mailbox.",
        "EWS: ask for full access to the mailbox (or impersonation). Graph: grant the app "
        "Mail.ReadBasic.All or Mail.Read and admin consent; an application access policy can "
        "also limit which mailboxes it may read.",
    ),
    (
        r"UnauthorizedError|The specified server credentials are invalid|\b401\b|"
        r"Wrong username or password|InvalidAuthenticationToken|TransportError.*401",
        "AUTH_FAILED",
        EXIT_AUTH,
        "The server refused the login.",
        "Check EXCHANGE_USER (DOMAIN\\user or user@domain) and EXCHANGE_PASSWORD, or the "
        "token; basic and NTLM are off in Exchange Online, use EXCHANGE_EWS_AUTH=oauth or graph.",
    ),
    (
        r"ErrorNonExistentMailbox|MailboxNotEnabledForRESTAPI|ResourceNotFound|"
        r"ErrorMailRecipientNotFound|Request_ResourceNotFound",
        "NO_MAILBOX",
        EXIT_SETTINGS,
        "The mailbox does not exist (or has no Exchange licence).",
        "Check EXCHANGE_MAILBOX.",
    ),
    (
        r"AutoDiscoverFailed|ErrorAutoDiscover|Autodiscover|autodiscover",
        "AUTODISCOVER_FAILED",
        EXIT_SETTINGS,
        "Autodiscover did not find the EWS endpoint.",
        "Set EXCHANGE_SERVER to the mail server (e.g. mail.example.com, the OWA host).",
    ),
    (
        r"SSLError|CERTIFICATE_VERIFY_FAILED|certificate verify failed",
        "TLS_FAILED",
        EXIT_SETTINGS,
        "The TLS connection failed.",
        "Point EXCHANGE_CA at the CA that signed the server certificate.",
    ),
    (
        r"ConnectionError|Max retries exceeded|Connection refused|NewConnectionError|"
        r"timed out|RateLimitError",
        "CANNOT_CONNECT",
        EXIT_FAILED,
        "Could not reach the server.",
        NETWORK_HINT,
    ),
)
DENIED = (r"ErrorAccessDenied", r"Access is denied", r"AccessDenied", r"\b403\b")
MODES = ("ews", "graph")
EWS_AUTH = ("ntlm", "basic", "oauth")
GRAPH = "https://graph.microsoft.com"
FOLDER_LIMIT = 50


def read_settings(env: Env) -> dict[str, Any]:
    env.require("EXCHANGE_MAILBOX")
    mode = env.choice("EXCHANGE_MODE", MODES, "ews")
    token = env.secret("EXCHANGE_TOKEN")
    settings: dict[str, Any] = {
        "mode": mode,
        "mailbox": env.get("EXCHANGE_MAILBOX"),
        "user": env.get("EXCHANGE_USER"),
        "password": env.secret("EXCHANGE_PASSWORD"),
        "server": env.get("EXCHANGE_SERVER"),
        "ews_auth": env.choice("EXCHANGE_EWS_AUTH", EWS_AUTH, "ntlm"),
        "tenant": env.get("EXCHANGE_TENANT_ID"),
        "client_id": env.get("EXCHANGE_CLIENT_ID"),
        "client_secret": env.secret("EXCHANGE_CLIENT_SECRET"),
        "token": token,
        "ca": env.path("EXCHANGE_CA"),
        "verify": (env.get("EXCHANGE_VERIFY") or "1").lower() not in ("0", "false", "no", "off"),
        "timeout": env.seconds("EXCHANGE_TIMEOUT", 20.0),
    }
    if "@" not in (settings["mailbox"] or ""):
        raise bad_setting("BAD_SETTING", "EXCHANGE_MAILBOX must be a mail address.")
    app = ("EXCHANGE_TENANT_ID", "EXCHANGE_CLIENT_ID", "EXCHANGE_CLIENT_SECRET")
    if mode == "graph" and not token:
        env.require(*app)
    if mode == "ews":
        if settings["ews_auth"] == "oauth":
            env.require(*app)
        else:
            env.require("EXCHANGE_USER", "EXCHANGE_PASSWORD")
            user = settings["user"] or ""
            if settings["ews_auth"] == "ntlm" and "\\" not in user and "@" not in user:
                raise bad_setting(
                    "BAD_SETTING", "NTLM needs EXCHANGE_USER as DOMAIN\\user or user@domain."
                )
    server = settings["server"]
    if server:
        parts = urlsplit(server if "://" in server else f"https://{server}")
        if not parts.hostname:
            raise bad_setting("BAD_SETTING", "EXCHANGE_SERVER must be a host name or EWS URL.")
        settings["server_host"] = parts.hostname
        settings["ews_url"] = (
            server
            if "://" in server and parts.path not in ("", "/")
            else f"https://{parts.hostname}/EWS/Exchange.asmx"
        )
    return settings


def apply_tls(settings: dict[str, Any], environ: MutableMapping[str, str], report: Report) -> None:
    if settings["ca"]:
        environ["REQUESTS_CA_BUNDLE"] = settings["ca"]
    if not settings["verify"]:
        report.warnings.append("TLS certificate verification is off (EXCHANGE_VERIFY=0).")
        warnings.filterwarnings("ignore", message="Unverified HTTPS request")


# -- Microsoft Graph -------------------------------------------------------------------


def graph_token(driver: Any, settings: dict[str, Any]) -> str:
    if settings["token"]:
        return settings["token"]
    msal = driver.msal()
    app = msal.ConfidentialClientApplication(
        settings["client_id"],
        authority=f"https://login.microsoftonline.com/{settings['tenant']}",
        client_credential=settings["client_secret"],
        timeout=settings["timeout"],
    )
    result = app.acquire_token_for_client(scopes=[f"{GRAPH}/.default"])
    if "access_token" not in result:
        detail = f"{result.get('error')}: {str(result.get('error_description', ''))[:160]}"
        raise RuntimeError(detail)
    return result["access_token"]


def check_graph(ctx: Ctx, settings: dict[str, Any], driver: Any) -> None:
    token = graph_token(driver, settings)
    ctx.env.secrets.append(token)
    ctx.report.step(
        "token", "Microsoft Graph app token" if not settings["token"] else "given token"
    )
    http = driver.requests.Session()
    ctx.stack.callback(http.close)
    http.headers.update({"Authorization": f"Bearer {token}", "User-Agent": "debox-kit"})
    verify = settings["ca"] or settings["verify"]
    box = url_quote(settings["mailbox"])

    def get(path: str) -> Any:
        response = http.get(GRAPH + path, timeout=settings["timeout"], verify=verify)
        if response.status_code >= 400:
            try:
                error = response.json().get("error", {})
            except ValueError:
                error = {}
            message = str(error.get("message", ""))[:200]
            raise RuntimeError(f"{response.status_code} {error.get('code', '')}: {message}")
        return response.json()

    inbox = get(
        f"/v1.0/users/{box}/mailFolders/inbox?$select=displayName,totalItemCount,unreadItemCount"
    )
    ctx.report.step(
        "inbox",
        f"{inbox.get('totalItemCount')} messages, "
        f"{inbox.get('unreadItemCount')} unread (read-only)",
    )
    if ctx.show_info:
        ctx.probe(
            ctx.report.info,
            "user",
            lambda: _graph_user(
                get(f"/v1.0/users/{box}?$select=displayName,mail,userPrincipalName")
            ),
            denied=DENIED,
            rules=RULES,
        )
    if ctx.show_perms:
        ctx.probe(
            ctx.report.permissions,
            "folders",
            lambda: [
                f["displayName"]
                for f in get(
                    f"/v1.0/users/{box}/mailFolders?$top={FOLDER_LIMIT}&$select=displayName"
                ).get("value", [])
            ],
            denied=DENIED,
            rules=RULES,
        )
        ctx.report.permissions.append(Item("token_roles", _token_roles(token)))


def _graph_user(user: dict) -> str:
    return f"{user.get('displayName')} <{user.get('mail') or user.get('userPrincipalName')}>"


def _token_roles(token: str) -> Any:
    """The app roles or delegated scopes inside the access token (not verified, just read)."""
    import base64

    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError):
        return "(not a JWT)"
    return claims.get("roles") or (claims.get("scp") or "").split() or "(none)"


# -- EWS -------------------------------------------------------------------------------


def check_ews(ctx: Ctx, settings: dict[str, Any], driver: Any) -> None:
    lib = driver.exchangelib()
    if not settings["verify"]:
        lib.protocol.BaseProtocol.HTTP_ADAPTER_CLS = lib.protocol.NoVerifyHTTPAdapter
    if settings["ews_auth"] == "oauth":
        credentials = lib.OAuth2Credentials(
            client_id=settings["client_id"],
            client_secret=settings["client_secret"],
            tenant_id=settings["tenant"],
            identity=lib.Identity(primary_smtp_address=settings["mailbox"]),
        )
        auth_type = lib.OAUTH2
        access = lib.IMPERSONATION
    else:
        credentials = lib.Credentials(settings["user"], settings["password"])
        auth_type = lib.NTLM if settings["ews_auth"] == "ntlm" else lib.BASIC
        access = lib.DELEGATE
    if settings.get("ews_url"):
        config = lib.Configuration(
            service_endpoint=settings["ews_url"],
            credentials=credentials,
            auth_type=auth_type,
            max_connections=2,
        )
        account = lib.Account(
            settings["mailbox"], config=config, autodiscover=False, access_type=access
        )
    else:
        config = lib.Configuration(credentials=credentials, auth_type=auth_type, max_connections=2)
        account = lib.Account(
            settings["mailbox"], config=config, autodiscover=True, access_type=access
        )
    ctx.stack.callback(account.protocol.close)
    inbox = account.inbox
    ctx.report.step("login", f"{settings['ews_auth']}, {account.protocol.service_endpoint}")
    ctx.report.step(
        "inbox", f"{inbox.total_count} messages, {inbox.unread_count} unread (read-only)"
    )
    if ctx.show_info:
        version = account.version
        ctx.report.info.append(Item("server_version", str(getattr(version, "build", version))))
        ctx.report.info.append(Item("api_version", getattr(version, "api_version", None)))
        ctx.report.info.append(Item("ews_url", account.protocol.service_endpoint))
        ctx.report.info.append(Item("mailbox", settings["mailbox"]))
    if ctx.show_perms:
        ctx.probe(
            ctx.report.permissions,
            "folders",
            lambda: sorted(f.name for f in account.msg_folder_root.children)[:FOLDER_LIMIT],
            denied=DENIED,
            rules=RULES,
        )


def _load_driver() -> Any:
    import importlib
    import types

    return types.SimpleNamespace(
        requests=require_driver("requests", "exchange.py"),
        msal=lambda: require_driver("msal", "exchange.py"),
        exchangelib=lambda: _exchangelib(importlib),
    )


def _exchangelib(importlib: Any) -> Any:
    lib = require_driver("exchangelib", "exchange.py")
    lib.protocol = importlib.import_module("exchangelib.protocol")
    return lib


def check(ctx: Ctx) -> None:
    settings = read_settings(ctx.env)
    if settings["mode"] == "graph":
        how = "given token" if settings["token"] else f"app {settings['client_id']}"
        ctx.report.step("settings", f"graph: {settings['mailbox']} as {how}")
        endpoints = [("graph.microsoft.com", 443)]
        if not settings["token"]:
            endpoints.append(("login.microsoftonline.com", 443))
    else:
        who = settings["user"] or f"app {settings['client_id']}"
        where = settings.get("ews_url") or "autodiscover"
        ctx.report.step("settings", f"ews: {settings['mailbox']} as {who} @ {where}")
        endpoints = [(settings["server_host"], 443)] if settings.get("server_host") else []
    apply_tls(settings, os.environ if ctx.driver is None else {}, ctx.report)
    for endpoint in endpoints:
        check_tcp([endpoint], settings["timeout"], ctx.report)
    driver = ctx.driver or _load_driver()
    if settings["mode"] == "graph":
        check_graph(ctx, settings, driver)
    else:
        check_ews(ctx, settings, driver)


def main(
    argv: list[str] | None = None,
    *,
    driver: Any = None,
    environ: MutableMapping[str, str] | None = None,
) -> int:
    return run(
        "Microsoft Exchange connection check.",
        check,
        argv=argv,
        environ=environ,
        rules=RULES,
        driver=driver,
    )


if __name__ == "__main__":
    sys.exit(main())
