"""Apache Flink connection check (REST API and SQL Gateway).

Calls the JobManager REST API (TLS, mutual TLS; basic or bearer login for gateways in front)
and reports the Flink version, task managers, free slots and jobs. With FLINK_SQL_GATEWAY_URL,
also reaches the SQL Gateway and, with FLINK_SQL_TEST=1, opens a session, runs ``SELECT 1``
and closes the session again. Self-contained: needs only this file, ``.env`` and
``pyproject.toml``. Run it with::

    uv run flink.py            # reach the cluster and read its overview
    uv run flink.py --all      # plus jobs and task managers
    uv run flink.py --json     # machine-readable output

Exit codes: 0 ok, 1 network or other failure, 2 invalid settings, 3 login or permission
problem, 4 driver problem.
"""

from __future__ import annotations

# --- kit common: begin (generated from toolkit/template/kit_common.py; do not edit) ---
# Shared by every toolkit script. Edit toolkit/template/kit_common.py, then run
# `uv run python toolkit/template/sync_common.py` to copy it into each script.
import _thread
import argparse
import contextlib
import getpass
import importlib
import json
import math
import os
import re
import socket
import ssl
import sys
import threading
import time
import tomllib
import urllib.request
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import parse_qsl, quote, unquote, urlsplit

EXIT_OK, EXIT_FAILED, EXIT_SETTINGS, EXIT_AUTH, EXIT_DRIVER = 0, 1, 2, 3, 4
EXIT_INTERRUPTED = 130
REPORT_SCHEMA_VERSION = 1
NETWORK_HINT = (
    "Check the host and port, and whether a firewall, proxy or VPN blocks the connection."
)
TLS_HINT = "Point the CA setting at the CA bundle that signed the server certificate."
SCRIPT_DIR = Path(__file__).resolve().parent
SCRIPT_NAME = Path(__file__).stem
DEFAULT_ENV = SCRIPT_DIR / ".env"
MIN_SCRUB_LENGTH = 3  # shorter "secrets" would blank out ordinary letters
CERT_WARN_DAYS = 30

_ENV_LINE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
_PLACEHOLDER = re.compile(r"^<[^<>]+>$")
_TRUE = ("1", "true", "yes", "on")
_FALSE = ("0", "false", "no", "off")
# Settings whose empty value --ask prompts for.
_ASKABLE = re.compile(
    r"(PASSWORD|PASSPHRASE|SECRET|SECRET_ACCESS_KEY|TOKEN|CONNECTION_STRING|_SAS|NKEY_SEED)$"
    r"|^[A-Z0-9]+_(API_)?KEY$"
)
# Names of URL query parameters and key=value pairs whose values are credentials.
_SENSITIVE_NAMES = frozenset(
    {
        "pwd",
        "pass",
        "passwd",
        "password",
        "secret",
        "token",
        "key",
        "apikey",
        "sig",
        "sas",
        "code",
        "delegation",
        "credential",
        "accountkey",
        "sharedaccesskey",
        "accesskey",
        "sharedaccesssignature",
        "signature",
        "accesstoken",
        "refreshtoken",
        "clientsecret",
        "xamzcredential",
        "xamzsignature",
        "xamzsecuritytoken",
        "sessiontoken",
    }
)
_PAIR = re.compile(r"""(?:^|[;\s&])([A-Za-z][\w.\- ]*?)\s*=\s*('[^']*'|"[^"]*"|[^;\s&]+)""")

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
    if raw.startswith("#"):
        return ""  # KEY= # comment
    if raw[:1] in ("'", '"'):
        end = raw.find(raw[0], 1)
        if end > 0 and (raw[end + 1 :].strip() == "" or raw[end + 1 :].lstrip().startswith("#")):
            return raw[1:end]
    return re.split(r"\s+#", raw, maxsplit=1)[0].strip()


def load_env(path: Path, environ: MutableMapping[str, str], *, required: bool = False) -> None:
    """Read KEY=VALUE lines into ``environ``.

    Real environment variables win. Within the file a later line for the same key replaces an
    earlier one, so uncommenting a line at the end of .env takes effect. Values may be quoted;
    a quoted value may be followed by a comment: KEY="a #b" # note gives `a #b`. A UTF-8 byte
    order mark (Notepad, PowerShell 5) is ignored. With ``required``, a missing file is an error.
    """
    if not path.is_file():
        if required:
            raise bad_setting(
                "ENV_NOT_FOUND",
                f"Settings file {path.name} does not exist.",
                "Check the --env path.",
            )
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


def bad_setting(code: str, message: str, hint: str = "Edit .env.") -> CheckError:
    return CheckError(code, EXIT_SETTINGS, message, hint)


def local_path(value: str | None) -> str | None:
    """Relative paths in .env are relative to this script's folder, not the current one."""
    if not value:
        return value
    path = Path(value).expanduser()
    return str(path if path.is_absolute() else SCRIPT_DIR / path)


def _sensitive_name(name: str) -> bool:
    flat = re.sub(r"[^a-z]", "", name.lower())
    return flat in _SENSITIVE_NAMES or flat.endswith(
        ("password", "secret", "token", "signature", "apikey", "accountkey", "accesskey")
    )


def embedded_secrets(value: str) -> list[str]:
    """Credentials inside a URL (user:password@, ?token=) or a key=value connection string
    (password=..., AccountKey=...), so they are scrubbed like any other secret."""
    found: list[str] = []
    if "://" in value:
        for part in value.split(","):
            with contextlib.suppress(ValueError):
                parts = urlsplit(part.strip())
                if parts.password:
                    found += [parts.password, unquote(parts.password)]
                for name, val in parse_qsl(parts.query, keep_blank_values=False):
                    if _sensitive_name(name):
                        found.append(val)
    if "=" in value:
        for name, raw in _PAIR.findall(value):
            if _sensitive_name(name.strip()):
                found.append(raw.strip("'\""))
    return [s for s in found if s and len(s) >= MIN_SCRUB_LENGTH]


class Env:
    """Typed access to settings. Every error exits 2 and names the key, never its value."""

    def __init__(self, environ: MutableMapping[str, str] | Mapping[str, str]) -> None:
        self._environ = environ
        self.secrets: list[str] = []
        self.ask = False  # --ask: prompt for empty passwords and tokens
        self.timeout: float | None = None  # --timeout: overrides every *_TIMEOUT setting
        self._asked: set[str] = set()

    def add_secret(self, value: str) -> None:
        for secret in (value, *embedded_secrets(value)):
            if secret and secret not in self.secrets:
                self.secrets.append(secret)

    def _prompt(self, key: str) -> str:
        if key in self._asked or not self.ask:
            return ""
        self._asked.add(key)
        if not sys.stdin or not sys.stdin.isatty():
            raise bad_setting(
                "NO_TERMINAL",
                f"--ask needs a terminal to ask for {key}.",
                "Run it in a terminal, or put the value in .env.",
            )
        value = getpass.getpass(f"{key} (Enter to leave empty): ")
        if value and isinstance(self._environ, MutableMapping):
            self._environ[key] = value
            self.add_secret(value)
        return value

    def _raw(self, key: str) -> str:
        value = (self._environ.get(key) or "").strip()
        if _PLACEHOLDER.match(value):
            raise bad_setting("PLACEHOLDER_SETTING", f"{key} still has its placeholder value.")
        if not value and _ASKABLE.search(key):
            value = self._prompt(key).strip()
        if value and ("://" in value or "=" in value):
            for secret in embedded_secrets(value):
                if secret not in self.secrets:
                    self.secrets.append(secret)
        return value

    def get(self, key: str, default: str | None = None) -> str | None:
        return self._raw(key) or default

    def secret(self, key: str) -> str | None:
        """Like get, but not stripped, and the value is scrubbed from every message."""
        value = self._environ.get(key) or ""
        if _PLACEHOLDER.match(value.strip()):
            raise bad_setting("PLACEHOLDER_SETTING", f"{key} still has its placeholder value.")
        if not value:
            value = self._prompt(key)
        if value:
            self.add_secret(value)
        return value or None

    def require(self, *keys: str) -> None:
        missing = [key for key in keys if not self._raw(key)]
        if missing:
            raise bad_setting("MISSING_SETTING", f"Missing settings: {', '.join(missing)}.")

    def integer(self, key: str, default: int, low: int = 0, high: int = 2**31) -> int:
        raw = self._raw(key)
        if not raw:
            return default
        if not re.fullmatch(r"-?[0-9]+", raw) or not low <= int(raw) <= high:
            raise bad_setting("BAD_SETTING", f"{key} must be a whole number from {low} to {high}.")
        return int(raw)

    def port(self, key: str, default: int) -> int:
        return self.integer(key, default, 1, 65535)

    def seconds(self, key: str, default: float) -> float:
        if self.timeout is not None and key.endswith("_TIMEOUT"):
            return self.timeout
        raw = self._raw(key)
        if not raw:
            return default
        try:
            value = float(raw)
        except ValueError:
            value = 0.0
        if not math.isfinite(value) or value <= 0:
            raise bad_setting("BAD_SETTING", f"{key} must be a number of seconds above 0.")
        return value

    def boolean(self, key: str, default: bool) -> bool:
        """1/true/yes/on or 0/false/no/off; empty gives ``default``; anything else exits 2."""
        raw = self._raw(key).lower()
        if not raw:
            return default
        if raw in _TRUE:
            return True
        if raw in _FALSE:
            return False
        raise bad_setting("BAD_SETTING", f"{key} must be 1 or 0 (or true/false, yes/no, on/off).")

    def flag(self, key: str) -> bool:
        return self.boolean(key, False)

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


def proxy_for(url: str) -> tuple[str, int] | None:
    """The HTTP(S) proxy that requests/urllib would use for ``url``, as (host, port)."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    proxies = urllib.request.getproxies()
    proxy = proxies.get(parts.scheme) or proxies.get("all")
    if not proxy:
        return None
    with contextlib.suppress(Exception):
        if urllib.request.proxy_bypass(parts.hostname):
            return None
    proxy_parts = urlsplit(proxy if "://" in proxy else f"http://{proxy}")
    if not proxy_parts.hostname:
        return None
    return proxy_parts.hostname, proxy_parts.port or (443 if proxy_parts.scheme == "https" else 80)


def _connect(host: str, port: int, timeout: float) -> tuple[str, str, str] | None:
    """None when the TCP connection opens, else (where, why, code)."""
    try:
        socket.create_connection((host, port), timeout=timeout).close()
        return None
    except TimeoutError:
        return (f"{host}:{port}", "no answer", "TCP_TIMEOUT")
    except socket.gaierror:
        return (f"{host}:{port}", "host name not found", "DNS_FAILED")
    except OSError as exc:
        return (f"{host}:{port}", type(exc).__name__, "TCP_FAILED")


def check_tcp(
    endpoints: Sequence[tuple[str, int]],
    timeout: float,
    report: Report,
    *,
    url: str | None = None,
    ca: str | None = None,
) -> None:
    """Open and close a TCP connection to each endpoint, so network problems show first.

    Passes when at least one endpoint answers; the others become warnings. With ``url`` (an
    HTTP(S) tool), a proxy from HTTPS_PROXY / HTTP_PROXY (or the Windows settings) is checked
    instead of the server, because the HTTP client will go through it; and for a direct
    https:// URL the server certificate's expiry is checked.
    """
    proxy = proxy_for(url) if url else None
    if proxy:
        failure = _connect(*proxy, timeout)
        if failure:
            raise CheckError(
                "PROXY_UNREACHABLE",
                EXIT_FAILED,
                f"Cannot reach the proxy {failure[0]}: {failure[1]}.",
                "Check HTTPS_PROXY / HTTP_PROXY, or add the host to NO_PROXY.",
            )
        report.step("network", f"via proxy {proxy[0]}:{proxy[1]} (direct check skipped)")
        return
    failures = []
    reachable = []
    for host, port in endpoints:
        failure = _connect(host, port, timeout)
        if failure:
            failures.append(failure)
        else:
            reachable.append(f"{host}:{port}")
    if not reachable:
        detail = "; ".join(f"{where}: {why}" for where, why, _ in failures)
        raise CheckError(failures[0][2], EXIT_FAILED, f"Cannot reach {detail}.", NETWORK_HINT)
    for where, why, _ in failures:
        report.warnings.append(f"{where} is not reachable ({why}).")
    report.step("network", ", ".join(reachable) + " reachable")
    if url and url.lower().startswith("https://"):
        parts = urlsplit(url)
        with contextlib.suppress(Exception):
            tls_facts(parts.hostname or "", parts.port or 443, timeout, report, ca=ca)


def tls_facts(host: str, port: int, timeout: float, report: Report, *, ca: str | None = None):
    """Certificate subject, issuer and expiry of a direct TLS server (verified handshake).

    Adds a warning when the certificate expires within CERT_WARN_DAYS, and an info item with
    --info. Silent when the handshake fails: the tool's own client reports that."""
    context = ssl.create_default_context(cafile=ca)
    with (
        socket.create_connection((host, port), timeout=timeout) as sock,
        context.wrap_socket(sock, server_hostname=host) as tls,
    ):
        cert = tls.getpeercert() or {}
        version = tls.version()
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), UTC)
    days = (expires - datetime.now(UTC)).days

    def name(field_name: str) -> str:
        pairs = [f"{k}={v}" for rdn in cert.get(field_name, ()) for k, v in rdn]
        return ", ".join(pairs)

    if days < CERT_WARN_DAYS:
        report.warnings.append(f"The TLS certificate of {host} expires in {days} days.")
    if report.show_info:
        report.info.append(
            Item(
                "tls certificate",
                {
                    "subject": name("subject"),
                    "issuer": name("issuer"),
                    "expires": expires.date().isoformat(),
                    "days left": days,
                    "protocol": version,
                },
            )
        )


def scrub(text: str, secrets: Sequence[str]) -> str:
    for secret in sorted(secrets, key=len, reverse=True):
        if secret and len(secret) >= MIN_SCRUB_LENGTH:
            text = text.replace(secret, "***")
            if quote(secret, safe="") != secret:
                text = text.replace(quote(secret, safe=""), "***")
    return text


def scrub_value(value: Any, secrets: Sequence[str]) -> Any:
    """``scrub`` through strings, lists, tuples and dicts."""
    if isinstance(value, str):
        return scrub(value, secrets)
    if isinstance(value, (list, tuple)):
        return type(value)(scrub_value(v, secrets) for v in value)
    if isinstance(value, dict):
        return {scrub_value(k, secrets): scrub_value(v, secrets) for k, v in value.items()}
    return value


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
        r"ProxyError|Tunnel connection failed|407 Proxy",
        "PROXY_FAILED",
        EXIT_FAILED,
        "The proxy refused or failed the connection.",
        "Check HTTPS_PROXY / HTTP_PROXY and NO_PROXY, and whether the proxy needs a login.",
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


NATIVE_HINT = (
    "The package is installed but a library it needs did not load. On Windows install the "
    "Microsoft Visual C++ Redistributable (x64); on Linux install the system library the "
    "message names. See Troubleshooting in README.md."
)


def require_driver(import_name: str, script: str) -> Any:
    """Import a driver, never this script: a tool named like its driver (redis.py) would
    otherwise import itself, because Python puts the script's folder first on sys.path."""
    saved = sys.path[:]
    sys.path[:] = [p for p in sys.path if Path(p or ".").resolve() != SCRIPT_DIR]
    try:
        return importlib.import_module(import_name)
    except ModuleNotFoundError as exc:
        if exc.name and import_name.split(".")[0] != exc.name.split(".")[0]:
            raise CheckError(
                "DRIVER_LOAD_FAILED",
                EXIT_DRIVER,
                f"{import_name} needs the module {exc.name}, which is missing.",
                f"Run with `uv run {script}`; the bundle may be incomplete.",
            ) from None
        raise CheckError(
            "DRIVER_MISSING",
            EXIT_DRIVER,
            f"The {import_name} package is not installed.",
            f"Run with `uv run {script}`, not `python {script}`.",
        ) from None
    except ImportError as exc:  # a native library (DLL, .so) did not load
        first = (str(exc).splitlines() or [type(exc).__name__])[0]
        raise CheckError(
            "DRIVER_LOAD_FAILED", EXIT_DRIVER, f"{import_name} could not load: {first}", NATIVE_HINT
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
    steps: list[dict[str, Any]] = field(default_factory=list)
    info: list[Item] = field(default_factory=list)
    permissions: list[Item] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: CheckError | None = None
    show_info: bool = False
    _mark: float = field(default_factory=time.monotonic, repr=False)

    def step(self, name: str, detail: str = "", status: str = "ok") -> None:
        now = time.monotonic()
        ms = int((now - self._mark) * 1000)
        self._mark = now
        self.steps.append({"name": name, "status": status, "detail": detail, "ms": ms})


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


def write_then_delete(
    report: Report, name: str, write: Callable[[], Any], delete: Callable[[], Any]
) -> str:
    """An optional write test: write ``name``, then delete it. A failed delete is not fatal
    (the account can write), but the leftover is named in a warning so it can be removed."""
    write()
    try:
        delete()
    except Exception as exc:  # noqa: BLE001 - reported as a warning
        reason = f"{type(exc).__name__}: {(str(exc).splitlines() or [''])[0]}"[:200]
        report.warnings.append(
            f"The write test left {name} behind and could not delete it ({reason}). "
            "The account can write but not delete; remove the file by hand."
        )
        return f"wrote {name}, could not delete it"
    return f"wrote and deleted {name}"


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


def print_human(report: Report, *, quiet: bool = False) -> None:
    if not quiet:
        for step in report.steps:
            detail = f": {step['detail']}" if step["detail"] else ""
            print(f"[{step['status']}] {step['name']}{detail} ({step.get('ms', 0)} ms)")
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
    elif report.error is None:
        print(f"ok: {SCRIPT_NAME} ({len(report.steps)} steps)")
    for warning in report.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    if report.error:
        after = report.steps[-1]["name"] if report.steps else None
        if not quiet:
            print(f"[failed] {'after ' + after if after else 'before the first step'}")
        print(f"error: {report.error.code}: {report.error.message}", file=sys.stderr)
        if report.error.hint:
            print(f"hint: {report.error.hint}", file=sys.stderr)


def build_info() -> dict[str, Any]:
    """What `kit fetch` stamped into pyproject.toml ([tool.kit.build]); empty when not fetched."""
    with contextlib.suppress(Exception):
        data = tomllib.loads((SCRIPT_DIR / "pyproject.toml").read_text(encoding="utf-8"))
        return dict(data["tool"]["kit"].get("build", {}))
    return {}


def print_json(report: Report, exit_code: int, duration_ms: int) -> None:
    error = report.error
    data = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "tool": SCRIPT_NAME,
        "build": build_info(),
        "ok": error is None,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "steps": report.steps,
        "failed_after": (report.steps[-1]["name"] if report.steps else None) if error else None,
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
    environ: MutableMapping[str, str] = field(default_factory=dict)

    def probe(self, items: list[Item], name: str, fn: Callable[[], Any], **kw: Any) -> None:
        kw.setdefault("secrets", self.env.secrets)
        probe(items, name, fn, **kw)


def _dependency_names() -> list[str]:
    data = tomllib.loads((SCRIPT_DIR / "pyproject.toml").read_text(encoding="utf-8"))
    names = []
    for dep in data.get("project", {}).get("dependencies", []):
        name = re.split(r"[\s\[<>=!~;]", dep, maxsplit=1)[0]
        names.append(re.sub(r"[-_.]+", "-", name).lower())
    return names


def _driver_imports(tops: set[str]) -> list[str]:
    """The modules this script loads with require_driver("..."), when a dependency or the
    standard library provides them. Optional extras (installed with --with) are left out."""
    try:
        source = Path(__file__).read_text(encoding="utf-8")
    except OSError:
        return []
    found = re.findall(r"""require_driver\(\s*["']([\w.]+)["']""", source)
    keep = [m for m in found if m.split(".")[0] in tops | set(sys.stdlib_module_names)]
    return list(dict.fromkeys(keep))


def self_test(report: Report) -> None:
    """--self-test: check every dependency is installed and import the modules the check
    uses, so a bundle proves offline that its drivers and native libraries load."""
    from importlib import metadata  # noqa: PLC0415 - only here

    modules: dict[str, list[str]] = {}
    for module, dists in metadata.packages_distributions().items():
        for dist in dists:
            modules.setdefault(re.sub(r"[-_.]+", "-", dist).lower(), []).append(module)
    report.step("python", f"{sys.version.split()[0]} at {sys.executable}")
    tops: dict[str, str] = {}
    for name in _dependency_names():
        try:
            version = metadata.version(name)
        except metadata.PackageNotFoundError:
            raise CheckError(
                "DRIVER_MISSING",
                EXIT_DRIVER,
                f"{name} is not installed.",
                f"Run with `uv run {SCRIPT_NAME}.py`.",
            ) from None
        for module in modules.get(name, []):
            tops.setdefault(module, name)
        report.step("package", f"{name} {version}")
    imports = _driver_imports(set(tops))
    if not imports:  # the script names its driver indirectly: import each dependency's own
        for name in _dependency_names():
            own = name.replace("-", "_")
            if own in tops:
                imports.append(own)
    for module in imports:
        require_driver(module, f"{SCRIPT_NAME}.py")
        report.step("driver", f"{module} loads")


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
    parser.add_argument(
        "--ask",
        action="store_true",
        help="prompt for empty passwords and tokens instead of reading .env",
    )
    parser.add_argument(
        "--timeout", type=float, metavar="SECONDS", help="override the tool's *_TIMEOUT settings"
    )
    parser.add_argument(
        "--deadline",
        type=float,
        metavar="SECONDS",
        help="stop the whole check after this many seconds",
    )
    parser.add_argument(
        "--strict", action="store_true", help="exit 1 when an info or permission probe errors"
    )
    parser.add_argument("--quiet", action="store_true", help="print one line unless it fails")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="only check that the drivers load (no settings, no network)",
    )
    parser.add_argument("--version", action="store_true", help="print the build and exit")
    if extra_args:
        extra_args(parser)
    args = parser.parse_args(argv)
    if args.version:
        build = build_info()
        stamp = " ".join(f"{k}={v}" for k, v in build.items()) or "not fetched with kit"
        print(f"{SCRIPT_NAME} ({stamp})")
        return EXIT_OK
    merged: MutableMapping[str, str] = dict(os.environ if environ is None else environ)
    env = Env(merged)
    env.ask = args.ask
    report = Report()
    stack = contextlib.ExitStack()
    started = time.monotonic()
    expired = threading.Event()
    timer = None
    if args.deadline and args.deadline > 0:

        def _expire() -> None:
            expired.set()
            _thread.interrupt_main()

        timer = threading.Timer(args.deadline, _expire)
        timer.daemon = True
        timer.start()
    try:
        if args.timeout is not None:
            if not math.isfinite(args.timeout) or args.timeout <= 0:
                raise bad_setting("BAD_SETTING", "--timeout must be above 0.", "")
            env.timeout = args.timeout
        if args.self_test:
            self_test(report)
        else:
            load_env(args.env or DEFAULT_ENV, merged, required=args.env is not None)
            report.show_info = args.info or args.all or env.flag("SHOW_INFO")
            ctx = Ctx(
                env=env,
                report=report,
                args=args,
                stack=stack,
                show_info=report.show_info,
                show_perms=args.perms or args.all or env.flag("SHOW_PERMISSIONS"),
                driver=driver,
                environ=merged,
            )
            check(ctx)
            if args.strict and report.error is None:
                errors = [
                    i.name for i in (*report.info, *report.permissions) if i.status == "error"
                ]
                if errors:
                    raise CheckError(
                        "PROBE_ERRORS",
                        EXIT_FAILED,
                        f"{len(errors)} probes failed: {', '.join(errors)}.",
                        "Run with --all to see each error.",
                    )
    except CheckError as exc:
        report.error = exc
    except KeyboardInterrupt:
        if expired.is_set():
            report.error = CheckError(
                "DEADLINE",
                EXIT_FAILED,
                f"The check did not finish within {args.deadline:g} s.",
                "Raise --deadline, or lower the *_TIMEOUT settings.",
            )
        else:
            report.error = CheckError("INTERRUPTED", EXIT_INTERRUPTED, "Interrupted.", "")
    except Exception as exc:  # noqa: BLE001 - classified, never a traceback with secrets
        report.error = classify_error(exc, rules, env.secrets)
    finally:
        if timer is not None:
            timer.cancel()
        # ExitStack runs every callback even if one fails; a failed close never hides
        # the result. A second Ctrl-C during cleanup is ignored so cleanup can finish.
        with contextlib.suppress(Exception, KeyboardInterrupt):
            stack.close()
    secrets = env.secrets
    report.steps = scrub_value(report.steps, secrets)
    for item in (*report.info, *report.permissions):
        item.value = scrub_value(item.value, secrets)
    report.warnings = [scrub(w, secrets) for w in report.warnings]
    if report.error:
        report.error.message = scrub(report.error.message, secrets)
        report.error.hint = scrub(report.error.hint, secrets)
    exit_code = report.error.exit_code if report.error else EXIT_OK
    if args.json:
        print_json(report, exit_code, int((time.monotonic() - started) * 1000))
    else:
        print_human(report, quiet=args.quiet)
    return exit_code


# --- kit common: end ---

import time  # noqa: E402
import warnings  # noqa: E402

RULES: tuple[Rule, ...] = (
    (
        r"\bHTTP 401\b",
        "AUTH_FAILED",
        EXIT_AUTH,
        "The server refused the login (HTTP 401).",
        "Check FLINK_AUTH and FLINK_USER / FLINK_PASSWORD or FLINK_TOKEN (for the gateway or "
        "proxy in front of Flink).",
    ),
    (
        r"\bHTTP 403\b",
        "ACCESS_DENIED",
        EXIT_AUTH,
        "The server knows the login but refuses access (HTTP 403).",
        "Ask for access to the Flink UI / REST API.",
    ),
    (
        r"\bHTTP 404\b",
        "NOT_FOUND",
        EXIT_SETTINGS,
        "This URL is not the expected Flink endpoint (HTTP 404).",
        "Check FLINK_URL (JobManager REST, port 8081) and FLINK_SQL_GATEWAY_URL (port 8083).",
    ),
    (
        r"SSLError|CERTIFICATE_VERIFY_FAILED|certificate required|SSLV3_ALERT",
        "TLS_FAILED",
        EXIT_SETTINGS,
        "The TLS connection failed.",
        "Check https:// against the port, FLINK_CA, and the client certificate if the REST "
        "endpoint uses mutual TLS (security.ssl.rest.authentication-enabled).",
    ),
)
AUTH_MODES = ("none", "basic", "bearer")
LIST_LIMIT = 10


def _url(env: Env, key: str, port: int) -> tuple[str, tuple[str, int], bool] | None:
    raw = (env.get(key) or "").rstrip("/")
    if not raw:
        return None
    parts = urlsplit(raw if "://" in raw else f"http://{raw}")
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise bad_setting("BAD_SETTING", f"{key} must look like https://host:port.")
    if parts.username or parts.password:
        raise bad_setting("BAD_SETTING", "Put credentials in FLINK_USER / FLINK_PASSWORD.")
    base = f"{parts.scheme}://{parts.netloc}{parts.path}".rstrip("/")
    return base, (parts.hostname, parts.port or port), parts.scheme == "https"


def read_settings(env: Env) -> dict[str, Any]:
    env.require("FLINK_URL")
    rest = _url(env, "FLINK_URL", 8081)
    gateway = _url(env, "FLINK_SQL_GATEWAY_URL", 8083)
    token = env.secret("FLINK_TOKEN")
    auth = env.choice("FLINK_AUTH", AUTH_MODES, "bearer" if token else "none")
    needs = {"basic": ("FLINK_USER", "FLINK_PASSWORD"), "bearer": ("FLINK_TOKEN",)}
    env.require(*needs.get(auth, ()))
    cert, key = env.path("FLINK_CLIENT_CERT"), env.path("FLINK_CLIENT_KEY")
    if bool(cert) != bool(key):
        raise bad_setting("MISSING_SETTING", "Set both FLINK_CLIENT_CERT and FLINK_CLIENT_KEY.")
    sql_test = env.flag("FLINK_SQL_TEST")
    if sql_test and not gateway:
        raise bad_setting("MISSING_SETTING", "FLINK_SQL_TEST needs FLINK_SQL_GATEWAY_URL.")
    return {
        "rest": rest,
        "gateway": gateway,
        "auth": auth,
        "user": env.get("FLINK_USER"),
        "password": env.secret("FLINK_PASSWORD"),
        "token": token,
        "cert": cert,
        "key": key,
        "ca": env.path("FLINK_CA"),
        "verify": env.boolean("FLINK_VERIFY", True),
        "sql_test": sql_test,
        "timeout": env.seconds("FLINK_TIMEOUT", 15.0),
    }


class Http:
    def __init__(self, driver: Any, settings: dict[str, Any]) -> None:
        self.settings = settings
        self.session = driver.Session()
        self.session.headers["User-Agent"] = "debox-kit"
        if settings["auth"] == "basic":
            self.session.auth = (settings["user"], settings["password"])
        elif settings["auth"] == "bearer":
            self.session.headers["Authorization"] = f"Bearer {settings['token']}"

    def call(self, method: str, url: str, **kwargs: Any) -> Any:
        settings = self.settings
        response = self.session.request(
            method,
            url,
            timeout=settings["timeout"],
            verify=settings["ca"] or settings["verify"],
            cert=(settings["cert"], settings["key"]) if settings["cert"] else None,
            **kwargs,
        )
        path = urlsplit(url).path
        if response.status_code >= 400:
            detail = ""
            with contextlib.suppress(ValueError, AttributeError, IndexError):
                detail = ": " + str(response.json().get("errors", [""])[0]).splitlines()[0][:200]
            raise RuntimeError(f"HTTP {response.status_code} on {path}{detail}")
        try:
            return response.json()
        except ValueError:
            raise CheckError(
                "NOT_JSON",
                EXIT_SETTINGS,
                f"{path} did not answer with JSON.",
                "Check the URL; a login page or proxy may be in the way.",
            ) from None

    def close(self) -> None:
        self.session.close()


def check_cluster(ctx: Ctx, http: Http, base: str) -> None:
    config = http.call("GET", base + "/config")
    overview = http.call("GET", base + "/overview")
    version = config.get("flink-version") or overview.get("flink-version", "?")
    managers = overview.get("taskmanagers", 0)
    total, free = overview.get("slots-total", 0), overview.get("slots-available", 0)
    ctx.report.step(
        "cluster",
        f"Flink {version}, {managers} task managers, {free}/{total} slots free, "
        f"{overview.get('jobs-running', 0)} jobs running",
    )
    if managers == 0:
        ctx.report.warnings.append("No task manager is registered: jobs cannot start.")
    elif free == 0:
        ctx.report.warnings.append("No free task slot: new jobs will wait for resources.")
    if overview.get("jobs-failed"):
        ctx.report.warnings.append(f"{overview['jobs-failed']} jobs have failed on this cluster.")
    if ctx.show_info:
        ctx.report.info.append(Item("flink_version", version))
        ctx.report.info.append(Item("revision", config.get("flink-revision")))
        features = config.get("features") or {}
        enabled = sorted(k for k, v in features.items() if v)
        ctx.report.info.append(Item("features", enabled or None))
        counts = {k: overview.get(f"jobs-{k}", 0) for k in ("finished", "cancelled", "failed")}
        ctx.report.info.append(Item("jobs", counts))
        ctx.probe(
            ctx.report.info,
            "running_jobs",
            lambda: _jobs(http.call("GET", base + "/jobs/overview")),
        )
        ctx.probe(
            ctx.report.info,
            "task_managers",
            lambda: _managers(http.call("GET", base + "/taskmanagers")),
        )


def check_gateway(ctx: Ctx, http: Http, base: str, settings: dict[str, Any]) -> None:
    info = http.call("GET", base + "/v1/info")
    ctx.report.step("sql gateway", f"{info.get('productName', 'Flink')} {info.get('version', '?')}")
    if settings["sql_test"]:
        ctx.report.step("sql test", sql_test(http, base, settings))


def sql_test(http: Http, base: str, settings: dict[str, Any]) -> str:
    started = time.monotonic()
    session = http.call("POST", base + "/v1/sessions", json={"sessionName": "debox-kit"})
    handle = session["sessionHandle"]
    try:
        operation = http.call(
            "POST",
            f"{base}/v1/sessions/{handle}/statements",
            json={"statement": "SELECT 1"},
        )["operationHandle"]
        next_uri = f"/v1/sessions/{handle}/operations/{operation}/result/0"
        rows: list[Any] = []
        deadline = time.monotonic() + settings["timeout"] * 4
        while next_uri:
            page = http.call("GET", base + next_uri)
            rows.extend(page.get("results", {}).get("data") or [])
            if page.get("resultType") == "EOS" or (rows and page.get("resultType") == "PAYLOAD"):
                break
            if time.monotonic() > deadline:
                raise CheckError(
                    "SQL_TIMEOUT",
                    EXIT_FAILED,
                    "SELECT 1 did not finish in time.",
                    "The cluster may have no free slots; check the JobManager.",
                )
            next_uri = page.get("nextResultUri")
            time.sleep(0.5)
        if not rows:
            raise CheckError("SQL_NO_ROWS", EXIT_FAILED, "SELECT 1 returned no rows.")
        value = rows[0].get("fields", [None])[0] if isinstance(rows[0], dict) else rows[0]
    finally:
        with contextlib.suppress(Exception):
            http.call("DELETE", f"{base}/v1/sessions/{handle}")
    return f"SELECT 1 returned {value} in {time.monotonic() - started:.1f}s, session closed"


def _jobs(data: dict) -> Any:
    jobs = [j for j in data.get("jobs", []) if j.get("state") == "RUNNING"]
    return [f"{j.get('name')} ({j.get('jid', '')[:8]})" for j in jobs][:LIST_LIMIT] or "(none)"


def _managers(data: dict) -> Any:
    lines = [
        f"{t.get('id', '?')[:24]}: {t.get('freeSlots', 0)}/{t.get('slotsNumber', 0)} slots free"
        for t in data.get("taskmanagers", [])
    ]
    return lines[:LIST_LIMIT] or "(none)"


def check(ctx: Ctx) -> None:
    settings = read_settings(ctx.env)
    rest_base, rest_endpoint, rest_https = settings["rest"]
    where = rest_base + (f", SQL Gateway {settings['gateway'][0]}" if settings["gateway"] else "")
    ctx.report.step("settings", f"{where} (auth: {settings['auth']})")
    https = rest_https and (settings["gateway"] is None or settings["gateway"][2])
    if not https and settings["auth"] != "none":
        ctx.report.warnings.append("http:// sends the credentials unencrypted.")
    if not settings["verify"]:
        ctx.report.warnings.append("TLS certificate verification is off (FLINK_VERIFY=0).")
        warnings.filterwarnings("ignore", message="Unverified HTTPS request")
    endpoints = [rest_endpoint] + ([settings["gateway"][1]] if settings["gateway"] else [])
    check_tcp(endpoints, settings["timeout"], ctx.report, url=rest_base, ca=settings["ca"])
    driver = ctx.driver or require_driver("requests", "flink.py")
    http = Http(driver, settings)
    ctx.stack.callback(http.close)
    check_cluster(ctx, http, rest_base)
    if settings["gateway"]:
        check_gateway(ctx, http, settings["gateway"][0], settings)


def main(
    argv: list[str] | None = None,
    *,
    driver: Any = None,
    environ: MutableMapping[str, str] | None = None,
) -> int:
    return run(
        "Apache Flink connection check.",
        check,
        argv=argv,
        environ=environ,
        rules=RULES,
        driver=driver,
    )


if __name__ == "__main__":
    sys.exit(main())
