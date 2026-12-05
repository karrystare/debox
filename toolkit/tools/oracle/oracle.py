"""Oracle connection check.

Logs in, runs ``select 1 from dual`` and, on request, prints account info and permissions.
Self-contained: needs only this file, ``.env`` and ``pyproject.toml``. Run it with::

    uv run oracle.py            # login check
    uv run oracle.py --all      # plus account info and permissions
    uv run oracle.py --json     # machine-readable output

Exit codes: 0 ok, 1 network or other failure, 2 invalid settings, 3 login or permission
problem, 4 driver problem or a feature that needs thick mode.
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


from dataclasses import replace  # noqa: E402

_CODE = re.compile(r"\b(ORA|DPY|DPI|TNS)-(\d+)")

THICK_HINT = "Set ORACLE_MODE=thick and install Oracle Instant Client (ORACLE_CLIENT_LIB_DIR)."

# code -> (exit code, message, hint)
KNOWN_ERRORS: dict[str, tuple[int, str, str]] = {
    "ORA-01017": (
        3,
        "Wrong user name or password.",
        "Check case and special characters in .env; quote the password if it has # or spaces.",
    ),
    "ORA-28000": (3, "The account is locked.", "Ask the DBA to unlock it."),
    "ORA-28001": (3, "The password has expired.", "Ask the DBA to reset it."),
    "ORA-01045": (
        3,
        "The account lacks the CREATE SESSION privilege.",
        "Ask the DBA to grant CREATE SESSION.",
    ),
    "ORA-12514": (
        2,
        "The listener does not know this service name.",
        "Check ORACLE_SERVICE, or set ORACLE_SID if it is a SID.",
    ),
    "DPY-6001": (
        2,
        "The listener does not know this service name.",
        "Check ORACLE_SERVICE, or set ORACLE_SID if it is a SID.",
    ),
    "ORA-12505": (
        2,
        "The listener does not know this SID.",
        "Try ORACLE_SERVICE instead of ORACLE_SID.",
    ),
    "ORA-12154": (
        2,
        "The connect identifier could not be resolved.",
        "Check the alias, and set ORACLE_CONFIG_DIR to the folder with tnsnames.ora.",
    ),
    "DPY-4027": (
        2,
        "The connect identifier could not be resolved.",
        "Check the alias, and set ORACLE_CONFIG_DIR to the folder with tnsnames.ora.",
    ),
    "DPY-4026": (
        2,
        "tnsnames.ora was not found.",
        "Set ORACLE_CONFIG_DIR to the folder with tnsnames.ora.",
    ),
    "ORA-12541": (1, "No listener at this host and port.", NETWORK_HINT),
    "DPY-6005": (1, "Could not connect to the database.", NETWORK_HINT),
    "DPY-6000": (1, "The listener refused the connection.", NETWORK_HINT),
    "ORA-12170": (1, "The connection timed out.", NETWORK_HINT),
    "ORA-12543": (1, "The destination host is unreachable.", NETWORK_HINT),
    "DPY-4011": (1, "The database or network closed the connection.", NETWORK_HINT),
    "DPY-3010": (4, "This database version is too old for thin mode (needs 12.1+).", THICK_HINT),
    "DPY-3001": (
        4,
        "The server requires native network encryption or checksumming.",
        THICK_HINT,
    ),
    "DPY-3015": (
        4,
        "The account uses a 10G password verifier, which thin mode cannot use.",
        THICK_HINT + " Or ask the DBA to reset the password.",
    ),
    "DPI-1047": (
        4,
        "Oracle Client libraries were not found.",
        "Set ORACLE_CLIENT_LIB_DIR to the Instant Client folder. On Linux the folder must also "
        "be on LD_LIBRARY_PATH before Python starts (run.sh does this for a bundled client).",
    ),
}

LIBAIO_HINT = (
    "Install the system library libaio (package libaio1, or libaio1t64 on Ubuntu 24.04 and "
    "then link libaio.so.1t64 to libaio.so.1). Thick mode on Linux needs it."
)

PRIVILEGES = ("SYSDBA", "SYSOPER", "SYSBACKUP", "SYSDG", "SYSKM", "SYSRAC", "SYSASM")


@dataclass(frozen=True)
class Settings:
    user: str
    password: str
    dsn: str
    host: str | None
    port: int | None
    mode: Literal["thin", "thick"]
    client_lib_dir: str | None
    config_dir: str | None
    wallet_dir: str | None
    wallet_password: str | None
    privilege: str | None
    timeout: float
    endpoints: tuple[tuple[str, int], ...] = ()


def _bad(code: str, message: str, hint: str = "") -> CheckError:
    return CheckError(code, 2, message, hint)


def _port(raw: str) -> int:
    if not raw.isdigit() or not 0 < int(raw) < 65536:
        raise _bad("BAD_PORT", "ORACLE_PORT must be a number between 1 and 65535.")
    return int(raw)


def read_settings(env: Mapping[str, str]) -> Settings:
    def get(key: str) -> str | None:
        value = (env.get(key) or "").strip()
        if _PLACEHOLDER.match(value):
            raise _bad(
                "PLACEHOLDER_SETTING", f"{key} still has its placeholder value.", "Edit .env."
            )
        return value or None

    user, password = get("ORACLE_USER"), env.get("ORACLE_PASSWORD") or None
    if password is not None and _PLACEHOLDER.match(password.strip()):
        raise _bad("PLACEHOLDER_SETTING", "ORACLE_PASSWORD still has its placeholder value.")
    dsn, host = get("ORACLE_DSN"), get("ORACLE_HOST")
    service, sid = get("ORACLE_SERVICE"), get("ORACLE_SID")
    missing = [
        key
        for key, value in (("ORACLE_USER", user), ("ORACLE_PASSWORD", password))
        if value is None
    ]
    if dsn is None and host is None:
        missing.append("ORACLE_DSN (or ORACLE_HOST)")
    if missing:
        raise _bad("MISSING_SETTING", f"Missing settings: {', '.join(missing)}.", "Edit .env.")

    port: int | None = None
    endpoints: list[tuple[str, int]] = []
    if dsn is None:
        if service and sid:
            raise _bad("SID_AND_SERVICE", "Set ORACLE_SERVICE or ORACLE_SID, not both.")
        if not (service or sid):
            raise _bad("MISSING_SETTING", "Missing settings: ORACLE_SERVICE or ORACLE_SID.")
        port = _port(get("ORACLE_PORT") or "1521")
        if service:
            dsn = f"{host}:{port}/{service}"
        else:
            dsn = (
                f"(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST={host})(PORT={port}))"
                f"(CONNECT_DATA=(SID={sid})))"
            )
        endpoints = [(host or "", port)]
    else:
        endpoints = _dsn_endpoints(dsn)
        host, port = endpoints[0] if endpoints else (None, None)

    mode = (get("ORACLE_MODE") or "thin").lower()
    if mode not in ("thin", "thick"):
        raise _bad("BAD_MODE", "ORACLE_MODE must be thin or thick.")
    privilege = get("ORACLE_PRIVILEGE")
    if privilege and privilege.upper() not in PRIVILEGES:
        raise _bad("BAD_PRIVILEGE", f"ORACLE_PRIVILEGE must be one of {', '.join(PRIVILEGES)}.")
    raw_timeout = get("ORACLE_TIMEOUT") or "10"
    try:
        timeout = float(raw_timeout)
    except ValueError:
        raise _bad("BAD_TIMEOUT", "ORACLE_TIMEOUT must be a number of seconds.") from None
    if timeout <= 0:
        raise _bad("BAD_TIMEOUT", "ORACLE_TIMEOUT must be a number of seconds.")
    return Settings(
        user=user or "",
        password=password or "",
        dsn=dsn,
        host=host,
        port=port,
        mode=mode,  # type: ignore[arg-type]
        client_lib_dir=get("ORACLE_CLIENT_LIB_DIR"),
        config_dir=get("ORACLE_CONFIG_DIR"),
        wallet_dir=get("ORACLE_WALLET_DIR"),
        wallet_password=env.get("ORACLE_WALLET_PASSWORD") or None,
        privilege=privilege.upper() if privilege else None,
        timeout=timeout,
        endpoints=tuple(endpoints),
    )


_DESCRIPTOR_ADDRESS = re.compile(
    r"\(\s*HOST\s*=\s*([^)\s]+)\s*\)\s*\(\s*PORT\s*=\s*(\d+)\s*\)", re.IGNORECASE
)


def _dsn_endpoints(dsn: str) -> list[tuple[str, int]]:
    """Every host and port in an Easy Connect string or a descriptor; [] for a TNS alias.

    Easy Connect may list several hosts: ``h1,h2:1521/svc`` or ``h1:1521,h2:1522/svc``.
    """
    dsn = dsn.strip()
    if dsn.startswith("("):
        return [(h, int(p)) for h, p in _DESCRIPTOR_ADDRESS.findall(dsn)]
    if "/" not in dsn and ":" not in dsn:
        return []  # a TNS alias
    hosts = re.sub(r"^tcps?://", "", dsn, flags=re.IGNORECASE).split("/", 1)[0].split("?", 1)[0]
    # In "h1,h2:1521" the port after the last host applies to the hosts before it.
    parts = [p.strip() for p in hosts.split(",") if p.strip()]
    endpoints: list[tuple[str, int]] = []
    pending: list[str] = []
    for part in parts:
        host, _, port = part.rpartition(":") if ":" in part else (part, "", "")
        if port and not port.isdigit():
            return []
        if port:
            endpoints += [(h, int(port)) for h in [*pending, host]]
            pending = []
        else:
            pending.append(host)
    return endpoints + [(h, 1521) for h in pending]


def _scrub(text: str, password: str | None) -> str:
    return scrub(text, [password] if password else [])


def classify(exc: BaseException, password: str | None) -> CheckError:
    """Turn a driver or network exception into a CheckError with a hint."""
    text = _scrub(str(exc).strip(), password)
    first = text.splitlines()[0] if text else ""
    for prefix, number in _CODE.findall(text):
        code = f"{prefix}-{number}"
        if code in KNOWN_ERRORS:
            exit_code, message, hint = KNOWN_ERRORS[code]
            if code == "DPI-1047" and "libaio" in text:
                hint = LIBAIO_HINT
            detail = re.sub(rf"^{code}:\s*", "", first)
            return CheckError(code, exit_code, f"{message} Driver says: {detail}", hint)
    codes = _CODE.findall(text)
    code = f"{codes[0][0]}-{codes[0][1]}" if codes else "UNEXPECTED"
    if codes:
        message = re.sub(rf"^{code}:\s*", "", first)
    else:
        message = f"{type(exc).__name__}: {first}" if first else type(exc).__name__
    return CheckError(code, 1, message)


# -- checks --------------------------------------------------------------------------

NOT_VISIBLE_CODES = ("ORA-00942", "ORA-01031", "ORA-04043")
OBJECT_PRIVILEGE_ROWS = 20

INFO_QUERIES: tuple[tuple[str, str], ...] = (
    ("user", "select user from dual"),
    ("session_user", "select sys_context('USERENV', 'SESSION_USER') from dual"),
    ("current_schema", "select sys_context('USERENV', 'CURRENT_SCHEMA') from dual"),
    ("container", "select sys_context('USERENV', 'CON_NAME') from dual"),
    ("service", "select sys_context('USERENV', 'SERVICE_NAME') from dual"),
    ("instance", "select sys_context('USERENV', 'INSTANCE_NAME') from dual"),
    (
        "character_set",
        "select value from nls_database_parameters where parameter = 'NLS_CHARACTERSET'",
    ),
    ("account_status", "select account_status from user_users"),
    ("expiry_date", "select expiry_date from user_users"),
    ("default_tablespace", "select default_tablespace from user_users"),
)

PERMISSION_QUERIES: tuple[tuple[str, str], ...] = (
    ("session_roles", "select role from session_roles order by role"),
    ("granted_roles", "select * from user_role_privs order by granted_role"),
    ("system_privileges", "select privilege from user_sys_privs order by privilege"),
    ("object_privilege_count", "select count(*) from user_tab_privs"),
    (
        "object_privileges",
        "select owner, table_name, privilege from user_tab_privs "
        f"order by owner, table_name, privilege fetch first {OBJECT_PRIVILEGE_ROWS} rows only",
    ),
    ("tablespace_quotas", "select tablespace_name, bytes, max_bytes from user_ts_quotas"),
)


def connect(settings: Settings, driver: Any) -> Any:
    settings = replace(
        settings,
        client_lib_dir=local_path(settings.client_lib_dir),
        config_dir=local_path(settings.config_dir),
        wallet_dir=local_path(settings.wallet_dir),
    )
    if settings.mode == "thick":
        init: dict[str, str] = {}
        if settings.client_lib_dir:
            init["lib_dir"] = settings.client_lib_dir
        if settings.config_dir:
            init["config_dir"] = settings.config_dir
        driver.init_oracle_client(**init)
    params: dict[str, Any] = {
        "user": settings.user,
        "password": settings.password,
        "dsn": settings.dsn,
        "tcp_connect_timeout": settings.timeout,
    }
    if settings.config_dir and settings.mode == "thin":
        params["config_dir"] = settings.config_dir
    if settings.wallet_dir:
        params["wallet_location"] = settings.wallet_dir
    if settings.wallet_password:
        params["wallet_password"] = settings.wallet_password
    if settings.privilege:
        params["mode"] = getattr(driver, f"AUTH_MODE_{settings.privilege}")
    return driver.connect(**params)


def _query(conn: Any, sql: str) -> list[tuple]:
    cursor = conn.cursor()
    try:
        cursor.execute(sql)
        return list(cursor.fetchall())
    finally:
        cursor.close()


def basic_check(conn: Any) -> list[Item]:
    return [
        Item("select 1 from dual", rows_value(_query(conn, "select 1 from dual"))),
        Item("server_version", getattr(conn, "version", None)),
    ]


def _run_items(conn: Any, queries: tuple[tuple[str, str], ...], password: str) -> list[Item]:
    items = []
    for name, sql in queries:
        try:
            items.append(Item(name, rows_value(_query(conn, sql))))
        except Exception as exc:  # noqa: BLE001 - each probe stands alone
            err = classify(exc, password)
            if any(code in str(exc) for code in NOT_VISIBLE_CODES):
                items.append(Item(name, None, "not visible"))
            else:
                items.append(Item(name, err.message, "error"))
    return items


def account_info(conn: Any, password: str = "") -> list[Item]:
    return _run_items(conn, INFO_QUERIES, password)


def permissions(conn: Any, password: str = "") -> list[Item]:
    return _run_items(conn, PERMISSION_QUERIES, password)


# -- entry point ---------------------------------------------------------------------


def main(
    argv: list[str] | None = None,
    *,
    driver: Any = None,
    environ: MutableMapping[str, str] | None = None,
) -> int:
    def check(ctx: Ctx) -> None:
        environ = ctx.environ
        password = environ.get("ORACLE_PASSWORD") or ""
        if password:
            ctx.env.secrets.append(password)
        settings = read_settings(environ)
        target = f"{settings.host}:{settings.port}" if settings.host else "TNS alias/descriptor"
        if len(settings.endpoints) > 1:
            target += f" (+{len(settings.endpoints) - 1} more)"
        ctx.report.step("settings", f"{settings.user} @ {target}, {settings.mode} mode")
        if settings.endpoints:
            check_tcp(settings.endpoints, settings.timeout, ctx.report)
        oracledb = ctx.driver or require_driver("oracledb", "oracle.py")
        try:
            conn = connect(settings, oracledb)
        except Exception as exc:  # noqa: BLE001 - classified below
            raise classify(exc, password) from None
        ctx.stack.callback(conn.close)
        ctx.report.step("login", f"driver {getattr(oracledb, '__version__', '?')}")
        warning = getattr(conn, "warning", None)
        if warning:
            ctx.report.warnings.append(_scrub(str(warning), password))
        try:
            for item in basic_check(conn):
                ctx.report.step(item.name, str(item.value))
        except Exception as exc:  # noqa: BLE001
            raise classify(exc, password) from None
        if ctx.show_info:
            ctx.report.info = account_info(conn, password)
        if ctx.show_perms:
            ctx.report.permissions = permissions(conn, password)

    return run("Oracle connection check.", check, argv=argv, environ=environ, driver=driver)


if __name__ == "__main__":
    sys.exit(main())
