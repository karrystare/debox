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
    check_tcp([settings["endpoint"]], settings["timeout"], ctx.report, url=settings["url"])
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
        ctx.report.step(
            "write test", write_test(ctx.report, service, container, settings["prefix"])
        )
    elif ctx.show_perms and container:
        ctx.report.permissions.append(Item("write_test", "skipped (set AZBLOB_WRITE_TEST=1)"))


def _account_info(service: Any) -> str:
    info = service.get_account_information()
    hns = " (Data Lake Gen2)" if info.get("is_hns_enabled") else ""
    return f"{info.get('account_kind')} {info.get('sku_name')}{hns}"


def write_test(report: Report, service: Any, container: str, prefix: str) -> str:
    name = f"{prefix}.debox-kit-{int(time.time())}.tmp"
    blob = service.get_blob_client(container, name)
    return write_then_delete(
        report,
        name,
        lambda: blob.upload_blob(b"debox kit write test\n", overwrite=True),
        blob.delete_blob,
    )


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
