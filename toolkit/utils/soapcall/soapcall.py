"""SOAP call.

For older bank, government and ERP services. Reads a WSDL (file or address) and lists every
operation with its endpoint, SOAP version, SOAPAction and input fields. Calls one with a body
built from ``--arg name=value`` (filled into the input's fields from the WSDL's schema) or
written by you (``--body @request.xml``), and prints the answer, or the fault code and
message when the service returns a SOAP fault.

Run it with::

    uv run soapcall.py https://svc.test/Accounts?wsdl
    uv run soapcall.py accounts.wsdl --call GetBalance --arg accountId=42
    uv run soapcall.py accounts.wsdl --call GetBalance --body @request.xml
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
import io  # noqa: E402
import urllib.error  # noqa: E402
import urllib.request  # noqa: E402
import xml.etree.ElementTree as ET  # noqa: E402
from xml.sax.saxutils import escape  # noqa: E402

WSDL = "http://schemas.xmlsoap.org/wsdl/"
SOAP11 = "http://schemas.xmlsoap.org/wsdl/soap/"
SOAP12 = "http://schemas.xmlsoap.org/wsdl/soap12/"
XSD = "http://www.w3.org/2001/XMLSchema"
ENVELOPE = {"1.1": "http://schemas.xmlsoap.org/soap/envelope/",
            "1.2": "http://www.w3.org/2003/05/soap-envelope"}  # fmt: skip
EXAMPLES = (
    ("uv run soapcall.py https://svc.test/Accounts?wsdl", "list the operations"),
    ("uv run soapcall.py svc.wsdl --call GetBalance --arg accountId=42", "call with fields"),
    ("uv run soapcall.py svc.wsdl --call GetBalance --skeleton", "print the body it would send"),
    ("uv run soapcall.py svc.wsdl --call GetBalance --body @req.xml", "send your own body"),
)
ERRORS = (
    (
        "BAD_WSDL",
        2,
        "The WSDL cannot be read or has no operations.",
        "Check the path or ?wsdl URL.",
    ),
    ("NO_OPERATION", 2, "No operation has that name.", "Run without --call to list them."),
    ("SOAP_FAULT", 1, "The service answered with a SOAP fault.", "Read the fault code and text."),
    (
        "HTTP_ERROR",
        1,
        "The service answered 400 or above without a SOAP fault.",
        "Check the endpoint, the user and the password.",
    ),
    ("NETWORK", 1, "The request could not be sent.", "Check the address and the proxy."),
)


@dataclass
class Operation:
    name: str
    endpoint: str
    version: str
    action: str
    element: str  # {namespace}name of the input element (document style) or the operation
    fields: list[str]


def q(ns: str, tag: str) -> str:
    return f"{{{ns}}}{tag}"


def local(qname: str) -> str:
    return qname.split(":", 1)[-1]


def open_url(request: urllib.request.Request, timeout: float) -> Any:
    return urllib.request.urlopen(request, timeout=timeout)  # noqa: S310


def fetch(source: str, timeout: float, auth: str | None) -> bytes:
    if source.lower().startswith(("http://", "https://")):
        headers = {"User-Agent": "debox-kit soapcall"}
        if auth:
            headers["Authorization"] = auth
        with open_url(urllib.request.Request(source, headers=headers), timeout) as response:
            return response.read()
    return Path(source).expanduser().read_bytes()


def schema_elements(root: ET.Element) -> dict[str, list[str]]:
    """{ns}element -> names of its child elements (one level, enough to fill a body)."""
    found: dict[str, list[str]] = {}
    for schema in root.iter(q(XSD, "schema")):
        tns = schema.get("targetNamespace", "")
        complex_types = {c.get("name"): c for c in schema.findall(q(XSD, "complexType"))}
        for element in schema.findall(q(XSD, "element")):
            body = element.find(q(XSD, "complexType"))
            if body is None and element.get("type"):
                body = complex_types.get(local(element.get("type", "")))
            names = [e.get("name") or local(e.get("ref", "")) for e in body.iter(q(XSD, "element"))
                     ] if body is not None else []  # fmt: skip
            found[f"{{{tns}}}{element.get('name')}"] = [n for n in names if n]
    return found


def resolve_qname(text: str, scope: dict[str, str]) -> str:
    prefix, _, name = text.rpartition(":")
    return f"{{{scope.get(prefix, '')}}}{name}"


def namespaces(raw: bytes) -> dict[str, str]:
    found: dict[str, str] = {}
    for _, (prefix, uri) in ET.iterparse(io.BytesIO(raw), events=("start-ns",)):
        found.setdefault(prefix, uri)
    return found


def parse_wsdl(raw: bytes) -> list[Operation]:
    try:
        root = ET.fromstring(raw)
        scope = namespaces(raw)
    except ET.ParseError as exc:
        raise bad_input("BAD_WSDL", f"The WSDL is not XML: {exc}.") from None
    tns = root.get("targetNamespace", "")
    elements = schema_elements(root)
    messages = {}
    for message in root.findall(q(WSDL, "message")):
        parts = message.findall(q(WSDL, "part"))
        messages[message.get("name")] = parts
    port_types = {p.get("name"): p for p in root.findall(q(WSDL, "portType"))}
    endpoints: dict[str, tuple[str, str]] = {}
    for service in root.findall(q(WSDL, "service")):
        for port in service.findall(q(WSDL, "port")):
            for ns, version in ((SOAP11, "1.1"), (SOAP12, "1.2")):
                address = port.find(q(ns, "address"))
                if address is not None:
                    endpoints.setdefault(local(port.get("binding", "")),
                                         (address.get("location", ""), version))  # fmt: skip
    found: list[Operation] = []
    for binding in root.findall(q(WSDL, "binding")):
        if binding.get("name") not in endpoints:
            continue
        endpoint, version = endpoints[binding.get("name")]
        soap = SOAP12 if version == "1.2" else SOAP11
        style_node = binding.find(q(soap, "binding"))
        style = style_node.get("style", "document") if style_node is not None else "document"
        port_type = port_types.get(local(binding.get("type", "")))
        for op in binding.findall(q(WSDL, "operation")):
            name = op.get("name", "")
            action_node = op.find(q(soap, "operation"))
            action = action_node.get("soapAction", "") if action_node is not None else ""
            parts = []
            if port_type is not None:
                abstract = next((o for o in port_type.findall(q(WSDL, "operation"))
                                 if o.get("name") == name), None)  # fmt: skip
                node = abstract.find(q(WSDL, "input")) if abstract is not None else None
                if node is not None:
                    parts = messages.get(local(node.get("message", "")), [])
            element, fields = f"{{{tns}}}{name}", [p.get("name", "") for p in parts]
            if style == "document" and parts and parts[0].get("element"):
                element = resolve_qname(parts[0].get("element", ""), scope)
                fields = elements.get(element, [])
            found.append(Operation(name, endpoint, version, action, element, fields))
    if not found:
        raise bad_input("BAD_WSDL", "The WSDL has no SOAP operations.",
                        "Is this the ?wsdl address of a SOAP service?")  # fmt: skip
    return found


def body_for(op: Operation, args: dict[str, str]) -> str:
    ns, _, name = op.element[1:].partition("}")
    unknown = sorted(set(args) - set(op.fields))
    if unknown and op.fields:
        raise bad_input("BAD_INPUT", f"{op.name} has no field {', '.join(unknown)}.",
                        f"Its fields: {', '.join(op.fields)}.")  # fmt: skip
    inner = "".join(f"<m:{f}>{escape(args.get(f, ''))}</m:{f}>" for f in op.fields or args)
    return f'<m:{name} xmlns:m="{escape(ns)}">{inner}</m:{name}>'


def envelope(op: Operation, body: str) -> bytes:
    ns = ENVELOPE[op.version]
    return (f'<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="{ns}">'
            f"<soap:Body>{body}</soap:Body></soap:Envelope>").encode()  # fmt: skip


def send(op: Operation, url: str, payload: bytes, auth: str | None,
         timeout: float) -> tuple[int, bytes]:  # fmt: skip
    if op.version == "1.2":
        headers = {"Content-Type": f'application/soap+xml; charset=utf-8; action="{op.action}"'}
    else:
        headers = {"Content-Type": "text/xml; charset=utf-8", "SOAPAction": f'"{op.action}"'}
    headers["User-Agent"] = "debox-kit soapcall"
    if auth:
        headers["Authorization"] = auth
    request = urllib.request.Request(url, data=payload, method="POST", headers=headers)
    try:
        with open_url(request, timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
    except (OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        raise UtilError("NETWORK", EXIT_FAILED, f"Could not send it: {type(reason).__name__}.",
                        "Check the address and the proxy.") from None  # fmt: skip


def fault_of(root: ET.Element) -> tuple[str, str] | None:
    for ns in ENVELOPE.values():
        fault = root.find(f".//{q(ns, 'Fault')}")
        if fault is None:
            continue
        code = fault.findtext("faultcode") or fault.findtext(f".//{q(ns, 'Value')}") or "?"
        text = fault.findtext("faultstring") or fault.findtext(f".//{q(ns, 'Text')}") or ""
        return code.strip(), text.strip()
    return None


def pretty(raw: bytes) -> tuple[str, ET.Element | None]:
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return raw.decode("utf-8", "replace")[:8000], None
    ET.indent(root)
    return ET.tostring(root, encoding="unicode")[:8000], root


def work(ctx: Ctx) -> None:
    args, env, report = ctx.args, ctx.env, ctx.report
    source = args.wsdl or env.text("SOAPCALL_WSDL")
    if not source:
        raise bad_input("BAD_WSDL", "Give the WSDL file or address.", "e.g. soapcall.py svc.wsdl")
    user, password = env.text("SOAPCALL_USER"), env.secret("SOAPCALL_PASSWORD")
    auth = None
    if user:
        auth = "Basic " + base64.b64encode(f"{user}:{password or ''}".encode()).decode("ascii")
        report.add_secret(auth.split()[1])
    timeout = env.seconds("SOAPCALL_TIMEOUT", 30.0)
    try:
        raw = fetch(source, timeout, auth)
    except (OSError, ValueError) as exc:
        raise bad_input("BAD_WSDL", f"Cannot read the WSDL: {type(exc).__name__}.") from None
    ops = parse_wsdl(raw)
    if not args.call:
        for op in ops:
            report.say(f"{op.name}  (SOAP {op.version}) {op.endpoint}")
            report.say(f"    action: {op.action or '-'}  fields: {', '.join(op.fields) or '-'}")
        report.result["operations"] = [vars(op) for op in ops]
        return
    usable = [o for o in ops if args.soap_version in (None, o.version)]
    op = next((o for o in usable if o.name == args.call), None) or next(
        (o for o in usable if o.name.lower() == args.call.lower()), None)  # fmt: skip
    if op is None:
        raise bad_input("NO_OPERATION", f"No operation {args.call!r}.",
                        "Run without --call to list them.")  # fmt: skip
    if args.body:
        text = Path(args.body[1:]).read_text(encoding="utf-8") if args.body.startswith("@") \
            else args.body  # fmt: skip
    else:
        pairs = dict(item.partition("=")[::2] for item in args.arg or [])
        text = body_for(op, pairs)
    payload = envelope(op, text)
    if args.skeleton:
        shown, _ = pretty(payload)
        report.say(shown)
        report.result["envelope"] = payload.decode("utf-8")
        return
    url = args.endpoint or env.text("SOAPCALL_ENDPOINT") or op.endpoint
    report.say(f"POST {url}  ({op.name}, SOAP {op.version})")
    start = time.perf_counter()
    status, answer = send(op, url, payload, auth, timeout)
    elapsed = round((time.perf_counter() - start) * 1000, 1)
    shown, root = pretty(answer)
    report.say(f"status {status} in {elapsed} ms")
    report.result.update({"operation": op.name, "url": url, "status": status, "ms": elapsed})
    fault = fault_of(root) if root is not None else None
    if fault:
        report.result["fault"] = {"code": fault[0], "text": fault[1]}
        raise UtilError("SOAP_FAULT", EXIT_FAILED, f"SOAP fault {fault[0]}: {fault[1][:300]}",
                        "Read the fault text; check the fields and their format.")  # fmt: skip
    report.say(shown)
    report.result["body"] = shown[:2000]
    if status >= 400:
        raise UtilError("HTTP_ERROR", EXIT_FAILED, f"The service answered {status}.",
                        "Check the endpoint, the user and the password.")  # fmt: skip


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("wsdl", nargs="?", help="WSDL file or address (SOAPCALL_WSDL)")
    parser.add_argument("--call", help="operation to call; without it, list them")
    parser.add_argument("--arg", action="append", help="field=value for the body (repeatable)")
    parser.add_argument("--body", help="the body element as XML, or @file.xml")
    parser.add_argument("--skeleton", action="store_true", help="print the envelope, send nothing")
    parser.add_argument("--endpoint", help="address to call instead of the WSDL's")
    parser.add_argument(
        "--soap-version",
        choices=("1.1", "1.2"),
        help="pick the SOAP 1.1 or 1.2 binding when the WSDL has both",
    )


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "SOAP call: list a WSDL's operations and call one.",
        work,
        argv=argv,
        environ=environ,
        shape="check",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
