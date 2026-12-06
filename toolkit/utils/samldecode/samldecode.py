"""SAML decode.

Turns the base64 blob from a single sign-on failure into something readable. Paste a
SAMLResponse or SAMLRequest (POST binding), the deflated value from a Redirect URL, a whole
URL, or a saved XML file, and it shows who issued it, for which audience and recipient, the
subject (NameID), the attributes, the status, and the validity window in UTC and local time,
with a warning when it is expired or not yet valid. Signatures are reported as present or
absent, not verified. Documents with a DOCTYPE are refused.

Run it with::

    uv run samldecode.py PHNhbWxwOlJlc3BvbnNl...
    uv run samldecode.py "https://idp.corp/sso?SAMLRequest=fZJN..."
    uv run samldecode.py response.xml --xml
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
import datetime as dt  # noqa: E402
import urllib.parse  # noqa: E402
import xml.etree.ElementTree as ET  # noqa: E402,N817
import zlib  # noqa: E402

EXAMPLES = (
    ("uv run samldecode.py <base64>", "a SAMLResponse from the browser's network tab"),
    ("uv run samldecode.py 'https://idp/sso?SAMLRequest=...'", "a Redirect binding URL"),
    ("uv run samldecode.py saml.txt", "from a file (base64 or XML)"),
    ("pbpaste | uv run samldecode.py - --xml", "from stdin, with the pretty XML"),
)

ERRORS = (
    ("MISSING_INPUT", 2, "Nothing to decode.", "Pass the value, a URL, a file, or - for stdin."),
    ("NOT_SAML", 2, "The input is not a SAML message.", "Copy the whole SAMLResponse value."),
    ("UNSAFE_XML", 2, "The XML has a DOCTYPE or entities.", "Real SAML never does: check it."),
)


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def find(node: ET.Element, *names: str) -> ET.Element | None:
    """The first descendant along a path of local names."""
    current: ET.Element | None = node
    for name in names:
        if current is None:
            return None
        current = next(
            (c for c in current.iter() if c is not current and local(c.tag) == name), None
        )
    return current


def find_all(node: ET.Element, name: str) -> list[ET.Element]:
    return [c for c in node.iter() if local(c.tag) == name]


def text(node: ET.Element | None) -> str | None:
    return node.text.strip() if node is not None and node.text else None


def extract(raw: str) -> str:
    """The SAML value from a URL, a query string or the value itself."""
    raw = raw.strip()
    if "SAMLRequest=" in raw or "SAMLResponse=" in raw:
        query = urlsplit(raw).query if "://" in raw else raw.lstrip("?")
        params = urllib.parse.parse_qs(query)
        for key in ("SAMLResponse", "SAMLRequest"):
            if key in params:
                return params[key][0]
    if "%" in raw:
        raw = urllib.parse.unquote(raw)
    return raw


def to_xml(raw: str) -> tuple[bytes, str]:
    """XML bytes and the binding they came in (xml, post or redirect)."""
    value = extract(raw)
    if value.lstrip().startswith("<"):
        return value.encode("utf-8"), "xml"
    compact = re.sub(r"\s+", "", value)
    try:
        padded = compact + "=" * (-len(compact) % 4)
        urlsafe = "-" in compact or "_" in compact
        data = base64.b64decode(padded, altchars=b"-_" if urlsafe else None, validate=True)
    except (binascii.Error, ValueError):
        raise bad_input("NOT_SAML", "The input is neither XML nor base64.") from None
    if data.lstrip().startswith(b"<"):
        return data, "post"
    try:
        return zlib.decompress(data, -15), "redirect"
    except zlib.error:
        raise bad_input("NOT_SAML", "The base64 does not hold XML or deflated XML.") from None


def parse(data: bytes) -> ET.Element:
    head = data[:4096].lower()
    if b"<!doctype" in head or b"<!entity" in data.lower():
        raise bad_input("UNSAFE_XML", "The XML has a DOCTYPE or entities; real SAML never does.")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise bad_input("NOT_SAML", f"The XML does not parse: {exc}") from None
    if not root.tag.startswith("{urn:oasis:names:tc:SAML:"):
        raise bad_input("NOT_SAML", f"<{local(root.tag)}> is not a SAML message.")
    return root


def when(value: str | None) -> dict[str, str] | None:
    if not value:
        return None
    try:
        stamp = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return {"raw": value}
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=dt.UTC)
    return {"utc": stamp.astimezone(dt.UTC).isoformat(), "local": stamp.astimezone().isoformat()}


def signed(node: ET.Element) -> bool:
    return any(local(c.tag) == "Signature" for c in node)


def assertion_facts(node: ET.Element) -> dict[str, Any]:
    conditions = find(node, "Conditions")
    confirm = find(node, "SubjectConfirmationData")
    name_id = find(node, "Subject", "NameID")
    authn = find(node, "AuthnStatement")
    attributes: dict[str, list[str]] = {}
    for attribute in find_all(node, "Attribute"):
        name = attribute.get("FriendlyName") or attribute.get("Name") or "?"
        values = [text(v) or "" for v in attribute if local(v.tag) == "AttributeValue"]
        attributes.setdefault(name, []).extend(values)
    return {
        "id": node.get("ID"),
        "issuer": text(find(node, "Issuer")),
        "signed": signed(node),
        "subject": text(name_id),
        "subject_format": name_id.get("Format") if name_id is not None else None,
        "recipient": confirm.get("Recipient") if confirm is not None else None,
        "in_response_to": confirm.get("InResponseTo") if confirm is not None else None,
        "not_before": when(conditions.get("NotBefore") if conditions is not None else None),
        "not_on_or_after": when(
            (conditions.get("NotOnOrAfter") if conditions is not None else None)
            or (confirm.get("NotOnOrAfter") if confirm is not None else None)
        ),
        "audiences": [text(a) for a in find_all(node, "Audience")],
        "authn_instant": when(authn.get("AuthnInstant") if authn is not None else None),
        "authn_context": text(find(node, "AuthnContextClassRef")),
        "attributes": attributes,
    }


def message_facts(root: ET.Element) -> dict[str, Any]:
    status = find(root, "StatusCode")
    sub = find(status, "StatusCode") if status is not None else None
    facts: dict[str, Any] = {
        "type": local(root.tag),
        "id": root.get("ID"),
        "issue_instant": when(root.get("IssueInstant")),
        "destination": root.get("Destination"),
        "in_response_to": root.get("InResponseTo"),
        "issuer": text(next((c for c in root if local(c.tag) == "Issuer"), None)),
        "signed": signed(root),
        "acs_url": root.get("AssertionConsumerServiceURL"),
        "status": status.get("Value", "").rsplit(":", 1)[-1] if status is not None else None,
        "sub_status": sub.get("Value", "").rsplit(":", 1)[-1] if sub is not None else None,
        "status_message": text(find(root, "StatusMessage")),
        "encrypted_assertions": len(find_all(root, "EncryptedAssertion")),
        "assertions": [assertion_facts(a) for a in find_all(root, "Assertion")],
    }
    return {k: v for k, v in facts.items() if v not in (None, "")}


def check_window(assertion: dict[str, Any], skew: float, report: Report) -> None:
    now = dt.datetime.now(dt.UTC)
    for key, late in (("not_before", False), ("not_on_or_after", True)):
        stamp = (assertion.get(key) or {}).get("utc")
        if not stamp:
            continue
        moment = dt.datetime.fromisoformat(stamp)
        delta = (now - moment).total_seconds()
        if late and delta > 0:
            report.warn(f"The assertion expired {int(delta)} s ago ({key} {stamp}).")
        elif not late and delta < -skew:
            report.warn(f"The assertion is not valid for {int(-delta)} s more: check clocks.")


def show(facts: dict[str, Any], report: Report) -> None:
    for key in ("type", "id", "issuer", "destination", "acs_url", "in_response_to", "status",
                "sub_status", "status_message"):  # fmt: skip
        if key in facts:
            report.say(f"{key:<16} {facts[key]}")
    if "issue_instant" in facts:
        report.say(f"{'issued':<16} {facts['issue_instant'].get('local', facts['issue_instant'])}")
    report.say(f"{'signed':<16} {'yes (not verified)' if facts['signed'] else 'no'}")
    if facts.get("encrypted_assertions"):
        report.say(
            f"{'encrypted':<16} {facts['encrypted_assertions']} assertions (need the SP key)"
        )
    for number, item in enumerate(facts.get("assertions", []), 1):
        report.say("")
        report.say(f"assertion {number}")
        for key in ("issuer", "subject", "subject_format", "recipient", "authn_context"):
            if item.get(key):
                report.say(f"  {key:<14} {item[key]}")
        report.say(f"  {'signed':<14} {'yes (not verified)' if item['signed'] else 'no'}")
        report.say(f"  {'audience':<14} {', '.join(a or '' for a in item['audiences']) or '-'}")
        for key in ("not_before", "not_on_or_after"):
            if item.get(key):
                report.say(f"  {key:<14} {item[key].get('local', item[key])}")
        for name, values in item["attributes"].items():
            report.say(f"  @{name}: {', '.join(values)}")


def read_input(args: argparse.Namespace, env: Env) -> str:
    raw = args.value or env.text("SAMLDECODE_INPUT")
    if raw == "-":
        return sys.stdin.read()
    if raw and len(raw) < 1024:
        with contextlib.suppress(OSError):
            path = Path(raw).expanduser()
            if path.is_file():
                return path.read_text(encoding="utf-8-sig", errors="replace")
    if not raw:
        raise bad_input("MISSING_INPUT", "Nothing to decode.", "Pass the value, a URL or a file.")
    return raw


def work(ctx: Ctx) -> None:
    args, report = ctx.args, ctx.report
    data, binding = to_xml(read_input(args, ctx.env))
    root = parse(data)
    facts = message_facts(root)
    facts["binding"] = binding
    report.result.update(facts)
    show(facts, report)
    if facts.get("status") and facts["status"] != "Success":
        report.warn(f"The IdP answered {facts['status']}: the sign-in did not succeed.")
    skew = ctx.env.seconds("SAMLDECODE_SKEW", 60.0)
    for item in facts.get("assertions", []):
        check_window(item, skew, report)
        if item["audiences"] and facts.get("destination") and not item.get("recipient"):
            report.warn("The assertion has no Recipient; some SPs reject that.")
    if args.xml:
        ET.indent(root)
        pretty = ET.tostring(root, encoding="unicode")
        report.result["xml"] = pretty
        report.say("")
        report.say(pretty)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("value", nargs="?", help="base64, URL, file, or - for stdin")
    parser.add_argument("--xml", action="store_true", help="also print the decoded XML")


def check_offline(report: Report) -> None:
    sample = b'<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="a"/>'
    packed = zlib.compressobj(wbits=-15)
    deflated = packed.compress(sample) + packed.flush()
    data, binding = to_xml(base64.b64encode(deflated).decode())
    assert binding == "redirect" and parse(data).get("ID") == "a"
    report.say("decoding: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "SAML decode: read a SAML request or response.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
