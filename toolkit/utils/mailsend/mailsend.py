"""Mail send test.

Sends one real email, with attachments if you like, to prove a mail setup works end to end:
through an SMTP server (STARTTLS, implicit TLS or plain, with or without a login) or through
Microsoft Graph with an app registration. ``--dry-run`` builds the message and checks the
settings without connecting. Passwords and secrets come from ``.env`` and are never printed.

Run it with::

    uv run mailsend.py --to you@example.com
    uv run mailsend.py --to a@example.com,b@example.com --subject "Report" --attach report.pdf
    uv run mailsend.py --mode graph --to you@example.com --body-file note.html --html
    uv run mailsend.py --to you@example.com --dry-run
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
import datetime as dt  # noqa: E402
import mimetypes  # noqa: E402
import smtplib  # noqa: E402
import ssl  # noqa: E402
import urllib.error  # noqa: E402
import urllib.parse  # noqa: E402
import urllib.request  # noqa: E402
from email.message import EmailMessage  # noqa: E402
from email.utils import formatdate, make_msgid  # noqa: E402

ADDRESS = re.compile(r"^[^@\s<>,;]+@[^@\s<>,;]+\.[^@\s<>,;]+$")
PORTS = {"starttls": 587, "ssl": 465, "none": 25}
GRAPH_LIMIT_MB = 3
GRAPH_URL = "https://graph.microsoft.com/v1.0"
LOGIN_URL = "https://login.microsoftonline.com"
EXAMPLES = (
    ("uv run mailsend.py --to you@example.com", "a short test message"),
    ('uv run mailsend.py --to you@example.com --subject "Report" --attach report.pdf',
     "with an attachment"),
    ("uv run mailsend.py --mode graph --to you@example.com", "through Microsoft Graph"),
    ("uv run mailsend.py --to you@example.com --dry-run", "build and check, send nothing"),
)  # fmt: skip
ERRORS = (
    ("BAD_INPUT", 2, "No recipient, a bad address, a missing attachment or too much to attach.",
     "Give --to or MAILSEND_TO; MAILSEND_MAX_MB raises the limit."),
    ("MISSING_SETTING", 2, "A setting the mode needs is empty.", "Edit .env."),
    ("PLAIN_LOGIN", 3, "A login over an unencrypted connection was refused.",
     "Use MAILSEND_TLS=starttls or ssl, or set MAILSEND_ALLOW_PLAIN=1."),
    ("LOGIN_FAILED", 3, "The server or Entra ID refused the login.", "Check user and password."),
    ("REFUSED", 3, "The server refused the sender or a recipient, or Graph denied sending.",
     "Check the From address and relay or Mail.Send permission."),
    ("TLS_FAILED", 1, "The TLS handshake failed.", "Check MAILSEND_TLS, the port and MAILSEND_CA."),
    ("UNREACHABLE", 1, "The server did not answer.", "Check host, port and the firewall."),
    ("SEND_FAILED", 1, "The server answered with an error.", "Read the server's reply."),
)  # fmt: skip


@dataclass
class Mail:
    sender: str
    to: list[str]
    cc: list[str]
    subject: str
    body: str
    html: bool
    files: list[Path]


def addresses(values: list[str]) -> list[str]:
    found = [a.strip() for v in values for a in re.split(r"[,;]", v) if a.strip()]
    for address in found:
        if not ADDRESS.match(address):
            raise bad_input("BAD_INPUT", f"{address!r} is not an email address.")
    return found


def attachments(paths: list[str], limit_mb: int) -> list[Path]:
    files = [Path(p).expanduser() for p in paths]
    for path in files:
        if not path.is_file():
            raise bad_input("BAD_INPUT", f"Attachment {path} not found.")
    total = sum(p.stat().st_size for p in files)
    if total > limit_mb * 1024 * 1024:
        raise bad_input(
            "BAD_INPUT",
            f"Attachments are {total / 1048576:.1f} MB; the limit is {limit_mb} MB.",
            "Raise MAILSEND_MAX_MB if the server allows more.",
        )
    return files


def content_type(path: Path) -> tuple[str, str]:
    kind = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
    main, _, sub = kind.partition("/")
    return main, sub


def build(mail: Mail) -> EmailMessage:
    message = EmailMessage()
    message["From"], message["To"] = mail.sender, ", ".join(mail.to)
    if mail.cc:
        message["Cc"] = ", ".join(mail.cc)
    message["Subject"], message["Date"] = mail.subject, formatdate(localtime=True)
    message["Message-ID"] = make_msgid(domain=mail.sender.rpartition("@")[2])
    message.set_content(mail.body, subtype="html" if mail.html else "plain")
    for path in mail.files:
        main, sub = content_type(path)
        message.add_attachment(path.read_bytes(), maintype=main, subtype=sub, filename=path.name)
    return message


def tls_context(env: Any) -> ssl.SSLContext:
    ca = env.path("MAILSEND_CA", must_exist=True)
    context = ssl.create_default_context(cafile=str(ca) if ca else None)
    if not env.boolean("MAILSEND_VERIFY", True):
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    return context


def send_smtp(ctx: Ctx, mail: Mail, message: EmailMessage, timeout: float) -> dict[str, Any]:
    env, report = ctx.env, ctx.report
    env.require("MAILSEND_HOST")
    host = env.text("MAILSEND_HOST")
    tls = env.choice("MAILSEND_TLS", tuple(PORTS), "starttls")
    port = env.integer("MAILSEND_PORT", PORTS[tls], 1, 65535)
    user = env.text("MAILSEND_USER")
    password = env.secret("MAILSEND_PASSWORD") or ""
    if user and tls == "none" and not env.boolean("MAILSEND_ALLOW_PLAIN", False):
        raise UtilError("PLAIN_LOGIN", EXIT_REFUSED, "Refused to log in over an unencrypted "
                        "connection.", "Use MAILSEND_TLS=starttls or ssl, or set "
                        "MAILSEND_ALLOW_PLAIN=1.")  # fmt: skip
    context = tls_context(env)
    stage = "connect"
    try:
        if tls == "ssl":
            server = smtplib.SMTP_SSL(host, port, timeout=timeout, context=context)
        else:
            server = smtplib.SMTP(host, port, timeout=timeout)
        with server:
            stage = "ehlo"
            server.ehlo()
            if tls == "starttls":
                stage = "starttls"
                server.starttls(context=context)
                server.ehlo()
            if user:
                stage = "login"
                server.login(user, password)
            stage = "send"
            refused = server.send_message(message, from_addr=mail.sender,
                                          to_addrs=mail.to + mail.cc)  # fmt: skip
    except smtplib.SMTPAuthenticationError as exc:
        raise UtilError(
            "LOGIN_FAILED",
            EXIT_REFUSED,
            f"The server refused the login ({exc.smtp_code}).",
            "Check MAILSEND_USER and MAILSEND_PASSWORD; "
            "Microsoft 365 may need SMTP AUTH turned on for the mailbox.",
        ) from None
    except smtplib.SMTPSenderRefused as exc:
        raise UtilError(
            "REFUSED",
            EXIT_REFUSED,
            f"The server refused the sender ({exc.smtp_code}).",
            "The login may not send as this From address.",
        ) from None
    except smtplib.SMTPRecipientsRefused as exc:
        codes = ", ".join(f"{a} ({c})" for a, (c, _) in exc.recipients.items())
        raise UtilError(
            "REFUSED",
            EXIT_REFUSED,
            f"Every recipient was refused: {codes}.",
            "The server may not relay to outside addresses.",
        ) from None
    except ssl.SSLError as exc:
        raise UtilError(
            "TLS_FAILED",
            EXIT_FAILED,
            f"TLS failed at {stage} ({getattr(exc, 'reason', None) or type(exc).__name__}).",
            "Check MAILSEND_TLS, the port and MAILSEND_CA.",
        ) from None
    except smtplib.SMTPNotSupportedError:
        raise UtilError(
            "TLS_FAILED",
            EXIT_FAILED,
            "The server does not offer STARTTLS.",
            "Try MAILSEND_TLS=ssl on port 465.",
        ) from None
    except smtplib.SMTPResponseException as exc:
        raise UtilError(
            "SEND_FAILED",
            EXIT_FAILED,
            f"The server answered {exc.smtp_code} at {stage}.",
            "Read the server's log or reply.",
        ) from None
    except (smtplib.SMTPException, OSError) as exc:
        raise UtilError(
            "UNREACHABLE",
            EXIT_FAILED,
            f"No answer from {host}:{port} at {stage} ({type(exc).__name__}).",
            "Check host, port and the firewall.",
        ) from None
    for address, (code, _) in refused.items():
        report.warn(f"The server refused {address} ({code}); the others were accepted.")
    return {"server": f"{host}:{port}", "tls": tls, "login": bool(user),
            "refused": sorted(refused)}  # fmt: skip


def post(url: str, data: bytes, headers: dict[str, str], timeout: float) -> tuple[int, bytes]:
    request = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
    except (urllib.error.URLError, OSError) as exc:
        host = urllib.parse.urlsplit(url).hostname
        raise UtilError(
            "UNREACHABLE",
            EXIT_FAILED,
            f"No answer from {host} ({type(exc).__name__}).",
            "Check the proxy and firewall.",
        ) from None


def graph_error(body: bytes) -> str:
    try:
        detail = json.loads(body.decode("utf-8"))
    except ValueError:
        return ""
    error = detail.get("error") if isinstance(detail, dict) else None
    if isinstance(error, dict):
        return str(error.get("code", ""))
    return str(error or "")


def send_graph(ctx: Ctx, mail: Mail, timeout: float) -> dict[str, Any]:
    env = ctx.env
    env.require("MAILSEND_TENANT", "MAILSEND_CLIENT_ID", "MAILSEND_FROM")
    secret = env.secret("MAILSEND_CLIENT_SECRET")
    if not secret:
        raise bad_input(
            "MISSING_SETTING", "Missing settings: MAILSEND_CLIENT_SECRET.", "Edit .env."
        )
    if sum(p.stat().st_size for p in mail.files) > GRAPH_LIMIT_MB * 1024 * 1024:
        raise bad_input(
            "BAD_INPUT",
            f"Graph sends at most {GRAPH_LIMIT_MB} MB of attachments in one call.",
            "Use SMTP for larger files.",
        )
    tenant = urllib.parse.quote(env.text("MAILSEND_TENANT"), safe="")
    form = urllib.parse.urlencode(
        {
            "grant_type": "client_credentials",
            "client_id": env.text("MAILSEND_CLIENT_ID"),
            "client_secret": secret,
            "scope": "https://graph.microsoft.com/.default",
        }
    ).encode()
    status, body = post(f"{LOGIN_URL}/{tenant}/oauth2/v2.0/token", form,
                        {"Content-Type": "application/x-www-form-urlencoded"}, timeout)  # fmt: skip
    if status != 200:
        raise UtilError(
            "LOGIN_FAILED",
            EXIT_REFUSED,
            f"Entra ID refused the app ({status} {graph_error(body)}).",
            "Check tenant, client ID and secret.",
        )
    token = json.loads(body.decode("utf-8")).get("access_token", "")
    ctx.report.add_secret(token)
    message = {
        "subject": mail.subject,
        "body": {"contentType": "HTML" if mail.html else "Text", "content": mail.body},
        "toRecipients": [{"emailAddress": {"address": a}} for a in mail.to],
        "ccRecipients": [{"emailAddress": {"address": a}} for a in mail.cc],
        "attachments": [{"@odata.type": "#microsoft.graph.fileAttachment", "name": p.name,
                         "contentType": "/".join(content_type(p)),
                         "contentBytes": base64.b64encode(p.read_bytes()).decode()}
                        for p in mail.files],
    }  # fmt: skip
    sender = urllib.parse.quote(mail.sender, safe="@")
    status, body = post(f"{GRAPH_URL}/users/{sender}/sendMail",
                        json.dumps({"message": message, "saveToSentItems": True}).encode(),
                        {"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
                        timeout)  # fmt: skip
    if status == 202:
        return {"server": "graph.microsoft.com", "mailbox": mail.sender, "refused": []}
    code = graph_error(body)
    if status in (401, 403):
        raise UtilError("REFUSED", EXIT_REFUSED, f"Graph denied sending as {mail.sender} "
                        f"({status} {code}).", "Grant Mail.Send (application) with admin "
                        "consent; check any application access policy.")  # fmt: skip
    if status == 404:
        raise UtilError("REFUSED", EXIT_REFUSED, f"No mailbox {mail.sender} ({code}).",
                        "MAILSEND_FROM must be a licensed mailbox in the tenant.")  # fmt: skip
    raise UtilError("SEND_FAILED", EXIT_FAILED, f"Graph answered {status} {code}.",
                    "Read the Graph error code.")  # fmt: skip


def work(ctx: Ctx) -> None:
    args, env, report = ctx.args, ctx.env, ctx.report
    mode = args.mode or env.choice("MAILSEND_MODE", ("smtp", "graph"), "smtp")
    to = addresses(args.to or [env.text("MAILSEND_TO")])
    if not to:
        raise bad_input("BAD_INPUT", "Give a recipient with --to, or MAILSEND_TO.")
    cc = addresses(args.cc)
    sender = args.sender or env.text("MAILSEND_FROM") or env.text("MAILSEND_USER")
    if not sender:
        raise bad_input("MISSING_SETTING", "No sender: set MAILSEND_FROM (or MAILSEND_USER).",
                        "Edit .env.")  # fmt: skip
    addresses([sender])
    limit = env.integer("MAILSEND_MAX_MB", 20, 1, 1000)
    files = attachments(args.attach, limit)
    stamp = dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
    if args.body_file:
        path = Path(args.body_file).expanduser()
        if not path.is_file():
            raise bad_input("BAD_INPUT", f"Body file {path} not found.")
        body = path.read_text(encoding="utf-8")
    else:
        body = args.body or f"Test message sent by mailsend at {stamp}.\n"
    mail = Mail(sender, to, cc, args.subject or f"mailsend test {stamp}", body, args.html, files)
    message = build(mail)
    size = len(message.as_bytes())
    report.say(f"{mode}: from {sender} to {', '.join(to + cc)}, {len(files)} attachment(s), "
               f"{size} bytes")  # fmt: skip
    report.result.update({"mode": mode, "from": sender, "to": to, "cc": cc,
                          "subject": mail.subject, "attachments": [p.name for p in files],
                          "bytes": size, "sent": False})  # fmt: skip
    if args.dry_run:
        report.say("Dry run: built the message; nothing was sent.")
        return
    timeout = env.seconds("MAILSEND_TIMEOUT", 20.0)
    if mode == "graph":
        info = send_graph(ctx, mail, timeout)
    else:
        info = send_smtp(ctx, mail, message, timeout)
    report.result.update({**info, "sent": True, "message_id": message["Message-ID"]})
    report.say(f"Sent through {info['server']}. Check the inbox (and spam) of the recipients.")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--to", action="append", default=[], help="recipients, comma-separated")
    parser.add_argument("--cc", action="append", default=[], help="copy recipients")
    parser.add_argument("--from", dest="sender", help="sender (default MAILSEND_FROM)")
    parser.add_argument("--subject", help="subject (default: mailsend test and the time)")
    parser.add_argument("--body", help="message text")
    parser.add_argument("--body-file", help="read the message text from a UTF-8 file")
    parser.add_argument("--html", action="store_true", help="the body is HTML")
    parser.add_argument("--attach", nargs="+", default=[], help="files to attach")
    parser.add_argument("--mode", choices=("smtp", "graph"), help="send through (default smtp)")
    parser.add_argument("--dry-run", action="store_true", help="build and check; do not send")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Mailsend: send a real test email through SMTP or Microsoft Graph.",
        work,
        argv=argv,
        environ=environ,
        shape="check",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
