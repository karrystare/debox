"""File watch.

Watches for files that should arrive, and folders that should keep changing. With ``--by
06:30`` it alerts when no file matching the pattern has landed today by 06:30 (local time),
and again when it finally arrives. With ``--stale 30m`` it alerts when the newest matching
file is older than 30 minutes (a feed or a log that stopped), and again when it moves. Files
still being written (changed in the last ``--settle`` seconds) do not count as landed.
``--once`` checks once and exits 1 when something is late or stale, for cron. Standard
library only.

Run it with::

    uv run filewatch.py "/data/in/sales_*.csv" --by 06:30
    uv run filewatch.py /var/log/app --stale 15m --every 60s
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

# --- notify block (copied in notify, jobnotify, uptimewatch and filewatch; keep alike) ---
# Every channel reads <PREFIX>_... settings, so each utility keeps its own prefix.
import smtplib  # noqa: E402
import ssl  # noqa: E402
import urllib.request  # noqa: E402
from email.message import EmailMessage  # noqa: E402

CHANNELS = ("slack", "teams", "telegram", "email", "webhook")
NOTIFY_SETTINGS = {
    "slack": ("SLACK_WEBHOOK",), "teams": ("TEAMS_WEBHOOK",),
    "telegram": ("TELEGRAM_TOKEN", "TELEGRAM_CHAT"), "email": ("SMTP_HOST", "MAIL_TO"),
    "webhook": ("WEBHOOK_URL",)}  # fmt: skip
LEVEL_MARK = {"ok": "OK", "info": "INFO", "fail": "FAILED"}


@dataclass
class Message:
    subject: str
    text: str = ""
    level: str = "info"  # ok, info or fail

    @property
    def title(self) -> str:
        return f"[{LEVEL_MARK.get(self.level, 'INFO')}] {self.subject}"


def configured(env: Env, prefix: str) -> list[str]:
    """The channels whose settings are filled in, in CHANNELS order."""
    return [c for c in CHANNELS if all(env.get(f"{prefix}_{k}") for k in NOTIFY_SETTINGS[c])]


def pick_channels(env: Env, prefix: str, wanted: str) -> list[str]:
    for key in ("SLACK_WEBHOOK", "TEAMS_WEBHOOK", "TELEGRAM_TOKEN", "SMTP_PASSWORD", "WEBHOOK_URL"):
        env.secret(f"{prefix}_{key}")  # scrubbed from every message and output from now on
    ready = configured(env, prefix)
    names = [n.strip().lower() for n in wanted.split(",") if n.strip()] if wanted else ready
    for name in names:
        if name not in CHANNELS:
            raise bad_input("BAD_CHANNEL", f"{name!r} is not a channel.",
                            f"Use {', '.join(CHANNELS)}.")  # fmt: skip
        if name not in ready:
            needs = " and ".join(f"{prefix}_{k}" for k in NOTIFY_SETTINGS[name])
            raise bad_input(
                "MISSING_SETTING", f"The {name} channel is not set up.", f"Set {needs}."
            )
    if not names:
        raise bad_input(
            "NO_CHANNEL",
            "No channel is set up.",
            f"Fill in {prefix}_SLACK_WEBHOOK, {prefix}_TEAMS_WEBHOOK, "
            f"{prefix}_TELEGRAM_TOKEN, {prefix}_SMTP_HOST or {prefix}_WEBHOOK_URL.",
        )
    return names


def open_url(request: Any, timeout: float) -> Any:
    return urllib.request.urlopen(request, timeout=timeout)  # noqa: S310


def post_json(url: str, body: Any, timeout: float) -> None:
    request = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), method="POST",
                                     headers={"Content-Type": "application/json"})  # fmt: skip
    with open_url(request, timeout) as response:
        response.read()


def smtp_connect(host: str, port: int, mode: str, timeout: float) -> Any:
    context = ssl.create_default_context()
    if mode == "ssl":
        return smtplib.SMTP_SSL(host, port, timeout=timeout, context=context)
    client = smtplib.SMTP(host, port, timeout=timeout)
    if mode == "starttls":
        client.starttls(context=context)
    return client


def send_email(env: Env, prefix: str, message: Message, timeout: float) -> None:
    mode = env.choice(f"{prefix}_SMTP_TLS", ("starttls", "ssl", "none"), "starttls")
    port = env.integer(f"{prefix}_SMTP_PORT", {"ssl": 465, "starttls": 587}.get(mode, 25))
    mail = EmailMessage()
    recipients = env.items(f"{prefix}_MAIL_TO")
    mail["Subject"], mail["To"] = message.title, ", ".join(recipients)
    mail["From"] = env.get(f"{prefix}_MAIL_FROM") or env.get(f"{prefix}_SMTP_USER") or "debox-kit"
    mail.set_content(message.text or message.subject)
    with smtp_connect(env.text(f"{prefix}_SMTP_HOST"), port, mode, timeout) as client:
        user = env.get(f"{prefix}_SMTP_USER")
        if user:
            client.login(user, env.secret(f"{prefix}_SMTP_PASSWORD") or "")
        client.send_message(mail)


def send_one(env: Env, prefix: str, channel: str, message: Message, timeout: float) -> None:
    text = f"{message.title}\n{message.text}".strip()
    if channel == "slack":
        post_json(env.secret(f"{prefix}_SLACK_WEBHOOK") or "", {"text": text}, timeout)
    elif channel == "teams":
        # Teams workflow ("Post to a channel when a webhook request is received") takes an
        # Adaptive Card; the old connector webhooks accept the same body.
        card = {"type": "AdaptiveCard", "version": "1.4", "$schema":
                "http://adaptivecards.io/schemas/adaptive-card.json", "body": [
                    {"type": "TextBlock", "text": message.title, "weight": "Bolder", "wrap": True},
                    {"type": "TextBlock", "text": message.text or " ", "wrap": True,
                     "fontType": "Monospace"}]}  # fmt: skip
        post_json(
            env.secret(f"{prefix}_TEAMS_WEBHOOK") or "",
            {
                "type": "message",
                "attachments": [
                    {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}
                ],
            },
            timeout,
        )
    elif channel == "telegram":
        token = env.secret(f"{prefix}_TELEGRAM_TOKEN") or ""
        post_json(
            f"https://api.telegram.org/bot{token}/sendMessage",
            {"chat_id": env.text(f"{prefix}_TELEGRAM_CHAT"), "text": text[:4000]},
            timeout,
        )
    elif channel == "email":
        send_email(env, prefix, message, timeout)
    else:
        post_json(
            env.secret(f"{prefix}_WEBHOOK_URL") or "",
            {"subject": message.subject, "level": message.level, "text": message.text},
            timeout,
        )


def failure_reason(exc: BaseException) -> str:
    """Why a send failed, without the URL (webhook URLs carry their token)."""
    status = getattr(exc, "code", None)
    if isinstance(status, int):
        return f"HTTP {status}"
    reason = getattr(exc, "reason", None) or getattr(exc, "smtp_error", None)
    if isinstance(reason, bytes):
        reason = reason.decode("utf-8", "replace")
    return f"{type(exc).__name__}: {reason}" if reason else type(exc).__name__


def notify(env: Env, prefix: str, channels: list[str], message: Message,
           report: Report) -> list[dict[str, str]]:  # fmt: skip
    """Send to every channel; one failing channel does not stop the others."""
    timeout = env.seconds(f"{prefix}_NOTIFY_TIMEOUT", 15.0)
    results = []
    for channel in channels:
        try:
            send_one(env, prefix, channel, message, timeout)
            results.append({"channel": channel, "result": "sent"})
        except (OSError, ValueError) as exc:  # URLError, SMTPException and timeouts are OSError
            results.append({"channel": channel, "result": failure_reason(exc)})
            report.warn(f"{channel}: not sent ({failure_reason(exc)})")
    return results


def all_failed(results: list[dict[str, str]]) -> bool:
    return bool(results) and all(r["result"] != "sent" for r in results)


# --- notify block: end ---

import datetime as dt  # noqa: E402
import glob  # noqa: E402

EXAMPLES = (
    ('uv run filewatch.py "/data/in/sales_*.csv" --by 06:30', "late-file alert at 06:30"),
    ("uv run filewatch.py /var/log/app --stale 15m", "alert when the folder stops changing"),
    ('uv run filewatch.py "D:\\drop\\*.xml" --by 07:00 --once', "one check, for a scheduler"),
)
ERRORS = (
    ("NO_RULE", 2, "Neither --by nor --stale was given.", "Give one or both."),
    ("NO_CHANNEL", 2, "No channel is set up.", "Fill in a channel's settings in .env."),
    ("LATE", 1, "With --once: the file is late or the folder is stale.", "Read the lines above."),
)
DURATION = re.compile(r"\s*([0-9]+(?:\.[0-9]+)?)\s*(s|m|h|d)?\s*", re.IGNORECASE)
SCALE = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def seconds(text: str, flag: str, low: float = 1) -> float:
    match = DURATION.fullmatch(text)
    value = float(match.group(1)) * SCALE[(match.group(2) or "s").lower()] if match else -1
    if value < low:
        raise bad_input("BAD_INPUT", f"{flag} {text!r} is not a duration like 90s, 30m or 2h.")
    return value


def clock(text: str) -> dt.time:
    try:
        return dt.time.fromisoformat(text.strip())
    except ValueError:
        raise bad_input("BAD_INPUT", f"--by {text!r} is not a time like 06:30.") from None


def now() -> dt.datetime:
    return dt.datetime.now().astimezone()


def pattern_of(target: str) -> str:
    """A folder means every file in it; anything else is a glob (** works with --recursive)."""
    path = Path(target).expanduser()
    return str(path / "*") if path.is_dir() else str(path)


def matching(pattern: str, recursive: bool) -> list[tuple[Path, float]]:
    found = []
    for name in glob.glob(pattern, recursive=recursive):
        path = Path(name)
        try:
            if path.is_file():
                found.append((path, path.stat().st_mtime))
        except OSError:
            continue
    return found


@dataclass
class Watch:
    pattern: str
    recursive: bool
    by: dt.time | None
    stale: float | None
    settle: float
    late: bool = False  # alerted that today's file is late
    late_day: dt.date | None = None
    stale_alerted: bool = False

    def look(self, at: dt.datetime, report: Report) -> list[Message]:
        files = matching(self.pattern, self.recursive)
        stamp = at.timestamp()
        settled = [(p, m) for p, m in files if stamp - m >= self.settle]
        messages = []
        if self.by is not None:
            messages += self.look_late(at, settled, report)
        if self.stale is not None:
            messages += self.look_stale(stamp, files, report)
        return messages

    def look_late(self, at: dt.datetime, settled: list, report: Report) -> list[Message]:
        midnight = at.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
        today = [p for p, m in settled if m >= midnight]
        if self.late_day != at.date():
            self.late, self.late_day = False, at.date()
        due = at.timetz().replace(tzinfo=None) >= self.by
        if today and self.late:
            self.late = False
            report.event("arrived", f"{today[0].name} arrived (late)", file=str(today[0]))
            return [Message(f"{today[0].name} arrived", f"Late: it was due by {self.by:%H:%M}.",
                            "ok")]  # fmt: skip
        if due and not today and not self.late:
            self.late = True
            report.event(
                "late", f"nothing matching {self.pattern} since midnight", due=f"{self.by}"
            )
            return [
                Message(
                    f"No file by {self.by:%H:%M}: {self.pattern}",
                    f"Nothing matching {self.pattern} has landed today ({at:%Y-%m-%d %H:%M %Z}).",
                    "fail",
                )
            ]
        return []

    def look_stale(self, stamp: float, files: list, report: Report) -> list[Message]:
        newest = max((m for _, m in files), default=None)
        age = None if newest is None else stamp - newest
        if (age is None or age > self.stale) and not self.stale_alerted:
            self.stale_alerted = True
            what = "no files at all" if age is None else f"the newest file is {took(age)} old"
            report.event("stale", f"{self.pattern}: {what}", age=age)
            return [Message(f"Nothing new in {self.pattern}", f"{what.capitalize()} "
                            f"(alert after {took(self.stale)}).", "fail")]  # fmt: skip
        if age is not None and age <= self.stale and self.stale_alerted:
            self.stale_alerted = False
            report.event("moving", f"{self.pattern}: changing again")
            return [Message(f"{self.pattern} is changing again", "A new file arrived.", "ok")]
        return []


def took(value: float) -> str:
    minutes, rest = divmod(int(value), 60)
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    if days:
        return f"{days}d{hours:02d}h"
    return (
        f"{hours}h{minutes:02d}m" if hours else f"{minutes}m{rest:02d}s" if minutes else f"{rest}s"
    )


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    target = args.target or env.get("FILEWATCH_PATH") or ""
    if not target:
        raise bad_input("BAD_INPUT", "Give the file pattern or folder to watch.",
                        'e.g. uv run filewatch.py "/data/in/*.csv" --by 06:30')  # fmt: skip
    by = clock(args.by) if args.by else None
    stale = seconds(args.stale, "--stale") if args.stale else None
    if by is None and stale is None:
        raise bad_input("NO_RULE", "Say what to watch for.", "Give --by 06:30 and/or --stale 30m.")
    channels = pick_channels(env, "FILEWATCH", args.to)
    watch = Watch(
        pattern_of(target), args.recursive, by, stale, seconds(args.settle, "--settle", 0)
    )
    every = seconds(args.every or env.text("FILEWATCH_EVERY", "60s"), "--every")
    duration = getattr(args, "duration", None)
    deadline = time.monotonic() + duration if duration else None
    report.event("start", f"watching {watch.pattern} every {every:g} s", pattern=watch.pattern)
    stop, alerts = threading.Event(), 0
    try:
        while True:
            for message in watch.look(now(), report):
                alerts += 1
                notify(env, "FILEWATCH", channels, message, report)
            if args.once or (deadline is not None and time.monotonic() + every > deadline):
                break
            if stop.wait(every):
                break
    except KeyboardInterrupt:
        report.event("stop", "interrupted")
    report.result.update({"pattern": watch.pattern, "late": watch.late,
                          "stale": watch.stale_alerted, "alerts": alerts})  # fmt: skip
    if args.once and (watch.late or watch.stale_alerted):
        raise UtilError("LATE", EXIT_FAILED,
                        "The file is late." if watch.late else "Nothing new has arrived.",
                        "Read the lines above.")  # fmt: skip


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("target", nargs="?", default="", help="file pattern (glob) or folder")
    parser.add_argument("--by", default="", help="alert if nothing has landed today by HH:MM")
    parser.add_argument("--stale", default="", help="alert if the newest file is older than this")
    parser.add_argument(
        "--settle", default="30s", help="a file changed this recently is still being written (30s)"
    )
    parser.add_argument("--recursive", action="store_true", help="let ** match subfolders")
    parser.add_argument("--every", default="", help="interval, e.g. 30s or 5m (60s)")
    parser.add_argument("--once", action="store_true", help="check once; exit 1 if late or stale")
    parser.add_argument("--to", default="", help="channels, e.g. slack,email (default: all set up)")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "File watch: alert when an expected file is late or a folder stops changing.",
        work,
        argv=argv,
        environ=environ,
        shape="server",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
