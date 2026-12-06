"""curl convert.

Turns a curl command (copied from a browser's "Copy as cURL", from docs or from a colleague)
into Python ``requests`` code, and a ``requests`` call back into a curl command. Line breaks
with ``\\`` (bash) or ``^`` (Windows cmd) are understood. Secrets are kept out of the
generated code: the Authorization header, cookies and ``-u`` passwords become
``os.environ[...]`` lookups, unless you pass ``--keep-secrets``.

Run it with::

    uv run curlconvert.py "curl -H 'Accept: application/json' https://api.test/items"
    uv run curlconvert.py --file copied.txt
    uv run curlconvert.py --to-curl --file call.py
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
import ast  # noqa: E402
import shlex  # noqa: E402
from urllib.parse import urlencode, urlunsplit  # noqa: E402

EXAMPLES = (
    ("uv run curlconvert.py \"curl -X POST -d '{\\\"a\\\":1}' https://api.test/items\"",
     "curl to Python"),
    ("uv run curlconvert.py --file copied-from-browser.txt", "a long 'Copy as cURL'"),
    ("uv run curlconvert.py --to-curl \"requests.get('https://api.test', params={'q': 1})\"",
     "Python back to curl"),
    ("uv run curlconvert.py --keep-secrets --file c.txt", "keep tokens in the code (careful)"),
)  # fmt: skip
ERRORS = (
    ("BAD_INPUT", 2, "Nothing to convert, or it is not a curl command or a requests call.",
     "Paste the whole command, starting with curl (or requests.get(...) with --to-curl)."),
    ("UNSUPPORTED", 2, "A curl option or Python construct it cannot convert.",
     "The message names it; convert that part by hand."),
)  # fmt: skip
IGNORED = {"--compressed", "-s", "--silent", "-S", "--show-error", "-v", "--verbose", "-i",
           "--include", "--http1.1", "--http2", "-#", "--progress-bar", "-f", "--fail"}  # fmt: skip
WITH_VALUE_IGNORED = {"-o", "--output", "-w", "--write-out", "--connect-timeout", "--retry"}
SECRET_HEADERS = {"authorization", "cookie", "x-api-key", "api-key", "proxy-authorization"}


@dataclass
class Call:
    method: str = ""
    url: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    data: str | None = None
    json_body: Any = None
    form: list[tuple[str, str]] = field(default_factory=list)
    auth: tuple[str, str] | None = None
    params: list[tuple[str, str]] = field(default_factory=list)
    verify: bool = True
    redirects: bool = False
    timeout: float | None = None
    proxy: str = ""


def join_lines(text: str) -> str:
    text = re.sub(r"\\\r?\n", " ", text)  # bash continuation
    text = re.sub(r"\^\r?\n", " ", text)  # cmd continuation
    return text.replace('^"', '"').strip() if '^"' in text else text.strip()


def parse_curl(text: str) -> Call:
    try:
        words = shlex.split(join_lines(text))
    except ValueError as exc:
        raise bad_input("BAD_INPUT", f"Cannot split the command: {exc}.") from None
    if not words or Path(words[0]).name.lower() not in ("curl", "curl.exe"):
        raise bad_input("BAD_INPUT", "This does not start with curl.")
    call, get_mode, i = Call(), False, 1

    def value() -> str:
        nonlocal i
        i += 1
        if i >= len(words):
            raise bad_input("BAD_INPUT", f"{words[i - 1]} needs a value.")
        return words[i]

    while i < len(words):
        word = words[i]
        if word.startswith("--") and "=" in word:
            word, inline = word.split("=", 1)
            words[i : i + 1] = [word, inline]
        if word in ("-X", "--request"):
            call.method = value().upper()
        elif word in ("-H", "--header"):
            name, _, val = value().partition(":")
            call.headers[name.strip()] = val.strip()
        elif word in ("-d", "--data", "--data-raw", "--data-binary", "--data-ascii"):
            part = value()
            call.data = part if call.data is None else f"{call.data}&{part}"
        elif word == "--data-urlencode":
            name, _, val = value().partition("=")
            encoded = urlencode({name: val}) if name else val
            call.data = encoded if call.data is None else f"{call.data}&{encoded}"
        elif word == "--json":
            call.data = value()
            call.headers.setdefault("Content-Type", "application/json")
            call.headers.setdefault("Accept", "application/json")
        elif word in ("-F", "--form"):
            name, _, val = value().partition("=")
            call.form.append((name, val))
        elif word in ("-u", "--user"):
            user, _, password = value().partition(":")
            call.auth = (user, password)
        elif word in ("-b", "--cookie"):
            call.headers["Cookie"] = value()
        elif word in ("-A", "--user-agent"):
            call.headers["User-Agent"] = value()
        elif word in ("-e", "--referer"):
            call.headers["Referer"] = value()
        elif word in ("-k", "--insecure"):
            call.verify = False
        elif word in ("-L", "--location"):
            call.redirects = True
        elif word in ("-G", "--get"):
            get_mode = True
        elif word in ("-m", "--max-time"):
            call.timeout = float(value())
        elif word in ("-x", "--proxy"):
            call.proxy = value()
        elif word == "--url":
            call.url = value()
        elif word in IGNORED:
            pass
        elif word in WITH_VALUE_IGNORED:
            value()
        elif word.startswith("-") and len(word) > 1:
            raise UtilError("UNSUPPORTED", EXIT_INPUT, f"curl option {word} is not supported.",
                            "Convert that part by hand, or drop it.")  # fmt: skip
        else:
            call.url = word
        i += 1
    if not call.url:
        raise bad_input("BAD_INPUT", "The command has no URL.")
    finish(call, get_mode)
    return call


def finish(call: Call, get_mode: bool) -> None:
    parts = urlsplit(call.url)
    call.params = parse_qsl(parts.query, keep_blank_values=True)
    call.url = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    if get_mode and call.data is not None:
        call.params += parse_qsl(call.data, keep_blank_values=True)
        call.data = None
    content_type = next((v for k, v in call.headers.items() if k.lower() == "content-type"), "")
    if call.data is not None and ("json" in content_type or not content_type):
        with contextlib.suppress(ValueError):
            call.json_body = json.loads(call.data)
            call.data = None
            if content_type.lower().startswith("application/json"):
                del call.headers[next(k for k in call.headers if k.lower() == "content-type")]
    if not call.method:
        call.method = "POST" if call.data is not None or call.json_body is not None or call.form \
            else "GET"  # fmt: skip


def env_name(header: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "_", header.upper()).strip("_")


def to_python(call: Call, keep_secrets: bool) -> tuple[str, list[str]]:
    lines = ["import requests", ""]
    needs_env: list[str] = []
    headers = {}
    for name, value in call.headers.items():
        if name.lower() in SECRET_HEADERS and not keep_secrets:
            needs_env.append(env_name(name))
            headers[name] = f"os.environ[{env_name(name)!r}]"
        else:
            headers[name] = repr(value)
    args = [repr(call.url)]
    comments: dict[str, str] = {}
    if call.params:
        args.append(f"params={dict(call.params)!r}" if len({k for k, _ in call.params}) == len(
            call.params) else f"params={call.params!r}")  # fmt: skip
    if headers:
        inner = ",\n".join(f"        {name!r}: {code}" for name, code in headers.items())
        args.append("headers={\n" + inner + ",\n    }")
    if call.json_body is not None:
        args.append(f"json={call.json_body!r}")
    elif call.data is not None:
        args.append(f"data={call.data!r}")
    if call.form:
        files = {k: v for k, v in call.form if v.startswith("@")}
        fields = {k: v for k, v in call.form if not v.startswith("@")}
        if fields:
            args.append(f"data={fields!r}")
        if files:
            args.append("files={" + ", ".join(f"{k!r}: open({v[1:]!r}, 'rb')"
                                              for k, v in files.items()) + "}")  # fmt: skip
    if call.auth:
        password = repr(call.auth[1])
        if not keep_secrets and call.auth[1]:
            needs_env.append("CURL_PASSWORD")
            password = "os.environ['CURL_PASSWORD']"
        args.append(f"auth=({call.auth[0]!r}, {password})")
    if not call.verify:
        comments["verify=False"] = "curl -k: certificate checks are off"
        args.append("verify=False")
    if call.redirects:
        args.append("allow_redirects=True")
    elif call.method in ("GET", "HEAD", "OPTIONS"):
        comments["allow_redirects=False"] = "curl does not follow redirects without -L"
        args.append("allow_redirects=False")
    if call.proxy:
        args.append(f"proxies={{'http': {call.proxy!r}, 'https': {call.proxy!r}}}")
    args.append(f"timeout={call.timeout or 30}")
    if needs_env:
        lines.insert(0, "import os")
    method = call.method.lower()
    if method in ("get", "post", "put", "patch", "delete", "head", "options"):
        head = f"response = requests.{method}("
    else:
        head = f"response = requests.request({call.method!r}, "
    body = "".join(f"\n    {arg}," + (f"  # {comments[arg]}" if arg in comments else "")
                   for arg in args)  # fmt: skip
    lines += [f"{head}{body}\n)", "print(response.status_code)", "print(response.text)"]
    return "\n".join(lines) + "\n", needs_env


def literal(node: ast.expr | None) -> Any:
    if node is None:
        return None
    try:
        return ast.literal_eval(node)
    except ValueError:
        raise UtilError("UNSUPPORTED", EXIT_INPUT, f"Cannot read {ast.unparse(node)[:60]!r} as a "
                        "plain value.", "Inline the value, then convert.") from None  # fmt: skip


def parse_requests(text: str) -> Call:
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        raise bad_input("BAD_INPUT", f"Not valid Python: {exc.msg} (line {exc.lineno}).") from None
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        method = node.func.attr.upper()
        if method == "REQUEST" and node.args:
            method, args = str(literal(node.args[0])).upper(), node.args[1:]
        elif method in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
            args = node.args
        else:
            continue
        kwargs = {k.arg: k.value for k in node.keywords if k.arg}
        url = literal(args[0] if args else kwargs.get("url"))
        call = Call(method=method, url=str(url))
        call.params = list((literal(kwargs.get("params")) or {}).items())
        call.headers = {str(k): str(v) for k, v in (literal(kwargs.get("headers")) or {}).items()}
        call.json_body = literal(kwargs.get("json"))
        data = literal(kwargs.get("data"))
        call.data = urlencode(data) if isinstance(data, dict) else data
        auth = literal(kwargs.get("auth"))
        call.auth = (str(auth[0]), str(auth[1])) if auth else None
        call.verify = literal(kwargs.get("verify")) is not False
        return call
    raise bad_input("BAD_INPUT", "No requests.get(...), requests.post(...) or similar call found.")


def to_curl(call: Call) -> str:
    url = call.url + (f"?{urlencode(call.params)}" if call.params else "")
    parts = ["curl"]
    if call.method != ("POST" if call.data or call.json_body is not None else "GET"):
        parts += ["-X", call.method]
    for name, value in call.headers.items():
        parts += ["-H", f"{name}: {value}"]
    if call.json_body is not None:
        parts += ["--json", json.dumps(call.json_body)]
    elif call.data is not None:
        parts += ["--data-raw", str(call.data)]
    if call.auth:
        parts += ["-u", f"{call.auth[0]}:{call.auth[1]}"]
    if not call.verify:
        parts.append("-k")
    parts.append(url)
    return " ".join(shlex.quote(p) for p in parts)


def read_input(ctx: Ctx) -> str:
    args = ctx.args
    if args.file:
        try:
            return Path(args.file).expanduser().read_text(encoding="utf-8-sig")
        except OSError as exc:
            raise bad_input(
                "BAD_INPUT", f"Cannot read {args.file}: {type(exc).__name__}."
            ) from None
    if args.command:
        return " ".join(args.command)
    if not sys.stdin.isatty():
        return sys.stdin.read()
    raise bad_input("BAD_INPUT", "Give the command as an argument, with --file, or on stdin.")


def work(ctx: Ctx) -> None:
    args, report = ctx.args, ctx.report
    text = read_input(ctx).strip()
    if not text:
        raise bad_input("BAD_INPUT", "Nothing to convert.")
    if args.to_curl:
        call = parse_requests(text)
        command = to_curl(call)
        if not args.keep_secrets:
            for name, value in call.headers.items():
                if name.lower() in SECRET_HEADERS:
                    report.add_secret(value)
        report.say(command)
        report.result.update({"curl": scrub(command, report.secrets), "method": call.method})
        return
    call = parse_curl(text)
    code, needs_env = to_python(call, args.keep_secrets)
    if not args.keep_secrets:
        for name, value in call.headers.items():
            if name.lower() in SECRET_HEADERS:
                report.add_secret(value)
        if call.auth and call.auth[1]:
            report.add_secret(call.auth[1])
    report.say(code.rstrip())
    if needs_env:
        report.warn("Set these before running the code: " + ", ".join(sorted(set(needs_env))))
    if not call.verify:
        report.warn("curl -k turned certificate checks off; the code does the same.")
    report.result.update({"python": code, "method": call.method, "url": call.url,
                          "env": sorted(set(needs_env))})  # fmt: skip


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("command", nargs="*", help="the curl command (or Python with --to-curl)")
    parser.add_argument("--file", help="read the command from this file")
    parser.add_argument("--to-curl", action="store_true", help="convert a requests call to curl")
    parser.add_argument("--keep-secrets", action="store_true",
                        help="keep tokens and passwords in the output")  # fmt: skip


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "curl convert: curl to Python requests code, and back.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
