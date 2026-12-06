"""Link check.

Crawls a site from a start page, following links on the same host up to a depth, and checks
every link it finds (``href`` and ``src``). It lists broken links with the pages they appear
on, and pages slower than a threshold. Links to other hosts are checked with ``--external``
but never crawled. It honours ``robots.txt``, fetches at most ``LINKCHECK_MAX_PAGES`` pages,
and fails when any link is broken, so it fits in a docs pipeline.

Run it with::

    uv run linkcheck.py https://docs.example.com/
    uv run linkcheck.py https://intranet.corp/wiki/ --depth 3 --external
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
import collections  # noqa: E402
import concurrent.futures  # noqa: E402
import html.parser  # noqa: E402
import urllib.error  # noqa: E402
import urllib.request  # noqa: E402
import urllib.robotparser  # noqa: E402
from urllib.parse import urldefrag, urljoin  # noqa: E402

AGENT = "debox-kit-linkcheck"
EXAMPLES = (
    ("uv run linkcheck.py https://docs.example.com/", "crawl 2 levels deep, list broken links"),
    ("uv run linkcheck.py https://docs.example.com/ --depth 4 --max-pages 1000", "go deeper"),
    ("uv run linkcheck.py https://docs.example.com/ --external", "also check links to other sites"),
)
ERRORS = (
    ("BAD_INPUT", 2, "No start URL, or it is not http(s).", "e.g. linkcheck.py https://docs.test/"),
    ("BROKEN_LINKS", 1, "Some links are broken.", "The list above names each link and its page."),
    ("START_FAILED", 1, "The start page itself could not be fetched.", "Check the URL and proxy."),
)


class Links(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.found: list[str] = []
        self.base: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag == "base" and values.get("href"):
            self.base = values["href"]
        for name in ("href", "src"):
            if values.get(name) and tag in ("a", "link", "img", "script", "iframe", "source"):
                self.found.append(values[name] or "")


@dataclass
class Result:
    url: str
    status: int | None
    ms: float
    error: str = ""
    content_type: str = ""
    body: bytes = b""


def open_url(request: urllib.request.Request, timeout: float) -> Any:
    return urllib.request.urlopen(request, timeout=timeout)  # noqa: S310


def fetch(url: str, timeout: float, want_body: bool) -> Result:
    start = time.perf_counter()
    method = "GET" if want_body else "HEAD"
    try:
        request = urllib.request.Request(url, method=method, headers={"User-Agent": AGENT})
        with open_url(request, timeout) as response:
            kind = response.headers.get("Content-Type", "")
            body = response.read(5 * 2**20) if want_body and "html" in kind else b""
            return Result(url, response.status, elapsed(start), content_type=kind, body=body)
    except urllib.error.HTTPError as exc:
        if method == "HEAD" and exc.code in (403, 405, 501):  # some servers refuse HEAD
            return fetch_get_status(url, timeout, start)
        return Result(url, exc.code, elapsed(start))
    except (OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        return Result(url, None, elapsed(start), error=type(reason).__name__)


def fetch_get_status(url: str, timeout: float, start: float) -> Result:
    try:
        request = urllib.request.Request(url, headers={"User-Agent": AGENT})
        with open_url(request, timeout) as response:
            return Result(url, response.status, elapsed(start))
    except urllib.error.HTTPError as exc:
        return Result(url, exc.code, elapsed(start))
    except (OSError, ValueError) as exc:
        return Result(url, None, elapsed(start), error=type(getattr(exc, "reason", exc)).__name__)


def elapsed(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 1)


def links_in(page: Result) -> list[str]:
    parser = Links()
    with contextlib.suppress(Exception):  # broken HTML still yields the links read so far
        parser.feed(page.body.decode("utf-8", "replace"))
    base = urljoin(page.url, parser.base) if parser.base else page.url
    found = []
    for raw in parser.found:
        if raw.startswith(("mailto:", "tel:", "javascript:", "data:", "#")):
            continue
        url, _ = urldefrag(urljoin(base, raw.strip()))
        if urlsplit(url).scheme in ("http", "https"):
            found.append(url)
    return found


def robots_for(start: str, timeout: float, report: Report) -> urllib.robotparser.RobotFileParser:
    parts = urlsplit(start)
    robots = urllib.robotparser.RobotFileParser()
    result = fetch(f"{parts.scheme}://{parts.netloc}/robots.txt", timeout, want_body=False)
    if result.status == 200:
        try:
            request = urllib.request.Request(result.url, headers={"User-Agent": AGENT})
            with open_url(request, timeout) as response:
                robots.parse(response.read(512 * 1024).decode("utf-8", "replace").splitlines())
        except (OSError, ValueError):
            report.warn("robots.txt could not be read; crawling everything on the host.")
            robots.parse([])
    else:
        robots.parse([])
    return robots


@dataclass
class Crawl:
    host: str
    depth: int
    max_pages: int
    external: bool
    timeout: float
    robots: urllib.robotparser.RobotFileParser
    seen_on: dict[str, set[str]] = field(default_factory=lambda: collections.defaultdict(set))
    results: dict[str, Result] = field(default_factory=dict)
    pages: int = 0
    skipped_robots: int = 0


def crawl(start: str, job: Crawl, workers: int, report: Report) -> None:
    level = [start]
    queued = {start}
    for _depth in range(job.depth + 1):
        internal = [u for u in level if urlsplit(u).netloc == job.host]
        allowed = [u for u in internal if job.robots.can_fetch(AGENT, u)]
        job.skipped_robots += len(internal) - len(allowed)
        room = max(0, job.max_pages - job.pages)
        if len(allowed) > room:
            report.warn(f"Stopped at {job.max_pages} pages; raise LINKCHECK_MAX_PAGES for more.")
            allowed = allowed[:room]
        external = [u for u in level if urlsplit(u).netloc != job.host] if job.external else []
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            pages = list(pool.map(lambda u: fetch(u, job.timeout, want_body=True), allowed))
            checked = list(pool.map(lambda u: fetch(u, job.timeout, want_body=False), external))
        job.pages += len(pages)
        next_level: list[str] = []
        for page in pages + checked:
            job.results[page.url] = page
        for page in pages:
            if not page.body:
                continue
            for link in links_in(page):
                job.seen_on[link].add(page.url)
                if link not in queued:
                    queued.add(link)
                    next_level.append(link)
        level = next_level
        if not level:
            break
    # Links found on the last crawled level are checked (HEAD), not crawled.
    leftovers = [u for u in level if u not in job.results and (
        (urlsplit(u).netloc == job.host and job.robots.can_fetch(AGENT, u))
        or (job.external and urlsplit(u).netloc != job.host))]  # fmt: skip
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for result in pool.map(lambda u: fetch(u, job.timeout, want_body=False), leftovers):
            job.results[result.url] = result


def work(ctx: Ctx) -> None:
    args, env, report = ctx.args, ctx.env, ctx.report
    start = args.url or env.text("LINKCHECK_URL")
    if not start or urlsplit(start).scheme not in ("http", "https") or not urlsplit(start).netloc:
        raise bad_input("BAD_INPUT", "Give the start page as an http(s) address.",
                        "e.g. linkcheck.py https://docs.example.com/")  # fmt: skip
    timeout = env.seconds("LINKCHECK_TIMEOUT", 20.0)
    job = Crawl(
        host=urlsplit(start).netloc,
        depth=args.depth if args.depth is not None else env.integer("LINKCHECK_DEPTH", 2, high=10),
        max_pages=args.max_pages or env.integer("LINKCHECK_MAX_PAGES", 200, low=1),
        external=args.external,
        timeout=timeout,
        robots=robots_for(start, timeout, report) if not args.ignore_robots else
        urllib.robotparser.RobotFileParser(),
    )  # fmt: skip
    if args.ignore_robots:
        job.robots.parse([])
    slow_ms = env.integer("LINKCHECK_SLOW_MS", 2000, low=1)
    crawl(start, job, max(1, min(args.workers, 16)), report)
    first = job.results.get(start)
    if first is None or first.status is None or first.status >= 400:
        why = first.error or f"status {first.status}" if first else "not fetched"
        raise UtilError("START_FAILED", EXIT_FAILED, f"The start page failed: {why}.",
                        "Check the URL, the proxy and robots.txt.")  # fmt: skip
    broken = [r for r in job.results.values() if r.status is None or r.status >= 400]
    slow = sorted((r for r in job.results.values() if r.body and r.ms > slow_ms),
                  key=lambda r: -r.ms)  # fmt: skip
    report.say(f"{len(job.results)} links checked, {job.pages} pages crawled from {start}")
    for result in sorted(broken, key=lambda r: r.url):
        status = result.error or str(result.status)
        pages = sorted(job.seen_on.get(result.url, set()))
        report.say(f"BROKEN {status:<16} {result.url}")
        for page in pages[:5]:
            report.say(f"    on {page}")
        if len(pages) > 5:
            report.say(f"    and {len(pages) - 5} more pages")
    for result in slow[:20]:
        report.say(f"SLOW   {result.ms:>8.0f} ms  {result.url}")
    if job.skipped_robots:
        report.warn(f"{job.skipped_robots} pages were skipped because robots.txt forbids them.")
    report.result.update({
        "checked": len(job.results),
        "pages": job.pages,
        "broken": [{"url": r.url, "status": r.status, "error": r.error,
                    "on": sorted(job.seen_on.get(r.url, set()))} for r in broken],
        "slow": [{"url": r.url, "ms": r.ms} for r in slow],
    })  # fmt: skip
    if broken:
        raise UtilError("BROKEN_LINKS", EXIT_FAILED, f"{len(broken)} broken links.",
                        "The list above names each link and the pages it is on.")  # fmt: skip


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", nargs="?", help="start page (LINKCHECK_URL)")
    parser.add_argument("--depth", type=int, help="link levels to follow (default 2)")
    parser.add_argument("--max-pages", type=int, help="most pages to fetch (default 200)")
    parser.add_argument("--external", action="store_true", help="also check links to other hosts")
    parser.add_argument("--workers", type=int, default=4, help="parallel requests (4, max 16)")
    parser.add_argument("--ignore-robots", action="store_true",
                        help="crawl pages robots.txt forbids (only on your own site)")  # fmt: skip


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Link check: crawl a site and list broken links and slow pages.",
        work,
        argv=argv,
        environ=environ,
        shape="check",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
