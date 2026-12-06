"""Text clean.

Cleans text pasted from web pages, Excel, PDFs or chat apps. By default it removes control
characters (keeping tabs and line breaks), invisible characters (zero-width spaces, the BOM,
soft hyphens, direction marks), turns non-breaking and other odd spaces into plain spaces,
normalises line endings and Unicode (NFC), trims spaces at both ends of every line and drops
empty lines at the start and end. Each step can be switched off or tuned, and it reports how
many characters of each kind it removed.

More string helpers: squeeze runs of spaces, plain ASCII quotes and dashes, ASCII only
(Vietnamese and other accents folded, "Đường" -> "Duong"), change case (upper, lower, title,
snake, kebab, camel, pascal), make a slug, sort or dedupe lines, and ``--reveal`` to show
hidden characters as ``<U+200B>`` without changing anything.

Run it with::

    uv run textclean.py --file pasted.txt -o clean.txt
    uv run textclean.py "  Hello​  world  " --squeeze
    uv run textclean.py --file names.txt --sort --unique --empty-lines remove
    uv run textclean.py "Đường Hồ Chí Minh" --slug
    uv run textclean.py --file odd.csv --reveal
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
import unicodedata  # noqa: E402

TRIMS = ("both", "start", "end", "none")
EMPTY_LINES = ("keep", "edges", "collapse", "remove")
FORMS = ("nfc", "nfkc", "none")
CASES = ("upper", "lower", "title", "snake", "kebab", "camel", "pascal")
# Spaces that look like a space but are not U+0020.
ODD_SPACES = dict.fromkeys(
    [0x00A0, 0x1680, *range(0x2000, 0x200B), 0x202F, 0x205F, 0x3000, 0x0085], " "
)
PLAIN_PUNCT = str.maketrans({
    "‘": "'", "’": "'", "‚": "'", "‛": "'", "′": "'",
    "“": '"', "”": '"', "„": '"', "‟": '"', "″": '"',
    "«": '"', "»": '"', "‐": "-", "‑": "-", "‒": "-",
    "–": "-", "—": "-", "―": "-", "−": "-", "…": "...",
    "•": "*", "·": "*",
})  # fmt: skip
ASCII_EXTRA = str.maketrans({"đ": "d", "Đ": "D", "ß": "ss", "æ": "ae", "Æ": "AE", "ø": "o",
                             "Ø": "O", "ł": "l", "Ł": "L", "œ": "oe", "Œ": "OE"})  # fmt: skip
EXAMPLES = (
    ("uv run textclean.py --file pasted.txt -o clean.txt", "the default clean, to a file"),
    ('uv run textclean.py "  Hello  world  " --squeeze', "also squeeze inner spaces"),
    ("uv run textclean.py --file names.txt --sort --unique --empty-lines remove",
     "a clean, sorted, unique list"),
    ('uv run textclean.py "Đường Hồ Chí Minh" --slug', "duong-ho-chi-minh"),
    ('uv run textclean.py "Order ID" --case snake', "order_id"),
    ("uv run textclean.py --file odd.csv --reveal", "show hidden characters, change nothing"),
)  # fmt: skip
ERRORS = (
    ("BAD_INPUT", 2, "No text, the file cannot be read, or it is not in the given encoding.",
     "Give text, --file or stdin; use --encoding for non-UTF-8 files."),
    ("BAD_SETTING", 2, "A TEXTCLEAN_ setting has a value it does not know.",
     "See the comments in .env."),
    ("EXISTS", 2, "The output file exists.", "Add --force to overwrite."),
)  # fmt: skip


@dataclass
class Options:
    controls: bool
    invisible: bool
    spaces: bool
    form: str
    trim: str
    empty_lines: str
    squeeze: bool
    plain_punct: bool
    ascii_only: bool
    tabs: int | None
    case: str | None
    slug: bool
    sort: bool
    unique: bool


def options(ctx: Ctx) -> Options:
    args, env = ctx.args, ctx.env
    return Options(
        controls=not args.keep_controls,
        invisible=not args.keep_invisible,
        spaces=not args.keep_spaces,
        form=args.normalize or env.choice("TEXTCLEAN_NORMALIZE", FORMS, "nfc"),
        trim=args.trim or env.choice("TEXTCLEAN_TRIM", TRIMS, "both"),
        empty_lines=args.empty_lines or env.choice("TEXTCLEAN_EMPTY_LINES", EMPTY_LINES, "edges"),
        squeeze=args.squeeze,
        plain_punct=args.plain_punct,
        ascii_only=args.ascii,
        tabs=args.tabs,
        case=args.case,
        slug=args.slug,
        sort=args.sort,
        unique=args.unique,
    )


def char_name(char: str) -> str:
    fallback = "control" if unicodedata.category(char) == "Cc" else "unnamed"
    return f"U+{ord(char):04X} {unicodedata.name(char, fallback)}"


def strip_chars(text: str, opts: Options, removed: dict[str, int]) -> str:
    out = []
    for char in text:
        category = unicodedata.category(char)
        if opts.controls and category == "Cc" and char not in "\t\n":
            removed[char_name(char)] = removed.get(char_name(char), 0) + 1
            continue
        # The zero-width joiner stays: it holds emoji like family and flag sequences together.
        if opts.invisible and category == "Cf" and char != "\u200d":
            removed[char_name(char)] = removed.get(char_name(char), 0) + 1
            continue
        out.append(char)
    return "".join(out)


def to_ascii(text: str) -> str:
    folded = unicodedata.normalize("NFKD", text.translate(ASCII_EXTRA))
    return (
        "".join(c for c in folded if not unicodedata.combining(c))
        .encode("ascii", "ignore")
        .decode("ascii")
    )


def words_of(text: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)  # orderId -> order Id
    return [w for w in re.split(r"[^\w]+|_", spaced) if w]


def change_case(line: str, case: str) -> str:
    if case == "upper":
        return line.upper()
    if case == "lower":
        return line.lower()
    if case == "title":
        return line.title()
    words = words_of(line)
    if case == "snake":
        return "_".join(w.lower() for w in words)
    if case == "kebab":
        return "-".join(w.lower() for w in words)
    head, *rest = words or [""]
    joined = "".join(w[:1].upper() + w[1:].lower() for w in rest)
    first = head[:1].upper() + head[1:].lower() if case == "pascal" else head.lower()
    return first + joined


def slugify(line: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", to_ascii(line).lower()).strip("-")


def trim(line: str, how: str) -> str:
    if how == "both":
        return line.strip(" \t")
    if how == "start":
        return line.lstrip(" \t")
    if how == "end":
        return line.rstrip(" \t")
    return line


def tidy_empty(lines: list[str], how: str) -> list[str]:
    if how == "remove":
        return [line for line in lines if line.strip()]
    if how == "collapse":
        out: list[str] = []
        for line in lines:
            if line.strip() or (out and out[-1].strip()):
                out.append(line)
        lines = out
    if how in ("edges", "collapse"):
        while lines and not lines[0].strip():
            lines = lines[1:]
        while lines and not lines[-1].strip():
            lines = lines[:-1]
    return lines


def clean(text: str, opts: Options) -> tuple[str, dict[str, int]]:
    removed: dict[str, int] = {}
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace(" ", "\n")
    text = text.replace(" ", "\n\n")
    if opts.form != "none":
        text = unicodedata.normalize(opts.form.upper(), text)
    if opts.spaces:
        text = text.translate(ODD_SPACES)
    text = strip_chars(text, opts, removed)
    if opts.plain_punct:
        text = text.translate(PLAIN_PUNCT)
    if opts.ascii_only:
        text = to_ascii(text)
    if opts.tabs is not None:
        text = text.expandtabs(opts.tabs) if opts.tabs else text.replace("\t", " ")
    lines = text.split("\n")
    if opts.squeeze:
        lines = [re.sub(r"[ \t]{2,}", " ", line) for line in lines]
    lines = [trim(line, opts.trim) for line in lines]
    if opts.slug:
        lines = [slugify(line) for line in lines]
    elif opts.case:
        lines = [change_case(line, opts.case) for line in lines]
    lines = tidy_empty(lines, opts.empty_lines)
    if opts.unique:
        lines = list(dict.fromkeys(lines))
    if opts.sort:
        lines = sorted(lines, key=lambda s: (unicodedata.normalize("NFKD", s).casefold(), s))
    return "\n".join(lines), removed


def reveal(text: str) -> str:
    out = []
    for char in text:
        category = unicodedata.category(char)
        if char == "\n":
            out.append("\n")
        elif char == "\t":
            out.append("<TAB>")
        elif category in ("Cc", "Cf", "Co", "Cn", "Zl", "Zp") or (category == "Zs" and char != " "):
            out.append(f"<U+{ord(char):04X}>")
        else:
            out.append(char)
    return "".join(out)


def read_input(args: argparse.Namespace) -> str:
    if args.file:
        try:
            raw = Path(args.file).expanduser().read_bytes()
        except OSError as exc:
            raise bad_input(
                "BAD_INPUT", f"Cannot read {args.file}: {type(exc).__name__}."
            ) from None
    elif args.text is not None:
        return args.text
    elif not sys.stdin.isatty():
        raw = sys.stdin.buffer.read()
    else:
        raise bad_input("BAD_INPUT", "Give text, --file, or pipe something in.")
    try:
        return raw.decode(args.encoding or "utf-8")  # a BOM is kept, then cleaned and counted
    except (UnicodeDecodeError, LookupError) as exc:
        raise bad_input("BAD_INPUT", f"Not readable as {args.encoding or 'UTF-8'}: "
                        f"{type(exc).__name__}.", "Use --encoding, such as cp1252 or cp1258.") \
            from None  # fmt: skip


def write(path: Path, text: str, force: bool) -> None:
    if path.exists() and not force:
        raise bad_input("EXISTS", f"{path} exists.", "Add --force to overwrite.")
    staged = path.with_name(path.name + ".tmp")
    staged.write_text(text, encoding="utf-8", newline="")
    os.replace(staged, path)


def work(ctx: Ctx) -> None:
    args, report = ctx.args, ctx.report
    text = read_input(args)
    if args.reveal:
        shown = reveal(text)
        report.say(shown)
        hidden = sorted({char_name(c) for c in text if reveal(c) not in (c, "\n")})
        report.result.update({"output": shown, "hidden": hidden})
        return
    ends_line = text.endswith(("\n", "\r"))
    body = text[:-2] if text.endswith("\r\n") else text[:-1] if ends_line else text
    cleaned, removed = clean(body, options(ctx))
    if ends_line and cleaned:
        cleaned += "\n"  # a file that ended with a newline still does
    total = sum(removed.values())
    report.result.update({"chars_in": len(text), "chars_out": len(cleaned),
                          "lines_out": cleaned.count("\n") + bool(cleaned and not
                                                                  cleaned.endswith("\n")),
                          "removed": removed})  # fmt: skip
    if args.output:
        write(Path(args.output).expanduser(), cleaned, args.force)
        report.result["written"] = str(args.output)
        report.say(f"wrote {args.output}: {len(text)} -> {len(cleaned)} characters")
    else:
        report.result["output"] = cleaned
        if not report.json_mode:
            sys.stdout.write(cleaned if cleaned.endswith("\n") or not cleaned else cleaned + "\n")
    if total:
        detail = ", ".join(f"{name} x{count}" for name, count in sorted(removed.items()))
        report.warn(f"removed {total} hidden characters: {detail}")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("text", nargs="?", help="the text (or use --file or stdin)")
    parser.add_argument("--file", help="read this file")
    parser.add_argument("--encoding", help="encoding of the input (default UTF-8)")
    parser.add_argument("-o", "--output", help="write the result to this file")
    parser.add_argument("--force", action="store_true", help="overwrite the output file")
    keep = parser.add_argument_group("what the default clean keeps or changes")
    keep.add_argument("--keep-controls", action="store_true", help="keep control characters")
    keep.add_argument("--keep-invisible", action="store_true",
                      help="keep zero-width, BOM, soft hyphen and direction marks")  # fmt: skip
    keep.add_argument("--keep-spaces", action="store_true",
                      help="keep non-breaking and other odd spaces as they are")  # fmt: skip
    keep.add_argument("--normalize", choices=FORMS, help="Unicode form (default nfc)")
    keep.add_argument("--trim", choices=TRIMS, help="trim each line (default both)")
    keep.add_argument("--empty-lines", choices=EMPTY_LINES, help="empty lines (default edges)")
    more = parser.add_argument_group("more string helpers")
    more.add_argument("--squeeze", action="store_true", help="runs of spaces become one")
    more.add_argument("--tabs", type=int, metavar="N", help="tabs to N-column stops (0: one space)")
    more.add_argument("--plain-punct", action="store_true", help="curly quotes and dashes to ASCII")
    more.add_argument("--ascii", action="store_true", help="fold accents, drop other non-ASCII")
    more.add_argument("--case", choices=CASES, help="change the case of each line")
    more.add_argument("--slug", action="store_true", help="each line becomes a URL slug")
    more.add_argument("--sort", action="store_true", help="sort lines (accent and case aware)")
    more.add_argument("--unique", action="store_true", help="drop repeated lines")
    more.add_argument(
        "--reveal", action="store_true", help="show hidden characters, change nothing"
    )


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Text clean: strip hidden characters, trim lines, and other string helpers.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
