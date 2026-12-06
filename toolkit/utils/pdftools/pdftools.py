"""PDF tools.

Everyday PDF jobs without uploading the file anywhere: ``merge`` files, ``split`` one into
parts, ``pages`` to pick or reorder pages, ``rotate`` pages, ``text`` to extract the text,
``tables`` to pull tables into CSV files or an Excel workbook, and ``info`` for page count,
metadata and protection. Protected files open with the password from ``.env``.

Run it with::

    uv run pdftools.py merge a.pdf b.pdf c.pdf -o all.pdf
    uv run pdftools.py split report.pdf --every 1 -o pages/
    uv run pdftools.py pages report.pdf --pages 3,1-2,10- -o picked.pdf
    uv run pdftools.py rotate scan.pdf --angle 90 --pages 2 -o fixed.pdf
    uv run pdftools.py text contract.pdf -o contract.txt
    uv run pdftools.py tables invoice.pdf -o tables.xlsx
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

import csv  # noqa: E402

ACTIONS = ("merge", "split", "pages", "rotate", "text", "tables", "info")
EXAMPLES = (
    ("uv run pdftools.py merge a.pdf b.pdf -o all.pdf", "join files"),
    ("uv run pdftools.py split report.pdf --ranges 1-3,4- -o parts/", "split into two files"),
    ("uv run pdftools.py pages report.pdf --pages 3,1-2 -o picked.pdf", "pick and reorder"),
    ("uv run pdftools.py rotate scan.pdf --angle 90 -o fixed.pdf", "turn every page"),
    ("uv run pdftools.py text contract.pdf", "print the text"),
    ("uv run pdftools.py tables invoice.pdf -o tables.xlsx", "tables to Excel"),
)  # fmt: skip
ERRORS = (
    ("BAD_INPUT", 2, "No action or file, a bad page list or angle, or the output exists.",
     "Pages are like 1-3,5,8- ; --force overwrites."),
    ("BAD_PDF", 2, "The file is not a readable PDF.", "Open it in a viewer to check it."),
    ("PASSWORD", 3, "The PDF is protected and the password is missing or wrong.",
     "Set PDFTOOLS_PASSWORD in .env."),
)  # fmt: skip


def page_list(spec: str, count: int) -> list[int]:
    """1-based spec such as "3,1-2,10-" to 0-based indexes, in the order given."""
    indexes = []
    for part in (p.strip() for p in spec.split(",")):
        match = re.fullmatch(r"(\d+)(?:\s*-\s*(\d*))?", part)
        if not match:
            raise bad_input("BAD_INPUT", f"Page list part {part!r} is not N, A-B or A-.")
        first = int(match[1])
        last = first if match[2] is None else (int(match[2]) if match[2] else count)
        if not 1 <= first <= last <= count:
            raise bad_input("BAD_INPUT", f"Pages {part} are outside 1-{count}.")
        indexes += range(first - 1, last)
    return indexes


def open_pdf(ctx: Ctx, path: Path) -> Any:
    pypdf = need("pypdf")
    if not path.is_file():
        raise bad_input("BAD_INPUT", f"{path} not found.")
    try:
        reader = pypdf.PdfReader(path)
    except (pypdf.errors.PdfReadError, OSError, ValueError):
        raise bad_input("BAD_PDF", f"{path.name} is not a readable PDF.") from None
    if reader.is_encrypted:
        password = ctx.env.secret("PDFTOOLS_PASSWORD") or ""
        try:
            ok = reader.decrypt(password)
        except (pypdf.errors.PdfReadError, NotImplementedError, ValueError):
            ok = 0
        if not ok:
            raise UtilError(
                "PASSWORD",
                EXIT_REFUSED,
                f"{path.name} is protected and the password is missing or wrong.",
                "Set PDFTOOLS_PASSWORD in .env.",
            )
    return reader


def write_pdf(writer: Any, path: Path, force: bool) -> None:
    if path.exists() and not force:
        raise bad_input("BAD_INPUT", f"{path} exists.", "Add --force to overwrite.")
    path.parent.mkdir(parents=True, exist_ok=True)
    staged = path.with_name(path.name + ".tmp")
    with staged.open("wb") as handle:
        writer.write(handle)
    os.replace(staged, path)


def write_text(text: str, path: Path, force: bool) -> None:
    if path.exists() and not force:
        raise bad_input("BAD_INPUT", f"{path} exists.", "Add --force to overwrite.")
    staged = path.with_name(path.name + ".tmp")
    staged.write_text(text, encoding="utf-8")
    os.replace(staged, path)


def one_input(args: argparse.Namespace) -> Path:
    if len(args.inputs) != 1:
        raise bad_input("BAD_INPUT", f"{args.action} takes exactly one PDF.")
    return Path(args.inputs[0]).expanduser()


def need_output(args: argparse.Namespace) -> Path:
    if not args.output:
        raise bad_input("BAD_INPUT", f"{args.action} needs -o.")
    return Path(args.output).expanduser()


def do_merge(ctx: Ctx) -> None:
    args = ctx.args
    paths = [Path(p).expanduser() for p in args.inputs]
    if len(paths) < 2:
        raise bad_input("BAD_INPUT", "merge needs two or more PDFs.")
    out = need_output(args)
    writer = need("pypdf").PdfWriter()
    total = 0
    for path in paths:
        reader = open_pdf(ctx, path)
        for page in reader.pages:
            writer.add_page(page)
        total += len(reader.pages)
        ctx.report.say(f"  {path.name}: {len(reader.pages)} page(s)")
    write_pdf(writer, out, args.force)
    ctx.report.say(f"wrote {out}, {total} page(s)")
    ctx.report.result.update({"output": str(out), "pages": total})


def do_split(ctx: Ctx) -> None:
    args = ctx.args
    path, out = one_input(args), need_output(args)
    reader = open_pdf(ctx, path)
    count = len(reader.pages)
    if args.ranges:
        groups = [page_list(part, count) for part in args.ranges.split(",")]
    else:
        every = args.every or 1
        if every < 1:
            raise bad_input("BAD_INPUT", "--every is 1 or more.")
        groups = [list(range(i, min(i + every, count))) for i in range(0, count, every)]
    if out.exists() and not out.is_dir():
        raise bad_input("BAD_INPUT", f"{out} is a file; split writes into a folder.")
    width = len(str(count))
    targets = []
    for group in groups:
        first, last = group[0] + 1, group[-1] + 1
        label = f"{first:0{width}d}" if first == last else f"{first:0{width}d}-{last:0{width}d}"
        target = out / f"{path.stem}_p{label}.pdf"
        if target.exists() and not args.force:
            raise bad_input("BAD_INPUT", f"{target} exists.", "Add --force to overwrite.")
        targets.append((target, group))
    pypdf = need("pypdf")
    for target, group in targets:
        writer = pypdf.PdfWriter()
        for index in group:
            writer.add_page(reader.pages[index])
        write_pdf(writer, target, True)
        ctx.report.say(f"  {target.name}: {len(group)} page(s)")
    ctx.report.result["files"] = [{"file": str(t), "pages": [i + 1 for i in g]}
                                  for t, g in targets]  # fmt: skip


def do_pages(ctx: Ctx) -> None:
    args = ctx.args
    path, out = one_input(args), need_output(args)
    if not args.pages:
        raise bad_input("BAD_INPUT", "pages needs --pages, such as 3,1-2.")
    reader = open_pdf(ctx, path)
    chosen = page_list(args.pages, len(reader.pages))
    writer = need("pypdf").PdfWriter()
    for index in chosen:
        writer.add_page(reader.pages[index])
    write_pdf(writer, out, args.force)
    ctx.report.say(f"wrote {out}, {len(chosen)} page(s)")
    ctx.report.result.update({"output": str(out), "pages": [i + 1 for i in chosen]})


def do_rotate(ctx: Ctx) -> None:
    args = ctx.args
    path, out = one_input(args), need_output(args)
    if args.angle not in (90, 180, 270, -90):
        raise bad_input("BAD_INPUT", "--angle is 90, 180, 270 or -90 (clockwise).")
    reader = open_pdf(ctx, path)
    chosen = set(page_list(args.pages, len(reader.pages)) if args.pages else
                 range(len(reader.pages)))  # fmt: skip
    writer = need("pypdf").PdfWriter()
    for index, page in enumerate(reader.pages):
        added = writer.add_page(page)
        if index in chosen:
            added.rotate(args.angle % 360)
    write_pdf(writer, out, args.force)
    ctx.report.say(f"wrote {out}, {len(chosen)} page(s) turned {args.angle} degrees")
    ctx.report.result.update({"output": str(out), "rotated": sorted(i + 1 for i in chosen)})


def do_text(ctx: Ctx) -> None:
    args, report = ctx.args, ctx.report
    path = one_input(args)
    reader = open_pdf(ctx, path)
    chosen = page_list(args.pages, len(reader.pages)) if args.pages else range(len(reader.pages))
    parts, empty = [], 0
    for index in chosen:
        text = (reader.pages[index].extract_text() or "").strip()
        empty += not text
        parts.append(text)
    joined = "\n\f\n".join(parts) + "\n"
    if empty == len(parts):
        report.warn("No text found; the PDF is probably scanned images, which need OCR.")
    elif empty:
        report.warn(f"{empty} page(s) have no text (scanned images?).")
    report.result.update({"pages": len(parts), "empty_pages": empty, "characters": len(joined)})
    if args.output:
        out = Path(args.output).expanduser()
        write_text(joined, out, args.force)
        report.say(f"wrote {out}, {len(parts)} page(s)")
        report.result["output"] = str(out)
    else:
        report.result["text"] = joined
        report.say(joined.rstrip("\n"))


def do_tables(ctx: Ctx) -> None:
    args, report = ctx.args, ctx.report
    path, out = one_input(args), need_output(args)
    open_pdf(ctx, path)  # checks it opens and the password, before pdfplumber
    plumber = need("pdfplumber")
    password = ctx.env.secret("PDFTOOLS_PASSWORD") or None
    tables = []
    with plumber.open(path, password=password) as pdf:
        count = len(pdf.pages)
        chosen = page_list(args.pages, count) if args.pages else range(count)
        for index in chosen:
            for number, rows in enumerate(pdf.pages[index].extract_tables(), start=1):
                clean = [["" if c is None else str(c) for c in row] for row in rows if row]
                if clean:
                    tables.append((f"p{index + 1}_t{number}", clean))
    if not tables:
        report.warn("No tables found. Tables drawn without lines are often missed.")
    if out.suffix.lower() == ".xlsx":
        if out.exists() and not args.force:
            raise bad_input("BAD_INPUT", f"{out} exists.", "Add --force to overwrite.")
        book = need("openpyxl").Workbook(write_only=True)
        for name, rows in tables or [("none", [["No tables found"]])]:
            page = book.create_sheet(name)
            for row in rows:
                page.append(row)
        staged = out.with_name(out.name + ".tmp.xlsx")
        book.save(staged)
        os.replace(staged, out)
    else:
        if out.exists() and not out.is_dir():
            raise bad_input("BAD_INPUT", f"{out} is a file; use .xlsx or a folder for CSV files.")
        out.mkdir(parents=True, exist_ok=True)
        for name, rows in tables:
            target = out / f"{path.stem}_{name}.csv"
            if target.exists() and not args.force:
                raise bad_input("BAD_INPUT", f"{target} exists.", "Add --force to overwrite.")
            staged = target.with_name(target.name + ".tmp")
            with staged.open("w", encoding="utf-8-sig", newline="") as handle:
                csv.writer(handle).writerows(rows)
            os.replace(staged, target)
    for name, rows in tables:
        report.say(f"  {name}: {len(rows)} row(s) x {max(len(r) for r in rows)} column(s)")
    report.say(f"wrote {out}")
    report.result.update({"output": str(out), "tables": [{"name": n, "rows": len(r)}
                                                         for n, r in tables]})  # fmt: skip


def do_info(ctx: Ctx) -> None:
    args, report = ctx.args, ctx.report
    path = one_input(args)
    reader = open_pdf(ctx, path)
    meta = {k.lstrip("/"): str(v) for k, v in (reader.metadata or {}).items()}
    first = reader.pages[0].mediabox if reader.pages else None
    info = {
        "file": str(path),
        "bytes": path.stat().st_size,
        "pages": len(reader.pages),
        "encrypted": reader.is_encrypted,
        "metadata": meta,
        "page_size_pt": [round(float(first.width)), round(float(first.height))] if first else None,
    }
    report.result.update(info)
    report.say(f"{path.name}: {info['pages']} page(s), {info['bytes']} bytes, "
               f"{'protected' if info['encrypted'] else 'not protected'}")  # fmt: skip
    if info["page_size_pt"]:
        report.say(f"  first page {info['page_size_pt'][0]} x {info['page_size_pt'][1]} pt")
    for key, value in meta.items():
        report.say(f"  {key}: {value}")


def work(ctx: Ctx) -> None:
    action = ctx.args.action
    if action not in ACTIONS:
        raise bad_input("BAD_INPUT", "Say what to do first: " + ", ".join(ACTIONS) + ".",
                        "e.g. pdftools.py merge a.pdf b.pdf -o all.pdf")  # fmt: skip
    if not ctx.args.inputs:
        raise bad_input("BAD_INPUT", "Give the PDF file(s).")
    handlers = {"merge": do_merge, "split": do_split, "pages": do_pages, "rotate": do_rotate,
                "text": do_text, "tables": do_tables, "info": do_info}  # fmt: skip
    handlers[action](ctx)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("action", nargs="?", help=" | ".join(ACTIONS))
    parser.add_argument("inputs", nargs="*", help="PDF file(s)")
    parser.add_argument("-o", "--output", help="output PDF, text file, folder or .xlsx")
    parser.add_argument("--pages", help="pages such as 1-3,5,8- (1 is the first page)")
    parser.add_argument("--every", type=int, help="split: pages per part (default 1)")
    parser.add_argument("--ranges", help="split: one part per range, such as 1-3,4-")
    parser.add_argument("--angle", type=int, default=90, help="rotate: 90, 180, 270 or -90")
    parser.add_argument("--force", action="store_true", help="overwrite outputs")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "PDF tools: merge, split, pick, rotate, and extract text or tables.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
