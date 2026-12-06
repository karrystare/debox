"""Vietnamese text.

Turns Vietnamese text typed in the old TCVN3 (ABC, .VnTime fonts) or VNI (VNI-Times fonts)
encodings into Unicode, so names like "ViÖt Nam" or "Vieät Nam" from old Excel files, Word
documents and databases read "Việt Nam" again. It guesses the source encoding (or you name it),
leaves text that is already Unicode alone, normalises the result to NFC (or NFD), and can strip
the diacritics to make search keys ("Đường" -> "Duong"). Works on text on the command line or a
whole file; nothing leaves this machine.

Run it with::

    uv run vntext.py "Vieät Nam"
    uv run vntext.py --file old.csv --out new.csv
    uv run vntext.py "Đường Hồ Chí Minh" --strip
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

# Tables from UniKey's VnConv (ukengine/data.cpp). Legacy text is handled as Windows-1252
# characters: that is how it looks both in a raw file and after Excel or a database read it.
# TCVN3 has one code per toned letter for both cases (the font decided), so those come out lower.
TCVN3_FROM = "¡¢£¤¥¦§¨©ª«¬\xad®µ¶·¸¹»¼½¾ÆÇÈÉÊËÌÎÏÐÑÒÓÔÕÖ×ØÜÝÞßáâãäåæçèéêëìíîïñòóôõö÷øùúûüýþ"
TCVN3_TO = "ĂÂÊÔƠƯĐăâêôơưđàảãáạằẳẵắặầẩẫấậèẻẽéẹềểễếệìỉĩíịòỏõóọồổỗốộờởỡớợùủũúụừửữứựỳỷỹýỵ"
SOURCES = ("auto", "tcvn3", "vni", "unicode")
FORMS = ("nfc", "nfd")
# Letters only Vietnamese uses (beyond Latin-1): proof that text is already Unicode.
VIETNAMESE_ONLY = set(TCVN3_TO) - set(bytes(range(256)).decode("latin-1"))
VNI: dict[str, str] = {
    "AÀ": "Ầ",
    "AÁ": "Ấ",
    "AÂ": "Â",
    "AÃ": "Ẫ",
    "AÄ": "Ậ",
    "AÅ": "Ẩ",
    "AÈ": "Ằ",
    "AÉ": "Ắ",
    "AÊ": "Ă",
    "AË": "Ặ",
    "AÏ": "Ạ",
    "AÕ": "Ã",
    "AØ": "À",
    "AÙ": "Á",
    "AÚ": "Ẳ",
    "AÛ": "Ả",
    "AÜ": "Ẵ",
    "EÀ": "Ề",
    "EÁ": "Ế",
    "EÂ": "Ê",
    "EÃ": "Ễ",
    "EÄ": "Ệ",
    "EÅ": "Ể",
    "EÏ": "Ẹ",
    "EÕ": "Ẽ",
    "EØ": "È",
    "EÙ": "É",
    "EÛ": "Ẻ",
    "OÀ": "Ồ",
    "OÁ": "Ố",
    "OÂ": "Ô",
    "OÃ": "Ỗ",
    "OÄ": "Ộ",
    "OÅ": "Ổ",
    "OÏ": "Ọ",
    "OÕ": "Õ",
    "OØ": "Ò",
    "OÙ": "Ó",
    "OÛ": "Ỏ",
    "UÏ": "Ụ",
    "UÕ": "Ũ",
    "UØ": "Ù",
    "UÙ": "Ú",
    "UÛ": "Ủ",
    "YÕ": "Ỹ",
    "YØ": "Ỳ",
    "YÙ": "Ý",
    "YÛ": "Ỷ",
    "aà": "ầ",
    "aá": "ấ",
    "aâ": "â",
    "aã": "ẫ",
    "aä": "ậ",
    "aå": "ẩ",
    "aè": "ằ",
    "aé": "ắ",
    "aê": "ă",
    "aë": "ặ",
    "aï": "ạ",
    "aõ": "ã",
    "aø": "à",
    "aù": "á",
    "aú": "ẳ",
    "aû": "ả",
    "aü": "ẵ",
    "eà": "ề",
    "eá": "ế",
    "eâ": "ê",
    "eã": "ễ",
    "eä": "ệ",
    "eå": "ể",
    "eï": "ẹ",
    "eõ": "ẽ",
    "eø": "è",
    "eù": "é",
    "eû": "ẻ",
    "oà": "ồ",
    "oá": "ố",
    "oâ": "ô",
    "oã": "ỗ",
    "oä": "ộ",
    "oå": "ổ",
    "oï": "ọ",
    "oõ": "õ",
    "oø": "ò",
    "où": "ó",
    "oû": "ỏ",
    "uï": "ụ",
    "uõ": "ũ",
    "uø": "ù",
    "uù": "ú",
    "uû": "ủ",
    "yõ": "ỹ",
    "yø": "ỳ",
    "yù": "ý",
    "yû": "ỷ",
    "Æ": "Ỉ",
    "Î": "Ỵ",
    "Ñ": "Đ",
    "Ò": "Ị",
    "Ó": "Ĩ",
    "Ô": "Ơ",
    "ÔÏ": "Ợ",
    "ÔÕ": "Ỡ",
    "ÔØ": "Ờ",
    "ÔÙ": "Ớ",
    "ÔÛ": "Ở",
    "Ö": "Ư",
    "ÖÏ": "Ự",
    "ÖÕ": "Ữ",
    "ÖØ": "Ừ",
    "ÖÙ": "Ứ",
    "ÖÛ": "Ử",
    "æ": "ỉ",
    "î": "ỵ",
    "ñ": "đ",
    "ò": "ị",
    "ó": "ĩ",
    "ô": "ơ",
    "ôï": "ợ",
    "ôõ": "ỡ",
    "ôø": "ờ",
    "ôù": "ớ",
    "ôû": "ở",
    "ö": "ư",
    "öï": "ự",
    "öõ": "ữ",
    "öø": "ừ",
    "öù": "ứ",
    "öû": "ử",
}

TCVN3 = dict(zip(TCVN3_FROM, TCVN3_TO, strict=True))
VNI_LONGEST = 2

EXAMPLES = (
    ('uv run vntext.py "Vieät Nam"', "VNI -> Việt Nam"),
    ("uv run vntext.py --file old.csv --out new.csv", "a whole file, encoding detected"),
    ("uv run vntext.py --file doc.txt --from tcvn3", "name the source encoding"),
    ('uv run vntext.py "Đường Hồ Chí Minh" --strip', "search key: Duong Ho Chi Minh"),
)

ERRORS = (
    ("MISSING_INPUT", 2, "No text and no file given.", 'uv run vntext.py "text" or --file f'),
    ("FILE_NOT_FOUND", 2, "The file does not exist.", "Check the path."),
    ("BAD_SETTING", 2, "--from or --form has an unknown value.", "See --help."),
    ("EXISTS", 2, "The output file already exists.", "Add --force to replace it."),
)


def from_tcvn3(text: str) -> str:
    return "".join(TCVN3.get(ch, ch) for ch in text)


def from_vni(text: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(text):
        pair = text[i : i + 2]
        if len(pair) == 2 and pair in VNI:
            out.append(VNI[pair])
            i += 2
            continue
        out.append(VNI.get(text[i], text[i]))
        i += 1
    return "".join(out)


def convert(text: str, source: str) -> str:
    if source == "tcvn3":
        return from_tcvn3(text)
    if source == "vni":
        return from_vni(text)
    return text


def detect(text: str) -> str:
    """The legacy encoding that turns the most characters into Vietnamese letters."""
    if any(ch in VIETNAMESE_ONLY for ch in text):
        return "unicode"
    scores = {}
    for source in ("tcvn3", "vni"):
        result = convert(text, source)
        # A VNI letter is two characters, so it also shortens the text: that breaks ties.
        scores[source] = sum(ch in VIETNAMESE_ONLY for ch in result) + len(text) - len(result)
    best = max(scores, key=lambda s: scores[s])
    return best if scores[best] else "unicode"


def strip_marks(text: str) -> str:
    """Search keys: no tones or vowel marks, đ -> d."""
    plain = unicodedata.normalize("NFD", text.replace("đ", "d").replace("Đ", "D"))
    return unicodedata.normalize("NFC", "".join(c for c in plain if not unicodedata.combining(c)))


def read_file(path: Path) -> str:
    if not path.is_file():
        raise bad_input("FILE_NOT_FOUND", f"{path} does not exist.")
    raw = path.read_bytes()
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")  # a raw TCVN3 or VNI file


def write_atomic(target: Path, text: str) -> None:
    staging = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    try:
        with staging.open("w", encoding="utf-8", newline="") as handle:
            handle.write(text)
        os.replace(staging, target)
    except BaseException:
        with contextlib.suppress(OSError):
            staging.unlink()
        raise


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    source = (args.source or env.text("VNTEXT_FROM", "auto")).lower()
    form = (args.form or env.text("VNTEXT_FORM", "nfc")).lower()
    if source not in SOURCES:
        raise bad_input("BAD_SETTING", f"--from must be one of: {', '.join(SOURCES)}.")
    if form not in FORMS:
        raise bad_input("BAD_SETTING", f"--form must be one of: {', '.join(FORMS)}.")
    file_name = args.file or env.text("VNTEXT_FILE")
    if args.text:
        text = " ".join(args.text)
    elif file_name:
        text = read_file(Path(file_name).expanduser())
    else:
        raise bad_input("MISSING_INPUT", "Give text or a file.", 'uv run vntext.py "text"')
    found = detect(text) if source == "auto" else source
    result = convert(text, found)
    result = strip_marks(result) if args.strip else unicodedata.normalize(form.upper(), result)
    changed = sum(a != b for a, b in zip(text, result, strict=False)) + abs(len(text) - len(result))
    report.result.update({"from": found, "form": form, "strip": args.strip, "changed": changed})
    if args.out:
        target = Path(args.out).expanduser()
        if target.exists() and not args.force:
            raise bad_input("EXISTS", f"{target} already exists.", "Add --force to replace it.")
        write_atomic(target, result)
        report.result["out"] = str(target)
        report.say(f"{found} -> unicode {form}: wrote {target}")
    else:
        report.result["text"] = result
        if not report.json_mode and not report.quiet:
            sys.stdout.write(result if result.endswith("\n") else result + "\n")
    if found == "unicode" and source == "auto":
        report.warn("The text already looks like Unicode; only normalised.")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("text", nargs="*", help="text to convert (or use --file)")
    parser.add_argument("--file", help="a file to convert (VNTEXT_FILE)")
    parser.add_argument("--out", help="write the result here (UTF-8) instead of printing it")
    parser.add_argument("--from", dest="source", help="auto, tcvn3, vni or unicode (VNTEXT_FROM)")
    parser.add_argument("--form", help="nfc (default) or nfd (VNTEXT_FORM)")
    parser.add_argument("--strip", action="store_true", help="remove diacritics (search keys)")
    parser.add_argument("--force", action="store_true", help="replace an existing --out file")


def check_offline(report: Report) -> None:
    assert convert("Vieät Nam", "vni") == "Việt Nam" and convert("ViÖt", "tcvn3") == "Việt"
    report.say("tables: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Vietnamese text: TCVN3 and VNI to Unicode, NFC/NFD, search keys.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
