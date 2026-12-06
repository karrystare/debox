"""Vietnamese IDs.

Validates and decodes Vietnamese identifiers, given as values or a CSV column. A CCCD (12
digits) gives the province where it was registered, the gender and the birth year; an old
CMND (9 digits) is checked for shape; a tax code (MST, 10 digits or 10-3 for a branch) has its
check digit verified; a phone number is normalised (+84 to 0) and its original carrier named;
a bank number is checked for length and flagged when it is really a card number. With
``--kind auto`` (the default) the kind is guessed from the shape.

Run it with::

    uv run vnid.py 079090001234
    uv run vnid.py 0912345678 0101245486 --kind auto
    uv run vnid.py --file customers.csv --column cccd -o checked.csv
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
import datetime as dt  # noqa: E402
import io  # noqa: E402

KINDS = ("auto", "cccd", "cmnd", "mst", "phone", "bank")
PROVINCES = {
    "001": "Hà Nội", "002": "Hà Giang", "004": "Cao Bằng", "006": "Bắc Kạn", "008": "Tuyên Quang",
    "010": "Lào Cai", "011": "Điện Biên", "012": "Lai Châu", "014": "Sơn La", "015": "Yên Bái",
    "017": "Hòa Bình", "019": "Thái Nguyên", "020": "Lạng Sơn", "022": "Quảng Ninh",
    "024": "Bắc Giang", "025": "Phú Thọ", "026": "Vĩnh Phúc", "027": "Bắc Ninh",
    "030": "Hải Dương", "031": "Hải Phòng", "033": "Hưng Yên", "034": "Thái Bình",
    "035": "Hà Nam", "036": "Nam Định", "037": "Ninh Bình", "038": "Thanh Hóa", "040": "Nghệ An",
    "042": "Hà Tĩnh", "044": "Quảng Bình", "045": "Quảng Trị", "046": "Thừa Thiên Huế",
    "048": "Đà Nẵng", "049": "Quảng Nam", "051": "Quảng Ngãi", "052": "Bình Định",
    "054": "Phú Yên", "056": "Khánh Hòa", "058": "Ninh Thuận", "060": "Bình Thuận",
    "062": "Kon Tum", "064": "Gia Lai", "066": "Đắk Lắk", "067": "Đắk Nông", "068": "Lâm Đồng",
    "070": "Bình Phước", "072": "Tây Ninh", "074": "Bình Dương", "075": "Đồng Nai",
    "077": "Bà Rịa - Vũng Tàu", "079": "TP. Hồ Chí Minh", "080": "Long An", "082": "Tiền Giang",
    "083": "Bến Tre", "084": "Trà Vinh", "086": "Vĩnh Long", "087": "Đồng Tháp",
    "089": "An Giang", "091": "Kiên Giang", "092": "Cần Thơ", "093": "Hậu Giang",
    "094": "Sóc Trăng", "095": "Bạc Liêu", "096": "Cà Mau",
}  # fmt: skip
CENTURIES = {0: 1900, 1: 1900, 2: 2000, 3: 2000, 4: 2100, 5: 2100, 6: 2200, 7: 2200, 8: 1800,
             9: 1800}  # fmt: skip
CARRIERS = {
    "Viettel": ("086", "096", "097", "098", "032", "033", "034", "035", "036", "037", "038", "039"),
    "VinaPhone": ("088", "091", "094", "081", "082", "083", "084", "085"),
    "MobiFone": ("089", "090", "093", "070", "076", "077", "078", "079"),
    "Vietnamobile": ("092", "056", "058"),
    "Gmobile": ("099", "059"),
    "Itelecom": ("087",),
    "Wintel": ("055",),
}  # fmt: skip
MST_WEIGHTS = (31, 29, 23, 19, 17, 13, 7, 5, 3)
EXAMPLES = (
    ("uv run vnid.py 079090001234", "decode a CCCD"),
    ("uv run vnid.py 0912345678 +84 98 765 4321 0101245486", "several values, kinds guessed"),
    ("uv run vnid.py --file customers.csv --column cccd -o checked.csv", "check a CSV column"),
    ("uv run vnid.py --kind mst 0101245486-001", "a branch tax code"),
)
ERRORS = (
    ("BAD_INPUT", 2, "No values, or the file or column cannot be read.",
     "Give values, or --file with --column."),
    ("INVALID", 1, "At least one value is not valid.", "See each value's reason."),
)  # fmt: skip


@dataclass
class Verdict:
    value: str
    kind: str
    valid: bool
    detail: dict[str, Any]
    reason: str = ""


def digits_of(text: str) -> str:
    return re.sub(r"[\s.\-()]", "", text)


def check_cccd(raw: str, digits: str) -> Verdict:
    if not re.fullmatch(r"\d{12}", digits):
        return Verdict(raw, "cccd", False, {}, "a CCCD has 12 digits")
    province = PROVINCES.get(digits[:3])
    code = int(digits[3])
    year = CENTURIES[code] + int(digits[4:6])
    detail = {"province": province, "province_code": digits[:3],
              "gender": "Nam" if code % 2 == 0 else "Nữ", "birth_year": year}  # fmt: skip
    if province is None:
        return Verdict(raw, "cccd", False, detail, f"{digits[:3]} is not a province code")
    if year > dt.date.today().year:
        return Verdict(raw, "cccd", False, detail, f"birth year {year} is in the future")
    return Verdict(raw, "cccd", True, detail)


def check_cmnd(raw: str, digits: str) -> Verdict:
    if re.fullmatch(r"\d{9}", digits):
        return Verdict(raw, "cmnd", True, {"note": "old 9-digit CMND; it holds no birth data"})
    return Verdict(raw, "cmnd", False, {}, "an old CMND has 9 digits")


def mst_check_digit(first9: str) -> int:
    return 10 - sum(int(d) * w for d, w in zip(first9, MST_WEIGHTS, strict=True)) % 11


def check_mst(raw: str, text: str) -> Verdict:
    compact = text.replace(" ", "")
    match = re.fullmatch(r"(\d{10})(?:-?(\d{3}))?", compact)
    if not match:
        return Verdict(raw, "mst", False, {}, "a tax code is 10 digits, or 10-3 for a branch")
    body, branch = match.groups()
    detail = {"branch": branch} if branch else {}
    if branch == "000":
        return Verdict(raw, "mst", False, detail, "branch 000 is not used")
    if mst_check_digit(body[:9]) != int(body[9]):
        return Verdict(raw, "mst", False, detail, "the check digit (10th) does not match")
    return Verdict(raw, "mst", True, detail)


def check_phone(raw: str, digits: str) -> Verdict:
    number = digits.lstrip("+")
    if number.startswith("84") and len(number) in (11, 12):
        number = "0" + number[2:]
    if re.fullmatch(r"02\d{9}", number):
        return Verdict(raw, "phone", True, {"normalised": number, "type": "landline"})
    if not re.fullmatch(r"0[35789]\d{8}", number):
        return Verdict(
            raw,
            "phone",
            False,
            {},
            "a mobile number is 10 digits from 0 (or +84), a landline 11 from 02",
        )
    carrier = next((name for name, prefixes in CARRIERS.items() if number[:3] in prefixes), None)
    if carrier is None:
        return Verdict(raw, "phone", False, {"normalised": number},
                       f"{number[:3]} is not a mobile prefix")  # fmt: skip
    return Verdict(
        raw,
        "phone",
        True,
        {
            "normalised": number,
            "type": "mobile",
            "carrier": carrier,
            "note": "original network; the number may have moved",
        },
    )


def luhn_ok(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char) * (2 if index % 2 else 1)
        total += value - 9 if value > 9 else value
    return total % 10 == 0


def check_bank(raw: str, digits: str) -> Verdict:
    if not digits.isdigit() or not 6 <= len(digits) <= 19:
        return Verdict(raw, "bank", False, {}, "an account number is 6 to 19 digits")
    if len(digits) in (16, 19) and digits[0] in "3456789" and luhn_ok(digits):
        return Verdict(
            raw,
            "bank",
            True,
            {
                "looks_like": "card number (passes Luhn)",
                "note": "a card number, not an account number",
            },
        )
    return Verdict(raw, "bank", True, {"length": len(digits)})


def guess_kind(raw: str, digits: str) -> str:
    if raw.strip().startswith("+") or (len(digits) == 10 and digits[:2] in
                                       ("03", "05", "07", "08", "09")):  # fmt: skip
        return "phone"
    if (len(digits) == 11 and digits[:2] in ("02", "84")) or (len(digits) == 12
                                                              and digits[:3] == "842"):  # fmt: skip
        return "phone"
    if len(digits) in (10, 13) and digits.isdigit():
        return "mst"
    if len(digits) == 12:
        return "cccd"
    if len(digits) == 9:
        return "cmnd"
    return "bank"


def check(raw: str, kind: str) -> Verdict:
    digits = digits_of(raw)
    chosen = guess_kind(raw, digits) if kind == "auto" else kind
    if chosen == "cccd":
        return check_cccd(raw, digits)
    if chosen == "cmnd":
        return check_cmnd(raw, digits)
    if chosen == "mst":
        return check_mst(raw, raw.strip())
    if chosen == "phone":
        verdict = check_phone(raw, digits)
        if kind == "auto" and len(digits) == 10 and check_mst(raw, digits).valid:
            if not verdict.valid:
                return check_mst(raw, digits)
            # 03xxxxxxxx can be a mobile number and a Hồ Chí Minh City tax code; say so.
            verdict.detail["also_valid_mst"] = True
        return verdict
    return check_bank(raw, digits)


def read_column(path: str, column: str) -> tuple[list[str], list[dict[str, str]], list[str]]:
    try:
        text = Path(path).expanduser().read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise bad_input("BAD_INPUT", f"Cannot read {path}: {type(exc).__name__}.") from None
    reader = csv.DictReader(io.StringIO(text, newline=""))
    rows = list(reader)
    fields = list(reader.fieldnames or [])
    match = next((f for f in fields if f.lower() == column.lower()), None)
    if match is None:
        raise bad_input("BAD_INPUT", f"{path} has no column {column!r}.",
                        f"Its columns: {', '.join(fields)}.")  # fmt: skip
    return [row.get(match) or "" for row in rows], rows, fields


def summary(verdict: Verdict) -> str:
    parts = [f"{k}={v}" for k, v in verdict.detail.items() if k != "note"]
    return ", ".join(parts)


def work(ctx: Ctx) -> None:
    args, report = ctx.args, ctx.report
    rows: list[dict[str, str]] = []
    fields: list[str] = []
    if args.file:
        if not args.column:
            raise bad_input("BAD_INPUT", "--file needs --column, the column to check.")
        values, rows, fields = read_column(args.file, args.column)
    else:
        values = [" ".join(args.values)] if args.join else list(args.values)
    if not values:
        raise bad_input("BAD_INPUT", "Give values, or --file with --column.",
                        "e.g. vnid.py 079090001234")  # fmt: skip
    verdicts = [check(v, args.kind) if v.strip() else Verdict(v, "empty", True, {})
                for v in values]  # fmt: skip
    bad = [v for v in verdicts if not v.valid]
    if not args.file or len(values) <= 50:
        for verdict in verdicts:
            if verdict.kind == "empty":
                continue
            mark = "ok " if verdict.valid else "BAD"
            reason = f"  ({verdict.reason})" if verdict.reason else ""
            report.say(f"{mark} {verdict.kind:<5} {verdict.value}  {summary(verdict)}{reason}")
    report.say(f"{len(values) - len(bad)} valid, {len(bad)} not valid")
    report.result.update({"checked": len(values), "invalid": len(bad),
                          "values": [vars(v) for v in verdicts[:1000]]})  # fmt: skip
    if args.output and args.file:
        out = Path(args.output).expanduser()
        if out.exists() and not args.force:
            raise bad_input("BAD_INPUT", f"{out} exists.", "Add --force to overwrite.")
        staged = out.with_name(out.name + ".tmp")
        with staged.open("w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.DictWriter(
                handle,
                fieldnames=[*fields, "vnid_valid", "vnid_kind", "vnid_detail"],
                lineterminator="\n",
            )
            writer.writeheader()
            for row, verdict in zip(rows, verdicts, strict=True):
                writer.writerow({**row, "vnid_valid": "yes" if verdict.valid else "no",
                                 "vnid_kind": verdict.kind,
                                 "vnid_detail": verdict.reason or summary(verdict)})  # fmt: skip
        os.replace(staged, out)
        report.result["written"] = str(out)
    if bad:
        raise UtilError(
            "INVALID",
            EXIT_FAILED,
            f"{len(bad)} of {len(values)} values are not valid.",
            "See each value's reason.",
        )


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("values", nargs="*", help="values to check")
    parser.add_argument("--kind", choices=KINDS, default="auto", help="what the values are")
    parser.add_argument(
        "--join",
        action="store_true",
        help="the values are one value split by spaces (+84 98 765 4321)",
    )
    parser.add_argument("--file", help="CSV file to check")
    parser.add_argument("--column", help="the column of --file to check")
    parser.add_argument("-o", "--output", help="write the CSV with vnid_ columns added")
    parser.add_argument("--force", action="store_true", help="overwrite the output file")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Vietnamese IDs: validate and decode CCCD, CMND, MST, phones and bank numbers.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
