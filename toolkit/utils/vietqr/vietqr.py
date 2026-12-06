"""VietQR.

Makes a VietQR payment code, the NAPAS 247 QR that every Vietnamese banking app scans: bank,
account, an optional fixed amount and a transfer message. It prints the payload text (what the
QR holds) and can write a PNG or SVG or draw the code in the terminal. ``--decode`` reads an
existing payload and checks its checksum, to see where a QR really sends money. Nothing is
sent anywhere.

Run it with::

    uv run vietqr.py --bank VCB --account 0011001234567 --amount 150000 --message "HD 1023"
    uv run vietqr.py --bank TCB --account 19031234567890 --png pay.png
    uv run vietqr.py --decode "00020101021238570010A000000727..."
    uv run vietqr.py --banks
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

# Short name -> (BIN, full name). BINs are NAPAS bank identification numbers.
BANKS = {
    "VCB": ("970436", "Vietcombank"),
    "CTG": ("970415", "VietinBank"),
    "BIDV": ("970418", "BIDV"),
    "AGRIBANK": ("970405", "Agribank"),
    "TCB": ("970407", "Techcombank"),
    "MB": ("970422", "MB"),
    "ACB": ("970416", "ACB"),
    "VPB": ("970432", "VPBank"),
    "TPB": ("970423", "TPBank"),
    "STB": ("970403", "Sacombank"),
    "HDB": ("970437", "HDBank"),
    "VIB": ("970441", "VIB"),
    "SHB": ("970443", "SHB"),
    "EIB": ("970431", "Eximbank"),
    "MSB": ("970426", "MSB"),
    "OCB": ("970448", "OCB"),
    "SEAB": ("970440", "SeABank"),
    "LPB": ("970449", "LPBank"),
    "NAB": ("970428", "Nam A Bank"),
    "BAB": ("970409", "Bac A Bank"),
    "KLB": ("970452", "Kienlongbank"),
    "ABB": ("970425", "ABBANK"),
    "PVCB": ("970412", "PVcomBank"),
    "BVB": ("970438", "BaoViet Bank"),
    "SGICB": ("970400", "Saigonbank"),
    "VAB": ("970427", "VietABank"),
    "NCB": ("970419", "NCB"),
    "VCCB": ("970454", "Viet Capital Bank"),
    "SHBVN": ("970424", "Shinhan Bank"),
    "WOORI": ("970457", "Woori Bank"),
    "UOB": ("970458", "UOB"),
    "PBVN": ("970439", "Public Bank"),
    "VBB": ("970433", "VietBank"),
    "PGB": ("970430", "PGBank"),
    "GPB": ("970408", "GPBank"),
    "CAKE": ("546034", "CAKE"),
    "TIMO": ("963388", "Timo"),
}
GUID = "A000000727"
SERVICES = {"account": "QRIBFTTA", "card": "QRIBFTTC"}
EXAMPLES = (
    ('uv run vietqr.py --bank VCB --account 0011001234567 --amount 150000 --message "HD 1023"',
     "payload text for a fixed amount"),
    ("uv run vietqr.py --bank TCB --account 19031234567890 --png pay.png", "a PNG, any amount"),
    ("uv run vietqr.py --decode 00020101021238...", "read and check a payload"),
    ("uv run vietqr.py --banks", "list the bank short names"),
)  # fmt: skip
ERRORS = (
    ("BAD_INPUT", 2, "Unknown bank, bad account, amount or message, or the output exists.",
     "Use --banks for names; amounts are whole đồng; messages up to 50 plain characters."),
    ("BAD_PAYLOAD", 1, "The payload to decode is malformed or its checksum is wrong.",
     "Copy the whole text the QR holds."),
)  # fmt: skip


def crc16(data: str) -> str:
    """CRC-16/CCITT-FALSE, as EMVCo requires."""
    crc = 0xFFFF
    for byte in data.encode("utf-8"):
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) if crc & 0x8000 else crc << 1
            crc &= 0xFFFF
    return f"{crc:04X}"


def tlv(tag: str, value: str) -> str:
    if len(value) > 99:
        raise bad_input("BAD_INPUT", f"Field {tag} is longer than 99 characters.")
    return f"{tag}{len(value):02d}{value}"


def bank_bin(text: str) -> tuple[str, str]:
    key = text.strip().upper()
    if key in BANKS:
        return BANKS[key]
    for bin_code, name in BANKS.values():
        if key == bin_code or key == name.upper():
            return bin_code, name
    if re.fullmatch(r"\d{6}", key):
        return key, "BIN " + key
    raise bad_input("BAD_INPUT", f"Unknown bank {text!r}.", "Run --banks, or give the 6-digit BIN.")


def plain_message(text: str) -> str:
    """Banks show only unaccented ASCII reliably, so the message is folded and checked."""
    folded = text.replace("đ", "d").replace("Đ", "D")
    folded = "".join(c for c in unicodedata.normalize("NFKD", folded)
                     if not unicodedata.combining(c))  # fmt: skip
    if not re.fullmatch(r"[A-Za-z0-9 .,\-_/]*", folded) or len(folded) > 50:
        raise bad_input("BAD_INPUT", "The message must be up to 50 letters, digits, spaces or "
                        ".,-_/ characters.", "Accents are dropped for you.")  # fmt: skip
    return folded


def build(bin_code: str, account: str, amount: int | None, message: str, service: str) -> str:
    beneficiary = tlv("00", bin_code) + tlv("01", account)
    merchant = tlv("00", GUID) + tlv("01", beneficiary) + tlv("02", SERVICES[service])
    payload = tlv("00", "01") + tlv("01", "12" if amount else "11") + tlv("38", merchant)
    payload += tlv("53", "704")
    if amount:
        payload += tlv("54", str(amount))
    payload += tlv("58", "VN")
    if message:
        payload += tlv("62", tlv("08", message))
    payload += "6304"
    return payload + crc16(payload)


def parse_tlv(text: str) -> dict[str, str]:
    fields, index = {}, 0
    while index < len(text):
        tag, size = text[index : index + 2], text[index + 2 : index + 4]
        if len(tag) < 2 or not size.isdigit() or index + 4 + int(size) > len(text):
            raise UtilError("BAD_PAYLOAD", EXIT_FAILED, f"Malformed field at position {index}.",
                            "Copy the whole text the QR holds.")  # fmt: skip
        fields[tag] = text[index + 4 : index + 4 + int(size)]
        index += 4 + int(size)
    return fields


def decode(payload: str) -> dict[str, Any]:
    text = payload.strip()
    if len(text) < 8 or text[-8:-4] != "6304":
        raise UtilError("BAD_PAYLOAD", EXIT_FAILED, "The payload does not end with a checksum.",
                        "Copy the whole text the QR holds.")  # fmt: skip
    if crc16(text[:-4]) != text[-4:].upper():
        raise UtilError("BAD_PAYLOAD", EXIT_FAILED, "The checksum does not match: the text was "
                        "changed or cut.", "Copy the whole text the QR holds.")  # fmt: skip
    fields = parse_tlv(text)
    merchant = parse_tlv(fields.get("38", ""))
    beneficiary = parse_tlv(merchant.get("01", ""))
    extra = parse_tlv(fields.get("62", "")) if "62" in fields else {}
    bin_code = beneficiary.get("00", "")
    name = next((n for b, n in BANKS.values() if b == bin_code), "unknown bank")
    return {
        "vietqr": merchant.get("00") == GUID,
        "dynamic": fields.get("01") == "12",
        "bank_bin": bin_code, "bank": name, "account": beneficiary.get("01", ""),
        "service": {v: k for k, v in SERVICES.items()}.get(merchant.get("02", ""), "other"),
        "amount": int(fields["54"]) if fields.get("54", "").isdigit() else fields.get("54"),
        "currency": "VND" if fields.get("53") == "704" else fields.get("53"),
        "message": extra.get("08", ""),
    }  # fmt: skip


def write_image(path: Path, payload: str, force: bool, scale: int) -> None:
    if path.exists() and not force:
        raise bad_input("BAD_INPUT", f"{path} exists.", "Add --force to overwrite.")
    segno = need("segno")
    kind = path.suffix.lower().lstrip(".")
    if kind not in ("png", "svg"):
        raise bad_input("BAD_INPUT", "Images are .png or .svg.")
    staged = path.with_name(path.name + ".tmp")
    segno.make(payload, error="m").save(str(staged), kind=kind, scale=scale, border=4)
    os.replace(staged, path)


def work(ctx: Ctx) -> None:
    args, env, report = ctx.args, ctx.env, ctx.report
    if args.banks:
        for short, (bin_code, name) in BANKS.items():
            report.say(f"  {short:<9} {bin_code}  {name}")
        report.result["banks"] = {k: {"bin": b, "name": n} for k, (b, n) in BANKS.items()}
        return
    if args.decode:
        info = decode(args.decode)
        for key, value in info.items():
            report.say(f"  {key:<9} {value}")
        report.result.update(info)
        return
    bank = args.bank or env.text("VIETQR_BANK")
    account = (args.account or env.text("VIETQR_ACCOUNT")).replace(" ", "")
    if not bank or not account:
        raise bad_input("BAD_INPUT", "Give --bank and --account (or VIETQR_BANK, VIETQR_ACCOUNT).",
                        "e.g. --bank VCB --account 0011001234567")  # fmt: skip
    if not re.fullmatch(r"[0-9A-Za-z]{4,19}", account):
        raise bad_input("BAD_INPUT", "The account must be 4 to 19 letters or digits.")
    amount = None
    if args.amount is not None:
        raw = args.amount.replace(".", "").replace(",", "").replace(" ", "")
        if not raw.isdigit() or not 1 <= int(raw) <= 9_999_999_999_999:
            raise bad_input("BAD_INPUT", "The amount is whole đồng, such as 150000 or 150.000.")
        amount = int(raw)
    bin_code, name = bank_bin(bank)
    message = plain_message(args.message or "")
    payload = build(bin_code, account, amount, message, "card" if args.card else "account")
    report.result.update({"payload": payload, "bank": name, "bank_bin": bin_code,
                          "account": account, "amount": amount, "message": message})  # fmt: skip
    report.say(payload)
    report.say(f"  {name} {account}" + (f", {amount:,} đ" if amount else ", any amount") +
               (f', "{message}"' if message else ""))  # fmt: skip
    for option in ("png", "svg"):
        target = getattr(args, option)
        if target:
            write_image(Path(target).expanduser(), payload, args.force, args.scale)
            report.say(f"wrote {target}")
            report.result[option] = str(target)
    if args.show and not report.json_mode:
        need("segno").make(payload, error="m").terminal(compact=True)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--bank", help="bank short name (see --banks) or 6-digit BIN")
    parser.add_argument("--account", help="account number (or card number with --card)")
    parser.add_argument("--amount", help="amount in đồng; leave out to let the payer type it")
    parser.add_argument("--message", help="transfer message, up to 50 characters")
    parser.add_argument("--card", action="store_true", help="the number is a card, not an account")
    parser.add_argument("--png", help="write a PNG image")
    parser.add_argument("--svg", help="write an SVG image")
    parser.add_argument("--scale", type=int, default=8, help="pixels per module (default 8)")
    parser.add_argument("--show", action="store_true", help="draw the code in the terminal")
    parser.add_argument("--force", action="store_true", help="overwrite image files")
    parser.add_argument("--decode", metavar="PAYLOAD", help="read and check a VietQR payload")
    parser.add_argument("--banks", action="store_true", help="list bank short names and BINs")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "VietQR: make and read NAPAS 247 payment QR codes.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
