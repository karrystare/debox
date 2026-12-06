"""Data diff.

Compares two data files row by row, matched on a key, and says which rows were added, which
were removed and which changed, naming the changed columns with the old and new values. Use it
to check a migration, a re-run of a pipeline, or "what changed between yesterday's and today's
export". Reads CSV (every value as text, so 007 stays 007), Parquet and JSON, in any mix, and
works on files larger than memory. Runs locally on DuckDB; nothing is sent anywhere.

Run it with::

    uv run diffdata.py old.csv new.csv --key order_id
    uv run diffdata.py before.parquet after.csv --key order_id,line_no --out diff/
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

PARQUET_SUFFIXES = (".parquet", ".pq")
JSON_SUFFIXES = (".json", ".jsonl", ".ndjson")
OUT_FILES = ("added.csv", "removed.csv", "changed.csv")

EXAMPLES = (
    ("uv run diffdata.py old.csv new.csv --key order_id", "counts and the first changed rows"),
    ("uv run diffdata.py a.parquet b.csv --key order_id,line_no", "composite key, mixed formats"),
    ("uv run diffdata.py a.csv b.csv --key id --ignore loaded_at --numeric", "1.50 equals 1.5"),
    ("uv run diffdata.py a.csv b.csv --key id --out diff/", "added, removed and changed as CSV"),
)

ERRORS = (
    ("MISSING_INPUT", 2, "Two files are needed.", "uv run diffdata.py <left> <right> --key <col>"),
    ("MISSING_KEY", 2, "No key column given.", "Add --key col (or DIFFDATA_KEY)."),
    ("FILE_NOT_FOUND", 2, "A file does not exist.", "Check the paths."),
    ("NO_KEY", 2, "A key column is missing from a file.", "The message lists the columns."),
    (
        "DUPLICATE_KEYS",
        2,
        "The key does not identify one row: some values repeat.",
        "Add more key columns, e.g. --key order_id,line_no.",
    ),
    ("UNREADABLE", 2, "A file could not be parsed.", "Check its format and extension."),
    ("EXISTS", 2, "An output file already exists.", "Add --force, or pick another --out folder."),
    ("DIFFERENT", 1, "The files differ.", "See the counts; --out writes the rows."),
)


def _q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _lit(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def reader(path: Path) -> str:
    name = path.name.lower().removesuffix(".gz")
    if name.endswith(PARQUET_SUFFIXES):
        return f"read_parquet({_lit(str(path))})"
    if name.endswith(JSON_SUFFIXES):
        return f"read_json_auto({_lit(str(path))})"
    return f"read_csv({_lit(str(path))}, all_varchar = true, null_padding = true)"


def query(con: Any, sql: str) -> list[tuple]:
    """Run on its own cursor and read every row (DuckDB 2 refuses unfinished results)."""
    cursor = con.cursor()
    try:
        return cursor.execute(sql).fetchall()
    finally:
        cursor.close()


def load(con: Any, view: str, path: Path) -> list[str]:
    """A view of the file with every column as text; returns its column names."""
    try:
        columns = [row[0] for row in query(con, f"describe select * from {reader(path)}")]
        cast = ", ".join(f"cast({_q(c)} as varchar) as {_q(c)}" for c in columns)
        query(con, f"create view {view} as select {cast}, true as __in from {reader(path)}")
    except Exception as exc:  # noqa: BLE001 - DuckDB errors become one clear message
        first = (str(exc).splitlines() or [type(exc).__name__])[0]
        raise bad_input("UNREADABLE", f"Could not read {path.name}: {first[:300]}") from None
    return columns


def differs(a: str, b: str, numeric: bool) -> str:
    text = f"({a} is distinct from {b})"
    if not numeric:
        return text
    da, db = f"try_cast({a} as double)", f"try_cast({b} as double)"
    return f"(case when {da} is not null and {db} is not null then {da} <> {db} else {text} end)"


def check_keys(con: Any, keys: list[str], left: list[str], right: list[str]) -> None:
    for side, columns in (("left", left), ("right", right)):
        missing = [k for k in keys if k not in columns]
        if missing:
            raise bad_input(
                "NO_KEY",
                f"The {side} file has no column {', '.join(missing)}; "
                f"it has: {', '.join(columns)}.",
            )
    group = ", ".join(_q(k) for k in keys)
    for view in ("l", "r"):
        (dups,) = query(
            con, f"select count(*) from (select 1 from {view} group by {group} having count(*) > 1)"
        )[0]
        if dups:
            side = "left" if view == "l" else "right"
            raise bad_input(
                "DUPLICATE_KEYS",
                f"In the {side} file {dups:,} key values repeat, so rows cannot be matched.",
                "Add more key columns, e.g. --key order_id,line_no.",
            )


def write_outputs(
    con: Any, out: Path, keys: list[str], compared: list[str], numeric: bool, force: bool
) -> list[str]:
    targets = [out / name for name in OUT_FILES]
    for target in targets:
        if target.exists() and not force:
            raise bad_input("EXISTS", f"{target} already exists.", "Add --force to replace it.")
    on = " and ".join(f"l.{_q(k)} is not distinct from r.{_q(k)}" for k in keys)
    key_list = ", ".join(f"l.{_q(k)}" for k in keys)
    longs = (
        " union all ".join(
            f'select {key_list}, {_lit(c)} as "column", l.{_q(c)} as "left", r.{_q(c)} as "right" '
            f"from l join r on {on} where {differs(f'l.{_q(c)}', f'r.{_q(c)}', numeric)}"
            for c in compared
        )
        or f"select {key_list}, '' as \"column\", '' as \"left\", '' as \"right\" "
        "from l where false"
    )
    sqls = (
        f"select * exclude (__in) from r where not exists (select 1 from l where {on})",
        f"select * exclude (__in) from l where not exists (select 1 from r where {on})",
        longs,
    )
    for target, sql in zip(targets, sqls, strict=True):
        staging = target.with_name(f".{target.name}.tmp")
        query(con, f"copy ({sql}) to {_lit(str(staging))} (header, delimiter ',')")
        os.replace(staging, target)
    return [str(t) for t in targets]


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    left_name = args.left or env.text("DIFFDATA_LEFT")
    right_name = args.right or env.text("DIFFDATA_RIGHT")
    if not (left_name and right_name):
        raise bad_input("MISSING_INPUT", "Name two files.", "uv run diffdata.py <left> <right>")
    keys = [k.strip() for k in (args.key or env.text("DIFFDATA_KEY")).split(",") if k.strip()]
    if not keys:
        raise bad_input("MISSING_KEY", "Name the key column(s).", "Add --key order_id.")
    ignore = set(args.ignore.split(",") if args.ignore else env.items("DIFFDATA_IGNORE"))
    numeric = args.numeric or env.boolean("DIFFDATA_NUMERIC", False)
    show = env.integer("DIFFDATA_SHOW", 20, 0, 100_000)
    paths = [Path(n).expanduser() for n in (left_name, right_name)]
    for path in paths:
        if not path.is_file():
            raise bad_input("FILE_NOT_FOUND", f"{path} does not exist.")
    out = Path(args.out).expanduser() if args.out else None
    if out is not None and not out.is_dir():
        raise bad_input("FILE_NOT_FOUND", f"--out {out} is not a folder.")

    con = need("duckdb").connect()
    ctx.stack.callback(con.close)
    left_cols = load(con, "l", paths[0])
    right_cols = load(con, "r", paths[1])
    check_keys(con, keys, left_cols, right_cols)
    compared = [c for c in left_cols if c in right_cols and c not in keys and c not in ignore]
    only_left = [c for c in left_cols if c not in right_cols and c not in ignore]
    only_right = [c for c in right_cols if c not in left_cols and c not in ignore]

    on = " and ".join(f"l.{_q(k)} is not distinct from r.{_q(k)}" for k in keys)
    flags = [differs(f"l.{_q(c)}", f"r.{_q(c)}", numeric) for c in compared]
    key_cols = ", ".join(f"coalesce(l.{_q(k)}, r.{_q(k)}) as {_q(k)}" for k in keys)
    flag_cols = "".join(
        f", coalesce(l.__in and r.__in and {f}, false) as __d{i}" for i, f in enumerate(flags)
    )
    values = "".join(f", l.{_q(c)} as __l{i}, r.{_q(c)} as __r{i}" for i, c in enumerate(compared))
    query(
        con,
        f"create table j as select {key_cols}, l.__in as __left, r.__in as __right"
        f"{flag_cols}{values} from l full outer join r on {on}",
    )
    any_diff = " or ".join(f"__d{i}" for i in range(len(compared))) or "false"
    per_column = "".join(f", sum(__d{i}::int)" for i in range(len(compared)))
    row = query(
        con,
        "select count(__left), count(__right), count(*) filter (where __left is null), "
        "count(*) filter (where __right is null), "
        f"count(*) filter (where __left and __right and ({any_diff})){per_column} from j",
    )[0]
    left_n, right_n, added, removed, changed = row[:5]
    counts = {
        "left": left_n,
        "right": right_n,
        "added": added,
        "removed": removed,
        "changed": changed,
        "same": left_n - removed - changed,
    }
    changed_columns = {c: int(n or 0) for c, n in zip(compared, row[5:], strict=True)}
    order = ", ".join(_q(k) for k in keys)
    sample_cols = "".join(f", __d{i}, __l{i}, __r{i}" for i in range(len(compared)))
    sample: list[dict[str, Any]] = []
    for item in query(
        con,
        f"select {order}{sample_cols} from j where __left and __right and ({any_diff}) "
        f"order by {order} limit {show}",
    ):
        key = dict(zip(keys, item[: len(keys)], strict=True))
        rest = item[len(keys) :]
        cols = {
            c: [rest[3 * i + 1], rest[3 * i + 2]] for i, c in enumerate(compared) if rest[3 * i]
        }
        sample.append({"key": key, "columns": cols})

    report.result.update(
        {
            "left": left_name,
            "right": right_name,
            "key": keys,
            "numeric": numeric,
            "counts": counts,
            "changed_columns": changed_columns,
            "only_left": only_left,
            "only_right": only_right,
            "changed": sample,
        }
    )
    if only_left or only_right:
        report.warn(
            f"Columns only in the left file: {', '.join(only_left) or '-'}; "
            f"only in the right file: {', '.join(only_right) or '-'}. They are not compared."
        )
    report.say(
        f"{left_name} ({left_n:,} rows) -> {right_name} ({right_n:,} rows), key {', '.join(keys)}"
    )
    report.say(
        f"  added {added:,}, removed {removed:,}, changed {changed:,}, same {counts['same']:,}"
    )
    busy = {c: n for c, n in changed_columns.items() if n}
    if busy:
        report.say("  changed columns: " + ", ".join(f"{c} ({n:,})" for c, n in busy.items()))
    for entry in sample:
        key_text = ", ".join(f"{k}={v}" for k, v in entry["key"].items())
        report.say(f"  [{key_text}]")
        for column, (old, new) in entry["columns"].items():
            report.say(f"      {column}: {old!r} -> {new!r}")
    if out is not None:
        report.result["files"] = write_outputs(con, out, keys, compared, numeric, args.force)
        report.say(f"  wrote {', '.join(OUT_FILES)} to {out}")
    if added or removed or changed:
        raise UtilError(
            "DIFFERENT",
            EXIT_FAILED,
            f"The files differ: {added:,} added, {removed:,} removed, {changed:,} changed.",
            "Add --out <folder> to get the rows as CSV.",
        )


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("left", nargs="?", help="the old file (DIFFDATA_LEFT)")
    parser.add_argument("right", nargs="?", help="the new file (DIFFDATA_RIGHT)")
    parser.add_argument("--key", help="key columns, comma-separated (DIFFDATA_KEY)")
    parser.add_argument("--ignore", help="columns to leave out, comma-separated")
    parser.add_argument("--numeric", action="store_true", help="compare numbers by value")
    parser.add_argument("--out", help="folder to write added.csv, removed.csv and changed.csv")
    parser.add_argument("--force", action="store_true", help="replace existing output files")


def check_offline(report: Report) -> None:
    con = need("duckdb").connect()
    assert query(con, f"select {differs(_lit('1.50'), _lit('1.5'), True)}") == [(False,)]
    con.close()
    report.say("duckdb: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Data diff: added, removed and changed rows between two files, by key.",
        work,
        argv=argv,
        environ=environ,
        shape="oneshot",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
