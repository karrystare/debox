"""OpenAPI try.

Reads an OpenAPI 3 or Swagger 2 spec (a file or an address; JSON or YAML) and lists its
endpoints with their parameters. Then calls one, picked by ``"METHOD /path"`` or by
operationId, filling path and query parameters from ``-p name=value``, sending a body with
``-d``, and your token as a Bearer header or an API key header. It refuses to call when a
required parameter is missing and says which.

Run it with::

    uv run openapitry.py api.yaml
    uv run openapitry.py api.yaml --call getPet -p petId=7
    uv run openapitry.py https://svc.test/openapi.json --call "POST /orders" -d @order.json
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
import urllib.error  # noqa: E402
import urllib.request  # noqa: E402
from urllib.parse import urlencode, urljoin  # noqa: E402

METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
EXAMPLES = (
    ("uv run openapitry.py api.yaml", "list every endpoint and its parameters"),
    ("uv run openapitry.py api.yaml --grep pet", "only endpoints mentioning 'pet'"),
    ("uv run openapitry.py api.yaml --call getPet -p petId=7", "call by operationId"),
    ('uv run openapitry.py api.yaml --call "POST /orders" -d @order.json', "call with a body"),
)
ERRORS = (
    ("BAD_SPEC", 2, "The spec cannot be read, or is not OpenAPI or Swagger.",
     "Check the path or address; YAML and JSON both work."),
    ("NO_ENDPOINT", 2, "No endpoint matches --call.", "Run without --call to list them."),
    ("MISSING_PARAM", 2, "A required parameter has no value.", "Add -p name=value."),
    ("HTTP_ERROR", 1, "The call answered 400 or above.", "Read the status and body above."),
    ("NETWORK", 1, "The call could not be sent.", "Check the address, proxy and --base."),
)  # fmt: skip


@dataclass
class Param:
    name: str
    where: str
    required: bool


@dataclass
class Endpoint:
    method: str
    path: str
    operation_id: str
    summary: str
    params: list[Param]
    has_body: bool


def open_url(request: urllib.request.Request, timeout: float) -> Any:
    return urllib.request.urlopen(request, timeout=timeout)  # noqa: S310


def load_spec(source: str, timeout: float) -> dict[str, Any]:
    try:
        if source.lower().startswith(("http://", "https://")):
            request = urllib.request.Request(source, headers={"User-Agent": "debox-kit"})
            with open_url(request, timeout) as response:
                text = response.read().decode("utf-8", "replace")
        else:
            text = Path(source).expanduser().read_text(encoding="utf-8-sig")
    except (OSError, ValueError) as exc:
        raise bad_input("BAD_SPEC", f"Cannot read the spec: {type(exc).__name__}.") from None
    try:
        data = json.loads(text)
    except ValueError:
        yaml = need("yaml")
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise bad_input("BAD_SPEC", f"The spec is not JSON or YAML: {type(exc).__name__}.") \
                from None  # fmt: skip
    if not isinstance(data, dict) or not ("openapi" in data or "swagger" in data):
        raise bad_input("BAD_SPEC", "This is not an OpenAPI or Swagger spec.",
                        "It needs a top-level 'openapi' or 'swagger' key.")  # fmt: skip
    return data


def deref(spec: dict[str, Any], item: Any) -> Any:
    """Follow a local $ref like #/components/parameters/Id (one level is enough here)."""
    if (
        isinstance(item, dict)
        and isinstance(item.get("$ref"), str)
        and item["$ref"].startswith("#/")
    ):
        node: Any = spec
        for part in item["$ref"][2:].split("/"):
            node = (
                node.get(part.replace("~1", "/").replace("~0", "~"), {})
                if isinstance(node, dict)
                else {}
            )
        return node
    return item


def endpoints(spec: dict[str, Any]) -> list[Endpoint]:
    found = []
    for path, item in (spec.get("paths") or {}).items():
        item = deref(spec, item) or {}
        shared = [deref(spec, p) for p in item.get("parameters", [])]
        for method in METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            params: dict[tuple[str, str], Param] = {}
            for raw in shared + [deref(spec, p) for p in op.get("parameters", [])]:
                if not isinstance(raw, dict) or "name" not in raw:
                    continue
                where = raw.get("in", "query")
                if where == "body":  # Swagger 2 body parameter
                    continue
                params[(raw["name"], where)] = Param(
                    raw["name"], where, bool(raw.get("required")) or where == "path"
                )
            has_body = "requestBody" in op or any(
                isinstance(deref(spec, p), dict) and deref(spec, p).get("in") == "body"
                for p in op.get("parameters", []))  # fmt: skip
            found.append(Endpoint(method.upper(), path, str(op.get("operationId", "")),
                                  str(op.get("summary", ""))[:100], list(params.values()),
                                  has_body))  # fmt: skip
    return found


def base_url(spec: dict[str, Any], source: str, override: str) -> str:
    if override:
        return override.rstrip("/")
    if spec.get("servers"):
        url = str(spec["servers"][0].get("url", ""))
        for name, var in (spec["servers"][0].get("variables") or {}).items():
            url = url.replace("{" + name + "}", str(var.get("default", "")))
    elif "host" in spec:
        scheme = (spec.get("schemes") or ["https"])[0]
        url = f"{scheme}://{spec['host']}{spec.get('basePath', '')}"
    else:
        url = ""
    if source.lower().startswith(("http://", "https://")):
        url = urljoin(source, url or "/")
    if not url.lower().startswith(("http://", "https://")):
        raise bad_input("BAD_INPUT", "The spec names no absolute server address.",
                        "Give one with --base or OPENAPITRY_BASE.")  # fmt: skip
    return url.rstrip("/")


def choose(found: list[Endpoint], wanted: str) -> Endpoint:
    method, _, path = wanted.strip().partition(" ")
    for endpoint in found:
        if endpoint.operation_id and endpoint.operation_id == wanted.strip():
            return endpoint
        if endpoint.method == method.upper() and endpoint.path == path.strip():
            return endpoint
    raise bad_input("NO_ENDPOINT", f"No endpoint matches {wanted!r}.",
                    "Run without --call to list them.")  # fmt: skip


def values(raw: list[str] | None) -> dict[str, str]:
    found = {}
    for item in raw or []:
        name, sep, value = item.partition("=")
        if not sep or not name:
            raise bad_input("BAD_INPUT", f"-p {item[:40]!r} is not name=value.")
        found[name] = value
    return found


def build_url(base: str, endpoint: Endpoint, given: dict[str, str]) -> tuple[str, dict[str, str]]:
    missing = [p.name for p in endpoint.params if p.required and p.name not in given]
    if missing:
        raise bad_input("MISSING_PARAM", f"Missing required: {', '.join(missing)}.",
                        "Add -p name=value for each.")  # fmt: skip
    path = endpoint.path
    query: dict[str, str] = {}
    headers: dict[str, str] = {}
    known = {p.name: p.where for p in endpoint.params}
    for name, value in given.items():
        where = known.get(name, "query")
        if where == "path":
            path = path.replace("{" + name + "}", quote(value, safe=""))
        elif where == "header":
            headers[name] = value
        else:
            query[name] = value
    url = base + path + (f"?{urlencode(query)}" if query else "")
    return url, headers


def read_body(data: str | None) -> bytes | None:
    if data is None:
        return None
    if data.startswith("@"):
        try:
            return Path(data[1:]).expanduser().read_bytes()
        except OSError as exc:
            raise bad_input("BAD_INPUT", f"Cannot read {data[1:]}: {type(exc).__name__}.") from None
    return data.encode("utf-8")


def call(url: str, method: str, body: bytes | None, headers: dict[str, str],
         timeout: float) -> tuple[int, bytes, str]:  # fmt: skip
    request = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with open_url(request, timeout) as response:
            return response.status, response.read(), response.headers.get("Content-Type", "")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), exc.headers.get("Content-Type", "")
    except (OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        raise UtilError("NETWORK", EXIT_FAILED, f"Could not call it: {type(reason).__name__}.",
                        "Check the address, proxy and --base.") from None  # fmt: skip


def shown_body(raw: bytes, content_type: str) -> str:
    text = raw.decode("utf-8", "replace")
    if "json" in content_type:
        with contextlib.suppress(ValueError):
            return json.dumps(json.loads(text), indent=2)[:8000]
    return text[:8000]


def work(ctx: Ctx) -> None:
    args, env, report = ctx.args, ctx.env, ctx.report
    source = args.spec or env.text("OPENAPITRY_SPEC")
    if not source:
        raise bad_input("BAD_SPEC", "Give the spec file or address.", "e.g. openapitry.py api.yaml")
    timeout = env.seconds("OPENAPITRY_TIMEOUT", 30.0)
    spec = load_spec(source, timeout)
    found = endpoints(spec)
    title = (spec.get("info") or {}).get("title", "")
    if not args.call:
        needle = (args.grep or "").lower()
        listed = [e for e in found if needle in f"{e.method} {e.path} {e.operation_id} "
                  f"{e.summary}".lower()]  # fmt: skip
        report.say(f"{title}: {len(listed)} of {len(found)} endpoints")
        for e in listed:
            params = ", ".join(f"{p.name}{'*' if p.required else ''}({p.where})" for p in e.params)
            body = " +body" if e.has_body else ""
            report.say(f"  {e.method:<7} {e.path}  {e.operation_id}{body}  {params}")
        report.result.update({"title": title, "endpoints": [
            {**{k: v for k, v in vars(e).items() if k != "params"},
             "params": [vars(p) for p in e.params]} for e in listed]})  # fmt: skip
        return
    endpoint = choose(found, args.call)
    url, headers = build_url(base_url(spec, source, args.base or env.text("OPENAPITRY_BASE")),
                             endpoint, values(args.param))  # fmt: skip
    headers = {"User-Agent": "debox-kit openapitry", "Accept": "application/json", **headers}
    token = env.secret("OPENAPITRY_TOKEN")
    if token:
        header = env.text("OPENAPITRY_AUTH_HEADER")
        headers[header or "Authorization"] = token if header else f"Bearer {token}"
    body = read_body(args.data)
    if body is not None:
        headers["Content-Type"] = "application/json"
    for secret in embedded_secrets(url):
        report.add_secret(secret)
    report.say(f"{endpoint.method} {url}")
    start = time.perf_counter()
    status, raw, content_type = call(url, endpoint.method, body, headers, timeout)
    elapsed = round((time.perf_counter() - start) * 1000, 1)
    report.say(f"{status} in {elapsed} ms, {len(raw)} bytes")
    text = shown_body(raw, content_type)
    if text:
        report.say(text)
    report.result.update({"method": endpoint.method, "url": url, "status": status,
                          "ms": elapsed, "bytes": len(raw), "body": text[:2000]})  # fmt: skip
    if status >= 400:
        raise UtilError("HTTP_ERROR", EXIT_FAILED, f"The call answered {status}.",
                        "Read the body above; 401 or 403 usually means the token.")  # fmt: skip


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("spec", nargs="?", help="spec file or address (OPENAPITRY_SPEC)")
    parser.add_argument("--grep", help="only list endpoints containing this text")
    parser.add_argument("--call", help='"METHOD /path" or an operationId to call')
    parser.add_argument("-p", "--param", action="append", help="name=value (repeatable)")
    parser.add_argument("-d", "--data", help="JSON body, or @file")
    parser.add_argument("--base", help="address to call instead of the spec's server")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "OpenAPI try: list a spec's endpoints and call one with your token.",
        work,
        argv=argv,
        environ=environ,
        shape="check",
        add_arguments=add_arguments,
    )


if __name__ == "__main__":
    sys.exit(main())
