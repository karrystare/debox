"""Registry check.

Looks up a container image in its registry the way ``docker pull`` would, without pulling
it: the digest the tag points to, the platforms of a multi-arch image, the size, layers and
creation date for one platform, whether the first layer can really be downloaded, and the
repository's tags. Works with Docker Hub, GHCR, ECR, ACR, GAR, Harbor, Quay, Nexus and any
registry that speaks the OCI distribution API. Read-only.

Run it with::

    uv run registrycheck.py alpine:3.20
    uv run registrycheck.py ghcr.io/org/app@sha256:... --platform linux/arm64 --tags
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

import base64  # noqa: E402
import hashlib  # noqa: E402
import ssl  # noqa: E402
import urllib.error  # noqa: E402
import urllib.parse  # noqa: E402
import urllib.request  # noqa: E402

DOCKER_HUB = "docker.io"
HUB_API = "registry-1.docker.io"
HUB_CONFIG_KEYS = ("https://index.docker.io/v1/", "index.docker.io", "docker.io")
INDEX_TYPES = ("application/vnd.oci.image.index.v1+json",
               "application/vnd.docker.distribution.manifest.list.v2+json")  # fmt: skip
IMAGE_TYPES = ("application/vnd.oci.image.manifest.v1+json",
               "application/vnd.docker.distribution.manifest.v2+json")  # fmt: skip
ACCEPT = ", ".join((*INDEX_TYPES, *IMAGE_TYPES))
_CHALLENGE = re.compile(r'(\w+)="([^"]*)"')

EXAMPLES = (
    ("uv run registrycheck.py alpine:3.20", "digest, platforms, size and pull check"),
    ("uv run registrycheck.py ghcr.io/org/app:1.4 --platform linux/arm64", "one platform"),
    ("uv run registrycheck.py registry.local:5000/team/api --tags --last 20", "recent tags"),
)

ERRORS = (
    ("BAD_REFERENCE", 2, "The image name is not valid.", "Use [registry/]name[:tag|@digest]."),
    ("NO_IMAGE", 2, "The repository, tag or digest does not exist.", "Check the name and tag."),
    ("NO_PLATFORM", 2, "The image has no such platform.", "See the platforms listed."),
    ("LOGIN_FAILED", 3, "The registry refused the login.", "Check the user and password."),
    ("DENIED", 3, "The login may not pull this repository.", "Ask for pull access."),
    ("UNREACHABLE", 1, "The registry did not answer.", "Check the name, proxy and firewall."),
    ("NOT_PULLABLE", 1, "The manifest is readable but a layer is not.", "Check blob access."),
)


@dataclass(frozen=True)
class Ref:
    registry: str
    name: str
    tag: str | None
    digest: str | None

    @property
    def api_host(self) -> str:
        return HUB_API if self.registry == DOCKER_HUB else self.registry

    @property
    def reference(self) -> str:
        return self.digest or self.tag or "latest"

    def __str__(self) -> str:
        at = f"@{self.digest}" if self.digest else ""
        return f"{self.registry}/{self.name}" + (f":{self.tag}" if self.tag else "") + at


def parse_ref(text: str) -> Ref:
    value = text.strip()
    digest = None
    if "@" in value:
        value, digest = value.split("@", 1)
        if not re.fullmatch(r"[a-z0-9]+:[a-f0-9]{32,}", digest):
            raise bad_input("BAD_REFERENCE", f"{digest!r} is not a digest like sha256:abc....")
    first, slash, rest = value.partition("/")
    if slash and ("." in first or ":" in first or first == "localhost"):
        registry, path = first, rest
    else:
        registry, path = DOCKER_HUB, value
    tag = None
    if ":" in path.rsplit("/", 1)[-1]:
        path, tag = path.rsplit(":", 1)
    if registry == DOCKER_HUB and "/" not in path:
        path = f"library/{path}"
    if not re.fullmatch(
        r"[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*", path or ""
    ) or (tag is not None and not re.fullmatch(r"[\w][\w.-]{0,127}", tag)):
        raise bad_input("BAD_REFERENCE", f"{text!r} is not an image name.",
                        "Use [registry/]name[:tag|@digest], all lower case.")  # fmt: skip
    return Ref(registry, path, tag if tag or digest else "latest", digest)


# --- logins ---


def docker_login(ref: Ref, config_path: Path | None, report: Report) -> tuple[str, str] | None:
    path = (
        config_path
        or Path(os.environ.get("DOCKER_CONFIG") or Path.home() / ".docker") / "config.json"
    )
    if not path.is_file():
        return None
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        report.warn(f"{path} is not readable JSON; ignoring it.")
        return None
    keys = (
        HUB_CONFIG_KEYS if ref.registry == DOCKER_HUB else (ref.registry, f"https://{ref.registry}")
    )
    for key in keys:
        entry = (config.get("auths") or {}).get(key) or {}
        if entry.get("auth"):
            user, _, password = base64.b64decode(entry["auth"]).decode("utf-8").partition(":")
            report.add_secret(password)
            return user, password
    helpers = config.get("credHelpers") or {}
    if config.get("credsStore") or any(k in helpers for k in keys):
        report.warn("Your Docker config keeps this login in a credential helper, which this "
                    "tool does not call; set REGISTRYCHECK_USER and _PASSWORD.")  # fmt: skip
    return None


# --- HTTP with the registry token dance ---


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


@dataclass
class Client:
    ref: Ref
    login: tuple[str, str] | None
    scheme: str
    context: ssl.SSLContext
    timeout: float
    auth: str = ""
    tried_login: bool = False

    def url(self, path: str) -> str:
        return f"{self.scheme}://{self.ref.api_host}/v2/{self.ref.name}/{path}"

    def send(self, url: str, method: str = "GET", accept: str = "",
             follow: bool = True) -> tuple[int, dict[str, str], bytes]:  # fmt: skip
        for _ in range(2):
            request = urllib.request.Request(url, method=method)
            if accept:
                request.add_header("Accept", accept)
            if self.auth:
                # Unredirected: blob downloads redirect to storage that refuses a second login.
                request.add_unredirected_header("Authorization", self.auth)
            try:
                with open_url(request, self.timeout, self.context, follow) as response:
                    return response.status, dict(response.headers), response.read()
            except urllib.error.HTTPError as exc:
                if exc.code in (301, 302, 303, 307, 308) and not follow:
                    return exc.code, dict(exc.headers), b""
                if exc.code == 401 and not self.tried_login:
                    self.authenticate(exc.headers.get("WWW-Authenticate", ""))
                    continue
                return exc.code, dict(exc.headers), exc.read()
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                reason = getattr(exc, "reason", exc)
                raise UtilError(
                    "UNREACHABLE",
                    EXIT_FAILED,
                    f"{self.ref.api_host} did not answer ({reason}).",
                    "Check the registry name, the proxy and the firewall.",
                ) from None
        raise UtilError("LOGIN_FAILED", EXIT_REFUSED, "The registry refused the login.",
                        "Check REGISTRYCHECK_USER and _PASSWORD.")  # fmt: skip

    def authenticate(self, challenge: str) -> None:
        self.tried_login = True
        kind = challenge.split(" ", 1)[0].lower()
        basic = ("Basic " + base64.b64encode(":".join(self.login).encode()).decode()
                 if self.login else "")  # fmt: skip
        if kind == "basic":
            if not basic:
                raise UtilError(
                    "LOGIN_FAILED",
                    EXIT_REFUSED,
                    "The registry wants a login.",
                    "Set REGISTRYCHECK_USER and _PASSWORD, or docker login.",
                )
            self.auth = basic
            return
        params = dict(_CHALLENGE.findall(challenge))
        realm = params.pop("realm", "")
        if not realm:
            raise UtilError("LOGIN_FAILED", EXIT_REFUSED, "The registry sent no token realm.")
        params.setdefault("scope", f"repository:{self.ref.name}:pull")
        request = urllib.request.Request(realm + "?" + urllib.parse.urlencode(params))
        if basic:
            request.add_header("Authorization", basic)
        try:
            with open_url(request, self.timeout, self.context, True) as response:
                answer = json.loads(response.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            raise UtilError("LOGIN_FAILED", EXIT_REFUSED,
                            f"The token service answered {exc.code}.",
                            "Check REGISTRYCHECK_USER and _PASSWORD.") from None  # fmt: skip
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise UtilError("UNREACHABLE", EXIT_FAILED, f"The token service did not answer "
                            f"({getattr(exc, 'reason', exc)}).") from None  # fmt: skip
        token = answer.get("token") or answer.get("access_token") or ""
        self.auth = f"Bearer {token}" if token else ""


def open_url(request: urllib.request.Request, timeout: float, context: ssl.SSLContext,
             follow: bool) -> Any:  # fmt: skip
    handlers: list[Any] = [urllib.request.HTTPSHandler(context=context)]
    if not follow:
        handlers.append(NoRedirect())
    return urllib.request.build_opener(*handlers).open(request, timeout=timeout)


def refused(status: int, what: str) -> UtilError:
    if status == 401:
        return UtilError(
            "LOGIN_FAILED",
            EXIT_REFUSED,
            f"The registry refused the login for {what}.",
            "Check REGISTRYCHECK_USER and _PASSWORD.",
        )
    if status == 403:
        return UtilError("DENIED", EXIT_REFUSED, f"The login may not read {what}.",
                         "Ask for pull access to the repository.")  # fmt: skip
    if status == 404:
        return bad_input("NO_IMAGE", f"{what} does not exist.", "Check the name and the tag.")
    return UtilError("REGISTRY_ERROR", EXIT_FAILED, f"The registry answered {status} for {what}.")


# --- reading the image ---


def manifest(client: Client, reference: str) -> tuple[dict[str, Any], str, str]:
    status, headers, body = client.send(client.url(f"manifests/{reference}"), accept=ACCEPT)
    if status != 200:
        # Docker Hub answers 401, not 404, for a repository that does not exist.
        if status == 401 and client.ref.registry == DOCKER_HUB and not client.login:
            status = 404
        raise refused(status, f"{client.ref.name}:{reference}" if ":" not in reference
                      else f"{client.ref.name}@{reference}")  # fmt: skip
    lower = {k.lower(): v for k, v in headers.items()}
    digest = lower.get("docker-content-digest") or "sha256:" + hashlib.sha256(body).hexdigest()
    data = json.loads(body.decode("utf-8"))
    kind = str(data.get("mediaType") or lower.get("content-type", "").split(";")[0])
    return data, digest, kind


def platform_name(entry: dict[str, Any]) -> str:
    p = entry.get("platform") or {}
    return "/".join(x for x in (p.get("os"), p.get("architecture"), p.get("variant")) if x)


def pick(platforms: list[dict[str, Any]], wanted: str | None) -> dict[str, Any]:
    real = [p for p in platforms if platform_name(p) and "unknown" not in platform_name(p)]
    if wanted:
        for entry in real:
            if platform_name(entry) == wanted or platform_name(entry).startswith(wanted + "/"):
                return entry
        raise bad_input("NO_PLATFORM", f"No {wanted} in {', '.join(map(platform_name, real))}.",
                        "Pick one of the platforms listed.")  # fmt: skip
    for entry in real:
        if platform_name(entry) == "linux/amd64":
            return entry
    return (real or platforms)[0]


def config_blob(client: Client, digest: str, report: Report) -> dict[str, Any]:
    """The image config (created date); optional, so a blocked blob store only warns."""
    try:
        status, _, body = client.send(client.url(f"blobs/{digest}"))
    except UtilError as exc:
        report.warn(f"Could not read the image config: {exc.message}")
        return {}
    if status != 200:
        return {}
    try:
        return json.loads(body.decode("utf-8"))
    except ValueError:
        return {}


def can_pull(client: Client, layer: str) -> tuple[bool, int]:
    status, _, _ = client.send(client.url(f"blobs/{layer}"), method="HEAD", follow=False)
    return 200 <= status < 400, status


def tag_list(client: Client) -> list[str]:
    tags: list[str] = []
    url = client.url("tags/list?n=1000")
    for _ in range(100):  # 100 pages of 1000 is plenty for any repository
        status, headers, body = client.send(url)
        if status != 200:
            raise refused(status, f"the tags of {client.ref.name}")
        tags += json.loads(body.decode("utf-8")).get("tags") or []
        link = {k.lower(): v for k, v in headers.items()}.get("link", "")
        match = re.match(r"<([^>]+)>", link)
        if not match:
            break
        nxt = match.group(1)
        url = nxt if nxt.startswith("http") else f"{client.scheme}://{client.ref.api_host}{nxt}"
    return tags


def natural(tag: str) -> list[Any]:
    return [(0, int(p)) if p.isdigit() else (1, p) for p in re.split(r"(\d+)", tag)]


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


# --- the check ---


def client_from(env: Env, ref: Ref, report: Report) -> Client:
    user, password = env.get("REGISTRYCHECK_USER"), env.secret("REGISTRYCHECK_PASSWORD")
    if bool(user) != bool(password):
        raise bad_input("MISSING_SETTING", "Set both REGISTRYCHECK_USER and _PASSWORD.")
    login = (user, password) if user and password else docker_login(
        ref, env.path("REGISTRYCHECK_DOCKER_CONFIG"), report)  # fmt: skip
    host = ref.api_host.split(":")[0]
    plain = env.boolean("REGISTRYCHECK_PLAIN_HTTP", False) or host in ("localhost", "127.0.0.1")
    ca = env.path("REGISTRYCHECK_CA", must_exist=True)
    context = ssl.create_default_context(cafile=str(ca) if ca else None)
    if not env.boolean("REGISTRYCHECK_VERIFY", True):
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    return Client(ref, login, "http" if plain else "https", context,
                  env.seconds("REGISTRYCHECK_TIMEOUT", 15.0))  # fmt: skip


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    if not args.image:
        raise bad_input("MISSING_INPUT", "Name the image, e.g. alpine:3.20.")
    ref = parse_ref(args.image)
    client = client_from(env, ref, report)
    data, digest, kind = manifest(client, ref.reference)
    result: dict[str, Any] = {"image": str(ref), "digest": digest, "media_type": kind,
                              "login": "yes" if client.login else "anonymous"}  # fmt: skip
    report.say(f"{ref}")
    platforms = data.get("manifests") or [] if kind in INDEX_TYPES or "manifests" in data else []
    if platforms:
        # Attestations sit in the index as unknown/unknown; they are not platforms.
        names = [n for n in map(platform_name, platforms) if n and "unknown" not in n]
        report.say(f"  digest {digest} (index, {len(names)} platforms)")
        report.say(f"  platforms: {', '.join(names)}")
        chosen = pick(platforms, args.platform)
        result["platforms"] = names
        data, image_digest, kind = manifest(client, str(chosen["digest"]))
        label = platform_name(chosen)
    else:
        image_digest, label = digest, args.platform or "single platform"
        report.say(f"  digest {digest}")
    layers = data.get("layers") or []
    size = sum(int(layer.get("size") or 0) for layer in layers)
    config = config_blob(client, str((data.get("config") or {}).get("digest", "")), report)
    created = str(config.get("created") or "")[:19].replace("T", " ")
    report.say(f"  {label}: {image_digest}, {human(size)} in {len(layers)} layers"
               + (f", created {created}" if created else ""))  # fmt: skip
    result.update({"platform": label, "image_digest": image_digest, "size": size,
                   "layers": len(layers), "created": config.get("created")})  # fmt: skip
    pullable, status = can_pull(client, str(layers[0]["digest"])) if layers else (True, 200)
    report.say(f"  pull: {'ok' if pullable else f'refused ({status})'}")
    result["pullable"] = pullable
    if args.tags:
        tags = sorted(tag_list(client), key=natural)
        report.say(f"  tags: {len(tags)}; last {min(args.last, len(tags))}: "
                   + ", ".join(tags[-args.last:]))  # fmt: skip
        result["tags"] = tags
    report.result.update(result)
    if not pullable:
        raise UtilError("NOT_PULLABLE", EXIT_FAILED, f"The manifest is readable but the first "
                        f"layer answered {status}.", "Check the login's pull rights and any "
                        "proxy in front of the blob storage.")  # fmt: skip


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("image", nargs="?", help="[registry/]name[:tag|@digest]")
    parser.add_argument("--platform", help="os/arch[/variant] (default linux/amd64)")
    parser.add_argument("--tags", action="store_true", help="list the repository's tags")
    parser.add_argument("--last", type=int, default=10, help="tags to show with --tags (10)")


def check_offline(report: Report) -> None:
    ref = parse_ref("alpine")
    assert (ref.registry, ref.name, ref.reference) == ("docker.io", "library/alpine", "latest")
    report.say("image names: ok")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Registry check: an image's digest, platforms, size and tags, and whether it pulls.",
        work,
        argv=argv,
        environ=environ,
        shape="check",
        add_arguments=add_arguments,
        self_check=check_offline,
    )


if __name__ == "__main__":
    sys.exit(main())
