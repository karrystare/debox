"""Kubernetes peek.

What is wrong in a cluster right now, in one screen: pods that are not ready, crash-looping,
stuck pulling an image or unschedulable; containers that restart a lot or were OOM-killed;
deployments with fewer ready replicas than wanted; nodes that are not Ready or under
pressure; and the warning events of the last hour. One namespace or all of them. Exits 1
when it finds a problem, so it works as a quick health gate. Read-only.

Run it with::

    uv run k8speek.py                     # every namespace you can list
    uv run k8speek.py -n shop --since 30m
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
import datetime as dt  # noqa: E402

EXAMPLES = (
    ("uv run k8speek.py", "every namespace, current kubeconfig context"),
    ("uv run k8speek.py -n shop --since 30m", "one namespace, warnings of the last 30 minutes"),
    ("uv run k8speek.py --context prod --restarts 3", "another context, stricter on restarts"),
)
ERRORS = (
    ("PROBLEMS", 1, "Something is unhealthy.", "Read the list; the reasons say what to look at."),
    ("NO_CONFIG", 2, "No kubeconfig was found.", "Set K8SPEEK_KUBECONFIG or KUBECONFIG."),
    ("NO_CONTEXT", 2, "The context is not in the kubeconfig.", "kubectl config get-contexts."),
    ("NO_NAMESPACE", 2, "The namespace does not exist.", "kubectl get namespaces."),
    ("LOGIN_FAILED", 3, "The cluster refused the credentials.", "Log in again (token expired?)."),
    ("DENIED", 3, "The login may not list pods.", "Ask for a view role, or pick a namespace."),
    ("UNREACHABLE", 1, "The API server did not answer.", "Check the VPN, proxy and context."),
)
BAD_WAITING = {"CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError",
               "CreateContainerError", "InvalidImageName", "RunContainerError"}  # fmt: skip
PRESSURE = ("MemoryPressure", "DiskPressure", "PIDPressure", "NetworkUnavailable")
DURATION = re.compile(r"\s*([0-9]+)\s*(s|m|h|d)?\s*", re.IGNORECASE)
SCALE = {"s": 1, "m": 60, "h": 3600, "d": 86400}
RULES = (
    (r"Expected object with name .*contexts list|Expected key current-context",
     "NO_CONTEXT", EXIT_INPUT, "The context is not in the kubeconfig.",
     "List them with kubectl config get-contexts."),
    (r"Invalid kube-config|kube-config file|No configuration found|Service host/port is not set",
     "NO_CONFIG", EXIT_INPUT, "No kubeconfig was found.",
     "Set K8SPEEK_KUBECONFIG or KUBECONFIG, or run inside a pod with a service account."),
    (r"MaxRetryError|NewConnectionError|ConnectTimeout|ReadTimeout|timed out|Connection refused",
     "UNREACHABLE", EXIT_FAILED, "The API server did not answer.",
     "Check the VPN, the proxy and that the context points at a running cluster."),
    (r"SSLError|CERTIFICATE_VERIFY_FAILED", "TLS_FAILED", EXIT_INPUT,
     "The API server's certificate was not trusted.", "Check the kubeconfig's CA data."),
)  # fmt: skip


@dataclass
class Finding:
    kind: str  # pod, deployment, node, event
    namespace: str
    name: str
    problem: str

    def line(self) -> str:
        where = f"{self.namespace}/{self.name}" if self.namespace else self.name
        return f"{self.kind:<10} {where:<50} {self.problem}"


def parse_since(text: str) -> int:
    match = DURATION.fullmatch(text)
    if not match or not int(match.group(1)):
        raise bad_input("BAD_INPUT", f"--since {text!r} is not like 30m, 2h or 1d.")
    return int(match.group(1)) * SCALE[(match.group(2) or "s").lower()]


def load_config(env: Env, context: str | None, report: Report) -> Any:
    """An ApiClient for the kubeconfig context, or the pod's service account in a cluster."""
    config, client = need("kubernetes.config"), need("kubernetes.client")
    path = env.path("K8SPEEK_KUBECONFIG", must_exist=True)
    configuration = client.Configuration()
    in_cluster = not path and not env.get("KUBECONFIG") and env.get("KUBERNETES_SERVICE_HOST")
    if in_cluster:
        config.load_incluster_config(client_configuration=configuration)
    else:
        config.load_kube_config(config_file=str(path) if path else None, context=context,
                                client_configuration=configuration)  # fmt: skip
    if configuration.api_key.get("authorization"):
        report.add_secret(configuration.api_key["authorization"].removeprefix("Bearer ").strip())
    configuration.retries = 1
    return client.ApiClient(configuration)


def apis(env: Env, context: str | None, report: Report) -> tuple[Any, Any]:
    client = need("kubernetes.client")
    api = load_config(env, context, report)
    return client.CoreV1Api(api), client.AppsV1Api(api)


def api_error(exc: Exception, what: str) -> UtilError:
    status = getattr(exc, "status", None)
    if status == 401:
        return UtilError("LOGIN_FAILED", EXIT_REFUSED, "The cluster refused the credentials.",
                         "Log in again; the token or certificate may have expired.")  # fmt: skip
    if status == 403:
        return UtilError(
            "DENIED",
            EXIT_REFUSED,
            f"The login may not {what}.",
            "Ask for the view role, or pick a namespace you can read (-n).",
        )
    if status == 404:
        return UtilError("NO_NAMESPACE", EXIT_INPUT, "The namespace does not exist.",
                         "List them with kubectl get namespaces.")  # fmt: skip
    return UtilError("API_ERROR", EXIT_FAILED, f"The API server answered HTTP {status}.",
                     "Run again; check the cluster's health.")  # fmt: skip


def listed(
    call: Any, namespace: str, *, what: str, cluster_call: Any = None, **kwargs: Any
) -> list:
    exceptions = need("kubernetes.client.exceptions")
    try:
        if namespace:
            return call(namespace, **kwargs).items or []
        return cluster_call(**kwargs).items or []
    except exceptions.ApiException as exc:
        raise api_error(exc, what) from None


def pod_findings(pod: Any, restarts: int) -> list[Finding]:
    meta, status = pod.metadata, pod.status
    found: list[Finding] = []
    add = lambda problem: found.append(Finding("pod", meta.namespace, meta.name, problem))  # noqa: E731
    phase = status.phase or "Unknown"
    if phase == "Succeeded":
        return found
    if phase == "Failed":
        add(f"failed: {status.reason or 'see its events'}")
        return found
    if phase == "Pending":
        for condition in status.conditions or []:
            if condition.type == "PodScheduled" and condition.status == "False":
                add(f"unschedulable: {first_line(condition.message or condition.reason or '')}")
    statuses = list(status.init_container_statuses or []) + list(status.container_statuses or [])
    for container in statuses:
        waiting = container.state.waiting if container.state else None
        if waiting and waiting.reason in BAD_WAITING:
            add(f"{container.name}: {waiting.reason}"
                + (f" ({first_line(waiting.message)})" if waiting.message else ""))  # fmt: skip
        last = container.last_state.terminated if container.last_state else None
        if last and last.reason == "OOMKilled":
            add(f"{container.name}: OOMKilled (raise its memory limit)")
        if (container.restart_count or 0) >= restarts:
            add(f"{container.name}: {container.restart_count} restarts")
    ready = [c.ready for c in status.container_statuses or []]
    if phase == "Running" and not all(ready) and not found:
        add(f"not ready ({sum(ready)}/{len(ready)} containers)")
    if phase == "Pending" and not found:
        add("pending")
    return found


def deployment_findings(deployment: Any) -> list[Finding]:
    meta, spec, status = deployment.metadata, deployment.spec, deployment.status
    wanted, ready = spec.replicas if spec.replicas is not None else 1, status.ready_replicas or 0
    if ready < wanted:
        return [Finding("deployment", meta.namespace, meta.name, f"{ready}/{wanted} ready")]
    return []


def node_findings(node: Any) -> list[Finding]:
    found = []
    for condition in node.status.conditions or []:
        if condition.type == "Ready" and condition.status != "True":
            found.append(Finding("node", "", node.metadata.name, f"not Ready ({condition.reason})"))
        if condition.type in PRESSURE and condition.status == "True":
            found.append(Finding("node", "", node.metadata.name, condition.type))
    if node.spec and node.spec.unschedulable:
        found.append(Finding("node", "", node.metadata.name, "cordoned"))
    return found


def event_time(event: Any) -> dt.datetime | None:
    stamp = event.last_timestamp or event.event_time or event.metadata.creation_timestamp
    return stamp if stamp is None or stamp.tzinfo else stamp.replace(tzinfo=dt.UTC)


def event_findings(events: list, since: int, now: dt.datetime) -> list[Finding]:
    """Warning events newer than ``since`` seconds, one line per object and reason."""
    grouped: dict[tuple[str, str, str], list] = {}
    for event in events:
        stamp = event_time(event)
        if event.type != "Warning" or stamp is None or (now - stamp).total_seconds() > since:
            continue
        involved = event.involved_object
        key = (involved.namespace or "", f"{(involved.kind or '').lower()}/{involved.name}",
               event.reason or "")  # fmt: skip
        grouped.setdefault(key, []).append(event)
    found = []
    for (namespace, name, reason), items in sorted(grouped.items()):
        count = sum(e.count or 1 for e in items)
        message = first_line(max(items, key=event_time).message or "")
        found.append(Finding("event", namespace, name, f"{reason} x{count}: {message[:120]}"))
    return found


def first_line(text: str) -> str:
    return (text or "").strip().splitlines()[0] if (text or "").strip() else ""


def work(ctx: Ctx) -> None:
    env, args, report = ctx.env, ctx.args, ctx.report
    since = parse_since(args.since)
    namespace = args.namespace or env.get("K8SPEEK_NAMESPACE") or ""
    core, apps = apis(env, args.context or env.get("K8SPEEK_CONTEXT"), report)
    where = f"namespace {namespace}" if namespace else "all namespaces"
    pods = listed(core.list_namespaced_pod, namespace, what="list pods",
                  cluster_call=core.list_pod_for_all_namespaces)  # fmt: skip
    findings = [f for pod in pods for f in pod_findings(pod, args.restarts)]
    deployments = listed(apps.list_namespaced_deployment, namespace, what="list deployments",
                         cluster_call=apps.list_deployment_for_all_namespaces)  # fmt: skip
    findings += [f for d in deployments for f in deployment_findings(d)]
    nodes: list = []
    try:
        nodes = core.list_node().items or []
    except need("kubernetes.client.exceptions").ApiException as exc:
        report.warn(f"Nodes not checked (HTTP {exc.status}): the login may not list nodes.")
    findings += [f for node in nodes for f in node_findings(node)]
    events = listed(core.list_namespaced_event, namespace, what="list events",
                    cluster_call=core.list_event_for_all_namespaces)  # fmt: skip
    now = dt.datetime.now(dt.UTC)
    warnings = event_findings(events, since, now)
    report.say(f"{where}: {len(pods)} pods, {len(deployments)} deployments, {len(nodes)} nodes, "
               f"{len(warnings)} warning events in the last {args.since}")  # fmt: skip
    problems = findings
    for finding in problems:
        report.say(f"  {finding.line()}")
    if warnings:
        report.say("warning events:")
        for finding in warnings[: args.events]:
            report.say(f"  {finding.line()}")
        if len(warnings) > args.events:
            report.say(f"  ... {len(warnings) - args.events} more")
    report.result.update({
        "namespace": namespace or None, "pods": len(pods), "deployments": len(deployments),
        "nodes": len(nodes), "problems": [vars(f) for f in problems],
        "warning_events": [vars(f) for f in warnings]})  # fmt: skip
    if problems:
        raise UtilError("PROBLEMS", EXIT_FAILED, f"{len(problems)} problems in {where}.",
                        "Start with the first one; kubectl describe shows the detail.")  # fmt: skip
    report.say("no problems" + (" (warning events above)" if warnings else ""))


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-n", "--namespace", default="", help="one namespace (default: all)")
    parser.add_argument("--context", default="", help="kubeconfig context (or K8SPEEK_CONTEXT)")
    parser.add_argument("--since", default="1h", help="warning events this recent (1h)")
    parser.add_argument("--restarts", type=int, default=5,
                        help="restarts that count as a problem (5)")  # fmt: skip
    parser.add_argument("--events", type=int, default=20, help="warning events to list (20)")


def main(argv: list[str] | None = None, environ: MutableMapping[str, str] | None = None) -> int:
    return run(
        "Kubernetes peek: unhealthy pods, deployments, nodes and recent warnings.",
        work,
        argv=argv,
        environ=environ,
        shape="check",
        add_arguments=add_arguments,
        rules=RULES,
    )


if __name__ == "__main__":
    sys.exit(main())
