"""Load toolkit scripts by path, and small fakes for their drivers."""

from __future__ import annotations

import importlib.util
import json
import sys
import types
from pathlib import Path
from typing import Any

TOOLKIT_DIR = Path(__file__).resolve().parents[1]
TOOLS_DIR = TOOLKIT_DIR / "tools"
UTILS_DIR = TOOLKIT_DIR / "utils"
TEMPLATE = TOOLKIT_DIR / "template" / "kit_common.py"
UTIL_TEMPLATE = TOOLKIT_DIR / "template" / "kit_util.py"


def load_path(name: str, path: Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def load_script(tool: str) -> types.ModuleType:
    return load_path(f"kit_tool_{tool}", TOOLS_DIR / tool / f"{tool}.py")


def load_template() -> types.ModuleType:
    return load_path("kit_common_template", TEMPLATE)


def load_util(name: str) -> types.ModuleType:
    return load_path(f"kit_util_{name}", UTILS_DIR / name / f"{name}.py")


def load_util_template() -> types.ModuleType:
    return load_path("kit_util_template", UTIL_TEMPLATE)


def run_util(module: types.ModuleType, argv: list[str], environ: dict | None = None, capsys=None):
    """Run a utility's main with --json; returns (exit code, parsed JSON, stderr)."""
    code = module.main(["--json", *argv], dict(environ or {}))
    out, err = capsys.readouterr()
    lines = [line for line in out.splitlines() if line.strip()]
    if lines and lines[0].startswith("{") and lines[-1].endswith("}") and not out.startswith("{\n"):
        return code, json.loads(lines[-1]), err  # server: JSON lines, summary last
    return code, json.loads(out), err


class FakeCursor:
    """DB-API cursor whose results come from ``answers``: sql substring -> rows or exception."""

    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers
        self.rows: list[tuple] = []
        self.executed: list[str] = []

    def execute(self, sql: str, params: Any = None) -> None:
        self.executed.append(sql)
        for key, value in self.answers.items():
            if key.lower() in sql.lower():
                if isinstance(value, BaseException):
                    raise value
                self.rows = list(value)
                return
        self.rows = [(1,)]

    def fetchall(self) -> list[tuple]:
        return self.rows

    def fetchone(self) -> tuple | None:
        return self.rows[0] if self.rows else None

    def close(self) -> None:
        pass


class FakeConnection:
    def __init__(self, answers: dict[str, Any] | None = None, **attrs: Any) -> None:
        self.answers = answers or {}
        self.closed = False
        self.executed: list[str] = []
        for key, value in attrs.items():
            setattr(self, key, value)

    def cursor(self) -> FakeCursor:
        cursor = FakeCursor(self.answers)
        cursor.executed = self.executed
        return cursor

    def close(self) -> None:
        self.closed = True


def no_network(monkeypatch: Any, module: types.ModuleType) -> None:
    """Make every TCP pre-check in ``module`` succeed without a socket."""

    class _Sock:
        def close(self) -> None:
            pass

    monkeypatch.setattr(module.socket, "create_connection", lambda *a, **k: _Sock())


def run_json(module: types.ModuleType, env: dict, driver: Any = None, *argv: str) -> tuple:
    """Run a tool's main with --json; return (exit code, parsed report)."""
    import contextlib
    import io
    import json

    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = module.main(["--json", *argv], driver=driver, environ=dict(env))
    return code, json.loads(out.getvalue())


class Recorder(types.SimpleNamespace):
    """A fake driver module whose ``connect`` records its arguments and returns a fake
    DB-API connection, or raises ``error``."""

    def __init__(
        self, error: BaseException | None = None, answers: dict | None = None, **attrs: Any
    ) -> None:
        super().__init__(__version__="1.0", error=error, answers=answers or {}, calls=[], **attrs)

    def connect(self, *args: Any, **kwargs: Any) -> FakeConnection:
        self.calls.append((args, kwargs))
        if self.error:
            raise self.error
        return FakeConnection(self.answers)


def isolate(monkeypatch: Any, module: types.ModuleType, tmp_path: Path) -> None:
    """No .env file and no network for ``module``."""
    monkeypatch.setattr(module, "DEFAULT_ENV", tmp_path / "none")
    no_network(monkeypatch, module)


class FakeResponse:
    def __init__(self, status: int = 200, data: Any = None, headers: dict | None = None) -> None:
        self.status_code = status
        self._data = data
        self.headers = headers or {}
        self.content = b"" if data is None else b"{}"

    def json(self) -> Any:
        if self._data is None:
            raise ValueError("no JSON")
        return self._data


class FakeRequests(types.SimpleNamespace):
    """A fake ``requests`` module. ``routes`` maps a path (the URL after the host, without
    the query string), ``METHOD path`` for one method only, or ``path?op=NAME`` for a
    WebHDFS-style ``op`` parameter, to a FakeResponse; ``calls`` records (method, url,
    kwargs)."""

    def __init__(self, routes: dict[str, FakeResponse], error: BaseException | None = None) -> None:
        super().__init__(__version__="2.0", routes=routes, error=error, calls=[])

    def Session(self) -> Any:  # noqa: N802 - mirrors requests.Session
        fake = self

        class _Session:
            def __init__(self) -> None:
                self.headers: dict = {}
                self.auth = None

            def request(self, method: str, url: str, **kwargs: Any) -> FakeResponse:
                fake.calls.append((method, url, {"headers": dict(self.headers), **kwargs}))
                if fake.error:
                    raise fake.error
                path = "/" + url.split("://", 1)[1].split("/", 1)[1] if url.count("/") > 2 else "/"
                path = path.split("?", 1)[0]
                op = (kwargs.get("params") or {}).get("op")
                if op and f"{path}?op={op}" in fake.routes:
                    return fake.routes[f"{path}?op={op}"]
                if f"{method} {path}" in fake.routes:
                    return fake.routes[f"{method} {path}"]
                return fake.routes.get(path, FakeResponse(404, {}))

            def put(self, url: str, **kwargs: Any) -> FakeResponse:
                return self.request("PUT", url, **kwargs)

            def get(self, url: str, **kwargs: Any) -> FakeResponse:
                return self.request("GET", url, **kwargs)

            def post(self, url: str, **kwargs: Any) -> FakeResponse:
                return self.request("POST", url, **kwargs)

            def close(self) -> None:
                pass

        return _Session()
