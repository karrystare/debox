"""Load toolkit scripts by path, and small fakes for their drivers."""

from __future__ import annotations

import importlib.util
import sys
import types
from pathlib import Path
from typing import Any

TOOLKIT_DIR = Path(__file__).resolve().parents[1]
TOOLS_DIR = TOOLKIT_DIR / "tools"
TEMPLATE = TOOLKIT_DIR / "template" / "kit_common.py"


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
