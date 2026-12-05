"""SQLite implementation of the database adapter interface (stdlib ``sqlite3``).

``path`` is a file path, or a scope file as ``scope:<scope>/<file>`` (the handler resolves
it). The file is opened read-only in URI mode (``file:…?mode=ro``) with ``query_only`` on,
so nothing is ever written; there is no user or password. ``permissions`` is not
provided: a SQLite file has no grants (``db.permissions`` reports ``unsupported``).
"""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory, Target
from debox.modules.database import diagnostics as d
from debox.modules.database.adapter import DatabaseAdapter
from debox.modules.database.diagnostics import Diagnosis
from debox.modules.database.reports import FAILED, PASSED, ConnectionReport, Stage
from debox.runtime import HandlerError

from .catalog import SqliteCatalogCollector, SqliteDdlExporter
from .extract import SqliteBatchReader


@dataclass(frozen=True)
class SqliteSettings:
    path: str
    timeout: float = 5.0
    profile: str | None = None
    user: str = ""

    def target(self) -> dict:
        return {
            k: v
            for k, v in {
                "platform": "sqlite",
                "profile": self.profile,
                "file": Path(self.path).name,
            }.items()
            if v is not None
        }

    def result_target(self) -> Target:
        return Target(
            platform="sqlite", profile=self.profile, catalog=Path(self.path).name, schema="main"
        )


class SqliteConnectionProbe:
    def run(self, settings: SqliteSettings) -> ConnectionReport:
        """``login`` (opens, reports the SQLite version), ``round_trip``, ``unicode`` and
        ``integrity`` (``PRAGMA quick_check``). Errors become failed stages."""
        stages: list[Stage] = []
        con = None

        def stage(name, work):
            start = time.perf_counter()
            try:
                details = work()
            except (sqlite3.Error, OSError) as exc:
                stages.append(
                    Stage(name, FAILED, (time.perf_counter() - start) * 1000, error=diagnose(exc))
                )
                return False
            stages.append(Stage(name, PASSED, (time.perf_counter() - start) * 1000, details))
            return True

        def login():
            nonlocal con
            con = connect(settings)
            return {"sqlite_version": con.execute("SELECT sqlite_version()").fetchone()[0]}

        try:
            if not stage("login", login):
                return ConnectionReport(stages)
            stage("round_trip", lambda: {"value": con.execute("SELECT 1").fetchone()[0]})
            stage(
                "unicode",
                lambda: {"ok": con.execute("SELECT ?", ("Nguyễn ✓",)).fetchone()[0] == "Nguyễn ✓"},
            )

            def integrity():
                rows = [r[0] for r in con.execute("PRAGMA quick_check")]
                if rows != ["ok"]:
                    raise sqlite3.DatabaseError(f"quick_check found {len(rows)} problem(s)")
                return {"quick_check": "ok"}

            stage("integrity", integrity)
            return ConnectionReport(stages)
        finally:
            if con is not None:
                con.close()


def connect(settings: SqliteSettings) -> sqlite3.Connection:
    path = Path(settings.path)
    if not path.is_file():
        raise FileNotFoundError(path.name)
    uri = path.resolve().as_uri() + "?mode=ro"
    con = sqlite3.connect(uri, uri=True, timeout=settings.timeout, check_same_thread=False)
    con.execute("PRAGMA query_only = ON")
    return con


def diagnose(exc: BaseException, settings: Any = None) -> Diagnosis:
    message = str(exc).splitlines()[0][:200] if str(exc) else type(exc).__name__
    if isinstance(exc, FileNotFoundError):
        return Diagnosis("SQLITE_FILE_NOT_FOUND", d.CONFIGURATION, f"No file {message}", None)
    if isinstance(exc, sqlite3.DatabaseError) and "not a database" in message:
        return Diagnosis("SQLITE_NOT_A_DATABASE", d.CONFIGURATION, message, None)
    if isinstance(exc, sqlite3.OperationalError) and "locked" in message:
        return Diagnosis("SQLITE_LOCKED", d.EXECUTION, message, "another process is writing")
    if isinstance(exc, sqlite3.OperationalError) and "interrupted" in message:
        return Diagnosis("CANCELLED", d.EXECUTION, message, None)
    return Diagnosis(None, d.EXECUTION, f"{type(exc).__name__}: {message}", None)


class SqliteAdapter(DatabaseAdapter):
    platform = "sqlite"
    connection_params = frozenset({"path", "timeout", "profile"})

    def __init__(self) -> None:
        self.connection_probe = SqliteConnectionProbe()
        self.permissions = None
        self.catalog = SqliteCatalogCollector()
        self.extract = SqliteBatchReader()
        self.ddl = SqliteDdlExporter()

    def driver_version(self) -> str | None:
        return f"sqlite {sqlite3.sqlite_version}"

    def check_driver(self) -> None:
        pass  # stdlib

    def resolve_settings(
        self, params: Mapping[str, Any], *, secret: str | None = None, prompt: bool = True
    ) -> SqliteSettings:
        path = params.get("path")
        if not isinstance(path, str) or not path:
            raise HandlerError(
                ErrorCategory.INVALID_INPUT,
                "INVALID_SETTINGS",
                "sqlite needs path: a file, or scope:<scope>/<file>",
            )
        try:
            timeout = float(params.get("timeout", 5.0))
        except (TypeError, ValueError) as exc:
            raise HandlerError(
                ErrorCategory.INVALID_INPUT,
                "INVALID_SETTINGS",
                "timeout must be a number of seconds",
            ) from exc
        return SqliteSettings(str(Path(path).expanduser()), timeout, params.get("profile"))

    def connect(self, settings: SqliteSettings) -> sqlite3.Connection:
        return connect(settings)

    def diagnose(self, exc: BaseException, settings: SqliteSettings | None = None) -> Diagnosis:
        return diagnose(exc)
