"""One DuckDB connection per Dispatcher session, showing every lake table as a view.

Opened lazily: a notebook that never queries never starts DuckDB. Tables are read through
``deltalake``'s Arrow dataset (no DuckDB extension download). The scratch file in the
built-in ``duckdb`` scope is attached only when a ``scratch`` query asks for it.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory
from debox.runtime import HandlerError
from debox.storage import scope as scopes

from . import core

SCRATCH = "scratch"
SCRATCH_FILE = "debox.duckdb"


class LakeEngine:
    """Shared by every ``lake.*`` handler of one Dispatcher; see ``handlers.register``."""

    def __init__(self) -> None:
        self.home: Path | None = None
        self._con: Any = None
        self._scratch = False
        self.versions: dict[str, int] = {}  # "alias.table" -> Delta version the view reads
        self.classifications: dict[str, str | None] = {}

    def connection(self, home: Path):
        if self._con is None or self.home != home:
            self.close()
            import duckdb

            self.home = home
            self._con = duckdb.connect()
            self._con.execute("SET TimeZone = 'UTC'")  # else timestamps come back in local time
            self.refresh()
        return self._con

    def refresh(self) -> list[str]:
        """Rebuild every view from the Delta logs as they are now."""
        con = self._con
        for name in self.versions:
            alias, table = name.split(".")
            con.execute(f'DROP VIEW IF EXISTS "{alias}"."{table}"')
            con.unregister(_dataset_name(alias, table))
        self.versions, self.classifications = {}, {}
        refs, _ = core.tables(self.home)
        for ref in refs:
            self._view(ref)
        return sorted(self.versions)

    def refresh_table(self, ref: core.TableRef) -> None:
        if self._con is not None and self.home is not None:
            self._view(ref)

    def attach_scratch(self) -> None:
        if self._scratch:
            return
        import duckdb

        scope = scopes.system_scope(self.home, "duckdb")
        path = str(scope.root / SCRATCH_FILE).replace("'", "''")
        try:
            self._con.execute(f"ATTACH '{path}' AS {SCRATCH}")
        except duckdb.IOException as exc:
            if "lock" not in str(exc).lower():
                raise
            raise HandlerError(
                ErrorCategory.INVALID_INPUT,
                "SCRATCH_BUSY",
                "Another debox session has the scratch file open for writing; close it or "
                "query without scratch.",
            ) from exc
        self._scratch = True

    def referenced(self, sql: str) -> list[str]:
        """The lake tables a query names (a text match; see the plan's shortcut note)."""
        text = sql.lower()
        found = []
        for name in self.versions:
            alias, table = (re.escape(part) for part in name.split("."))
            pattern = rf'(?<![\w"])"?{alias}"?\s*\.\s*"?{table}"?(?![\w"])'
            if re.search(pattern, text):
                found.append(name)
        return found

    def close(self) -> None:
        if self._con is not None:
            self._con.close()
        self._con, self._scratch, self.versions, self.classifications = None, False, {}, {}

    def _view(self, ref: core.TableRef) -> None:
        deltalake = core.deltalake_module()
        delta = deltalake.DeltaTable(str(ref.path))
        con = self._con
        con.execute(f'CREATE SCHEMA IF NOT EXISTS "{ref.alias}"')
        con.register(_dataset_name(ref.alias, ref.table), delta.to_pyarrow_dataset())
        con.execute(
            f'CREATE OR REPLACE VIEW "{ref.alias}"."{ref.table}" AS '
            f'SELECT * FROM "{_dataset_name(ref.alias, ref.table)}"'
        )
        self.versions[ref.name] = delta.version()
        self.classifications[ref.name] = ref.scope.classification()


def _dataset_name(alias: str, table: str) -> str:
    return f"__lake__{alias}__{table}"
