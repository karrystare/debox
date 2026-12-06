"""One DuckDB connection per Dispatcher session, showing every lake table as a view.

Opened lazily: a notebook that never queries never starts DuckDB. Tables are read through
``deltalake``'s Arrow dataset (no DuckDB extension download). The scratch file in the
built-in ``duckdb`` scope is attached only when a ``scratch`` query asks for it.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory, Issue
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
        self._scratch: str | None = None  # None, "read" or "write"
        self.versions: dict[str, int] = {}  # "alias.table" -> Delta version the view reads
        self.classifications: dict[str, str | None] = {}
        self.issues: list[Issue] = []

    def connection(self, home: Path):
        if self._con is None or self.home != home:
            self.close()
            import duckdb

            con = duckdb.connect()
            try:
                con.execute("SET TimeZone = 'UTC'")  # else timestamps come back in local time
                # Sandbox: no extension downloads or autoloads, and no file access outside the
                # scratch folder (no COPY TO, read_parquet or ATTACH elsewhere). Lake tables are
                # read by deltalake/pyarrow in Python, not by DuckDB's file system.
                con.execute("SET autoinstall_known_extensions = false")
                con.execute("SET autoload_known_extensions = false")
                allowed = str(home / scopes.FILES_DIR / "duckdb").replace("'", "''")
                # spill files go there too, not to DuckDB's default <cwd>/.tmp (allowed otherwise)
                con.execute(f"SET temp_directory = '{allowed}/.tmp'")
                con.execute(f"SET allowed_directories = ['{allowed}']")
                con.execute("SET enable_external_access = false")
                self.home, self._con = home, con
                self.refresh()
            except BaseException:
                self.home, self._con = None, None
                con.close()
                raise
        return self._con

    def refresh(self) -> list[str]:
        """Rebuild every view from the Delta logs as they are now; a table that can't be read
        is skipped with a warning instead of breaking every query."""
        con = self._con
        for name in self.versions:
            alias, table = name.split(".")
            con.execute(f'DROP VIEW IF EXISTS "{alias}"."{table}"')
            con.unregister(_dataset_name(alias, table))
        self.versions, self.classifications = {}, {}
        refs, self.issues = core.tables(self.home)
        for ref in refs:
            self._view(ref)
        return sorted(self.versions)

    def refresh_table(self, ref: core.TableRef) -> None:
        if self._con is not None and self.home is not None:
            self._view(ref)

    @contextmanager
    def temp_view(self, name: str, delta: Any) -> Iterator[None]:
        """One Delta table version as a view called ``name`` on the session connection, for
        the length of the block (``lake.profile`` and ``lake.check`` read versions this way)."""
        con = self._con
        con.register(name, delta.to_pyarrow_dataset())
        try:
            yield
        finally:
            con.unregister(name)

    def attach_scratch(self, *, write: bool) -> bool:
        """Attach the scratch file, read-write for ``scratch`` queries (held for the session)
        or read-only for a read; returns whether this call attached it."""
        if self._scratch == "write" or (self._scratch == "read" and not write):
            return False
        import duckdb

        if self._scratch == "read":
            self.detach_scratch()
        scope = scopes.system_scope(self.home, "duckdb")
        path = scope.root / SCRATCH_FILE
        if not write and not path.exists():
            raise HandlerError(
                ErrorCategory.INVALID_INPUT,
                "NO_SCRATCH",
                "There is no scratch database yet; create tables with a scratch query first.",
            )
        quoted = str(path).replace("'", "''")
        try:
            self._con.execute(f"ATTACH '{quoted}' AS {SCRATCH}" + ("" if write else " (READ_ONLY)"))
        except (duckdb.IOException, duckdb.ResourceInUseException) as exc:
            # a writer in another process (IOException: lock) or in this one (ResourceInUse)
            text = str(
                exc
            ).lower()  # POSIX: "Could not set lock"; Windows: "used by another process"
            if isinstance(exc, duckdb.IOException) and not any(
                hint in text for hint in ("lock", "used by another process")
            ):
                raise
            raise HandlerError(
                ErrorCategory.INVALID_INPUT,
                "SCRATCH_BUSY",
                "Another debox session has the scratch file open for writing; close it or "
                "query without scratch.",
            ) from exc
        self._scratch = "write" if write else "read"
        return True

    def detach_scratch(self) -> None:
        if self._scratch is not None:
            self._con.execute(f"DETACH {SCRATCH}")
            self._scratch = None

    def classification(self) -> str | None:
        """What a query result may hold: the strictest lake this session can see, and the
        scratch database's own level once attached. Failing closed: SQL can reach any of
        them (unqualified names, scratch copies), so no per-query guess is trusted."""
        level = None
        for value in self.classifications.values():
            level = core.stricter(level, value)
        if self._scratch is not None and self.home is not None:
            level = core.stricter(level, scopes.Scope(self.home, "duckdb").classification())
        return level

    def referenced(self, sql: str) -> list[str]:
        """The lake tables a query names (a text match, for the report's versions only)."""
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
        self._con, self._scratch, self.versions, self.classifications = None, None, {}, {}

    def _view(self, ref: core.TableRef) -> None:
        deltalake = core.deltalake_module()
        try:
            delta = deltalake.DeltaTable(str(ref.path))
            dataset = delta.to_pyarrow_dataset()
        except (
            Exception
        ) as exc:  # deltalake has many error types; one bad table must not stop the rest
            self.issues.append(
                Issue(
                    "BAD_TABLE", f"{ref.name} can't be read and is skipped ({type(exc).__name__})."
                )
            )
            return
        con = self._con
        con.execute(f'CREATE SCHEMA IF NOT EXISTS "{ref.alias}"')
        con.register(_dataset_name(ref.alias, ref.table), dataset)
        con.execute(
            f'CREATE OR REPLACE VIEW "{ref.alias}"."{ref.table}" AS '
            f'SELECT * FROM "{_dataset_name(ref.alias, ref.table)}"'
        )
        self.versions[ref.name] = delta.version()
        self.classifications[ref.name] = ref.scope.classification()


def _dataset_name(alias: str, table: str) -> str:
    return f"__lake__{alias}__{table}"
