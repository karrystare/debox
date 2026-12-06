"""Lake tables, read from scope records and Delta logs at the moment of use.

A lake is a storage scope of kind ``lake``; each direct sub-folder with a ``_delta_log/``
is a table, named ``<alias>.<table>``. Nothing about lakes is stored anywhere else, so
deleting the scope deletes its tables.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory, Issue
from debox.runtime import HandlerError
from debox.storage import scope as scopes
from debox.storage.scope import LAKE_NAME, Scope

CLASSIFICATION_KEY = b"debox.classification"
RUN_ID_KEY = "debox.run_id"
LEVELS = ("public", "internal", "confidential", "restricted")
DELTA_LOG = "_delta_log"
TABLES_TOML = "tables.toml"  # contracts file, owned by the user


@dataclass(frozen=True)
class TableRef:
    alias: str
    table: str
    scope: Scope

    @property
    def path(self) -> Path:
        return self.scope.root / self.table

    @property
    def name(self) -> str:
        return f"{self.alias}.{self.table}"

    def exists(self) -> bool:
        return (self.path / DELTA_LOG).is_dir()


def split(ref: Any) -> tuple[str, str]:
    """``alias.table`` -> (alias, table), both checked against the lake name rule."""
    if not isinstance(ref, str) or ref.count(".") != 1:
        raise _invalid("INVALID_PARAMS", "table must be LAKE.TABLE, e.g. sales.orders")
    alias, table = ref.split(".")
    for part in (alias, table):
        if not LAKE_NAME.match(part):
            raise _invalid(
                "INVALID_PARAMS",
                f"{part!r}: lake and table names are 1-100 characters of a-z, 0-9, '_' or '-'.",
            )
    return alias, table


def lake_scope(home: Path, alias: str) -> Scope:
    for lake in scopes.lakes(home):
        if lake.alias == alias:
            return lake
    raise _invalid("LAKE_NOT_FOUND", f"No lake named {alias!r}. See `debox lake tables`.")


def resolve(home: Path, ref: Any, *, must_exist: bool = True) -> TableRef:
    alias, table = split(ref)
    found = TableRef(alias, table, lake_scope(home, alias))
    if must_exist and not found.exists():
        raise _invalid("TABLE_NOT_FOUND", f"No table {found.name}. See `debox lake tables`.")
    return found


def tables(home: Path, lake: str | None = None) -> tuple[list[TableRef], list[Issue]]:
    """Every table of every lake (or of one alias), and warnings for folders that look like
    tables but have names DuckDB views can't use."""
    found: list[TableRef] = []
    issues: list[Issue] = []
    for scope in scopes.lakes(home):
        alias = scope.alias
        if alias is None or (lake is not None and alias != lake) or not scope.root.is_dir():
            continue
        for folder in sorted(p for p in scope.root.iterdir() if (p / DELTA_LOG).is_dir()):
            if LAKE_NAME.match(folder.name):
                found.append(TableRef(alias, folder.name, scope))
            else:
                issues.append(
                    Issue(
                        "BAD_TABLE_NAME",
                        f"{scope.name}/{folder.name} is skipped: table names are a-z, 0-9, "
                        "'_' or '-'.",
                    )
                )
    return found, issues


def stamp(table: Any, classification: str | None) -> Any:
    """The table with its classification in the schema metadata (none: unchanged)."""
    if not classification:
        return table
    metadata = dict(table.schema.metadata or {})
    metadata[CLASSIFICATION_KEY] = classification.encode()
    return table.replace_schema_metadata(metadata)


def classification_of(table: Any) -> str | None:
    value = (table.schema.metadata or {}).get(CLASSIFICATION_KEY)
    return value.decode() if value else None


def stricter(a: str | None, b: str | None) -> str | None:
    known = [x for x in (a, b) if x in LEVELS]
    return max(known, key=LEVELS.index) if known else None


def deltalake_module():
    try:
        import deltalake
    except ImportError as exc:
        raise HandlerError(
            ErrorCategory.UNSUPPORTED,
            "DATA_EXTRA_MISSING",
            "Lakes need deltalake and pyarrow: install the 'data' extra (uv sync --extra data).",
        ) from exc
    return deltalake


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
