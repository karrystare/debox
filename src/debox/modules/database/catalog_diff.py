"""``db.catalog_diff`` (S0): what changed between two catalog snapshots.

Objects match on ``(schema, name, object_type)`` and columns on ``(schema, table,
column)``, case-insensitively; rows show the newer snapshot's native case. Statuses:
``added``, ``removed``, ``changed`` (an object whose columns changed, or a column whose
type or nullability changed) and ``uncertain_removal``: the object is missing from the
newer snapshot, but that snapshot could not see everything (coverage ``partial`` or
``denied``, or visibility ``accessible``), so it may only be hidden.

Across engines, columns compare by logical type; equal logical types with different
native types are listed in ``report.type_pairs`` as documented differences.
The diff publishes as a dataset version ``catalog-diff.<a>.<b>`` (first 8 characters of
each snapshot id).
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from debox.contracts import CatalogSnapshot, ColumnSchema, ContractError, ErrorCategory
from debox.contracts.catalog import DENIED, PARTIAL
from debox.datasets.publish import DatasetWriter, parquet_module
from debox.runtime import Handler, HandlerError, Outcome, Request
from debox.state import paths

if TYPE_CHECKING:
    from .handlers import DatasetIndexHook

COLUMNS = ("level", "schema", "name", "object_type", "column", "status", "old", "new")


def uncertain(snapshot: CatalogSnapshot, dataset: str) -> bool:
    coverage = snapshot.coverage_of(dataset)
    return (
        coverage is None
        or coverage.status in (PARTIAL, DENIED)
        or coverage.visibility == "accessible"
    )


def diff(
    a: CatalogSnapshot, a_dir: Path, b: CatalogSnapshot, b_dir: Path
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Diff rows (see ``COLUMNS``) and, across engines, native type pairs."""
    cross = a.target.platform != b.target.platform
    type_key = "logical_type" if cross else "data_type"

    def keyed(snapshot, directory, dataset, fields):
        if dataset not in {d.name for d in snapshot.datasets}:
            return {}
        return {
            tuple(str(r[f]).lower() for f in fields): r
            for r in snapshot.read_rows(directory, dataset)
        }

    objects_a = keyed(a, a_dir, "objects", ("schema", "name", "object_type"))
    objects_b = keyed(b, b_dir, "objects", ("schema", "name", "object_type"))
    columns_a = keyed(a, a_dir, "columns", ("schema", "table", "column"))
    columns_b = keyed(b, b_dir, "columns", ("schema", "table", "column"))

    rows: list[dict[str, Any]] = []
    pairs: dict[tuple[str, str, str], None] = {}
    changed_tables: set[tuple[str, str]] = set()
    both_tables = {(k[0], k[1]) for k in objects_a} & {(k[0], k[1]) for k in objects_b}

    for key in sorted(set(columns_a) | set(columns_b)):
        if (key[0], key[1]) not in both_tables:
            continue  # the object itself is added or removed
        old, new = columns_a.get(key), columns_b.get(key)
        if old is None:
            status, before, after = "added", None, _describe(new, type_key)
        elif new is None:
            status = "uncertain_removal" if uncertain(b, "columns") else "removed"
            before, after = _describe(old, type_key), None
        else:
            before, after = _describe(old, type_key), _describe(new, type_key)
            if cross and old.get("data_type") != new.get("data_type"):
                pairs[(old.get("data_type"), new.get("data_type"), new.get("logical_type"))] = None
            if before == after:
                continue
            status = "changed"
        if status != "uncertain_removal":
            changed_tables.add((key[0], key[1]))
        row = new or old
        rows.append(
            _row("column", row["schema"], row["table"], None, row["column"], status, before, after)
        )

    for key in sorted(set(objects_a) | set(objects_b)):
        old, new = objects_a.get(key), objects_b.get(key)
        if old is None:
            status = "added"
        elif new is None:
            status = "uncertain_removal" if uncertain(b, "objects") else "removed"
        elif (key[0], key[1]) in changed_tables:
            status = "changed"
        else:
            continue
        row = new or old
        rows.append(
            _row("object", row["schema"], row["name"], row["object_type"], None, status, None, None)
        )
    rows.sort(
        key=lambda r: (
            r["schema"].lower(),
            r["name"].lower(),
            r["level"] != "object",
            (r["column"] or "").lower(),
        )
    )
    type_pairs = [
        {"native_a": a_type, "native_b": b_type, "logical_type": logical}
        for a_type, b_type, logical in sorted(pairs, key=str)
    ]
    return rows, type_pairs


class CatalogDiffHandler(Handler):
    """``a`` and ``b`` are snapshot directories (``b`` is the newer one)."""

    name = "db.catalog_diff"
    safety_tier = "S0"  # local snapshot files only
    params: ClassVar[frozenset[str]] = frozenset({"a", "b", "dataset"})

    def __init__(self, datasets: DatasetIndexHook | None = None) -> None:
        super().__init__()
        self._datasets = datasets

    def on_handle(self, request: Request) -> Outcome:
        params = request.params
        unknown = set(params) - self.params
        if unknown:
            raise _invalid("UNKNOWN_PARAMS", f"db.catalog_diff does not accept: {sorted(unknown)}")
        if not all(isinstance(params.get(k), str) for k in ("a", "b")):
            raise _invalid("MISSING_PARAMS", "a and b (snapshot directories) are required")
        (a, a_dir), (b, b_dir) = _load(params["a"]), _load(params["b"])
        rows, type_pairs = diff(a, a_dir, b, b_dir)
        dataset = params.get("dataset") or (
            f"catalog-diff.{a.snapshot_id[:8].lower()}.{b.snapshot_id[:8].lower()}"
        )
        manifest, final = _publish(paths.home(self.context.settings), dataset, rows, request)
        if self._datasets is not None:
            self._datasets.index(self.context.settings, final)
        counts: dict[str, int] = {}
        for row in rows:
            counts[row["status"]] = counts.get(row["status"], 0) + 1
        return Outcome(
            metrics={"rows": len(rows), **counts},
            report={
                "dataset": manifest.dataset,
                "version_id": manifest.version_id,
                "path": str(final),
                "a": {"snapshot_id": a.snapshot_id, "platform": a.target.platform},
                "b": {"snapshot_id": b.snapshot_id, "platform": b.target.platform},
                "cross_engine": a.target.platform != b.target.platform,
                "counts": counts,
                "type_pairs": type_pairs,
                "changes": rows[:100],
            },
        )


def _load(directory: str) -> tuple[CatalogSnapshot, Path]:
    path = Path(directory).expanduser()
    try:
        snapshot = CatalogSnapshot.load(path)
    except (OSError, ContractError) as exc:
        raise _invalid("SNAPSHOT_UNREADABLE", f"{path.name}: {type(exc).__name__}") from exc
    problems = snapshot.verify(path)
    if problems:
        raise HandlerError(
            ErrorCategory.EXECUTION, "INTEGRITY_FAILED", f"{path.name}: {problems[0]}"
        )
    return snapshot, path


def _publish(home: Path, dataset: str, rows: list[dict[str, Any]], request: Request):
    pq = parquet_module()
    import pyarrow as pa  # present whenever pyarrow.parquet is

    schema = pa.schema([(c, pa.string()) for c in COLUMNS])
    writer = DatasetWriter(home, dataset, request.run_id)
    try:
        table = pa.Table.from_pylist(rows, schema=schema)
        pq.write_table(table, writer.staging / "part-0000.parquet")
        return writer.publish(
            row_count=len(rows),
            columns=[ColumnSchema(c, "string") for c in COLUMNS],
            tool=CatalogDiffHandler.name,
        )
    except BaseException:
        writer.discard()
        raise


def _describe(row: Mapping[str, Any], type_key: str) -> str:
    nullable = "" if row.get("nullable", True) else " not null"
    return f"{row.get(type_key)}{nullable}"


def _row(level, schema, name, object_type, column, status, old, new) -> dict[str, Any]:
    return {
        "level": level,
        "schema": schema,
        "name": name,
        "object_type": object_type,
        "column": column,
        "status": status,
        "old": old,
        "new": new,
    }


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
