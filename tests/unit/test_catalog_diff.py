"""``db.catalog_diff``: coverage-aware differences between two catalog snapshots."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

import debox
from debox.contracts import Coverage, Status, Target
from debox.modules.database.catalog import CatalogCollection, SnapshotWriter

pq = pytest.importorskip("pyarrow.parquet")
WHEN = datetime(2026, 12, 5, 1, 0, tzinfo=UTC)


def col(table, column, native, logical, nullable=True, schema="APP"):
    return {
        "schema": schema,
        "table": table,
        "column": column,
        "data_type": native,
        "logical_type": logical,
        "nullable": nullable,
    }


def snapshot(tmp_path, name, objects, columns, *, platform="oracle", coverage=None, run=None):
    collection = CatalogCollection(
        scope={"schemas": ["APP"]},
        rows={
            "objects": [{"schema": s, "name": n, "object_type": t} for s, n, t in objects],
            "columns": columns,
        },
        coverage=coverage
        or [
            Coverage("objects", "collected", visibility="all"),
            Coverage("columns", "collected", visibility="all"),
        ],
    )
    SnapshotWriter(tmp_path / name).write(
        collection,
        run_id=run or f"{name}0000000000",
        tool="db.catalog",
        tool_version="0",
        target=Target(platform=platform, schema="APP"),
        collected_at=WHEN,
    )
    return str(tmp_path / name)


@pytest.fixture
def run(tmp_path):
    def run(**params):
        out = debox.run("db.catalog_diff", params, settings={"home": str(tmp_path / "home")})
        return out

    return run


OLD_OBJECTS = [
    ("APP", "CUSTOMERS", "table"),
    ("APP", "OLD_VIEW", "view"),
    ("APP", "ORDERS", "table"),
]
OLD_COLUMNS = [
    col("CUSTOMERS", "ID", "NUMBER(10,0)", "integer", False),
    col("CUSTOMERS", "NAME", "VARCHAR2(50)", "string"),
    col("CUSTOMERS", "LEGACY", "CHAR(1)", "string"),
    col("ORDERS", "ID", "NUMBER(10,0)", "integer", False),
]


def test_added_removed_and_changed(run, tmp_path):
    a = snapshot(tmp_path, "a", OLD_OBJECTS, OLD_COLUMNS)
    b = snapshot(
        tmp_path,
        "b",
        [("app", "customers", "table"), ("APP", "ORDERS", "table"), ("APP", "NEW_T", "table")],
        [
            col("customers", "id", "NUMBER(10,0)", "integer", False, schema="app"),
            col("customers", "name", "VARCHAR2(200)", "string", schema="app"),
            col("customers", "email", "VARCHAR2(100)", "string", schema="app"),
            col("ORDERS", "ID", "NUMBER(10,0)", "integer", False),
        ],
    )
    out = run(a=a, b=b)
    assert out.result.status is Status.SUCCESS, out.result.errors
    got = {
        (r["level"], r["name"].lower(), (r["column"] or "").lower()): r["status"]
        for r in pq.read_table(out.report["path"] + "/part-0000.parquet").to_pylist()
    }
    assert got == {
        ("object", "customers", ""): "changed",
        ("column", "customers", "name"): "changed",
        ("column", "customers", "email"): "added",
        ("column", "customers", "legacy"): "removed",
        ("object", "old_view", ""): "removed",
        ("object", "new_t", ""): "added",
    }
    changed = next(r for r in out.report["changes"] if r["column"] == "name")
    assert (changed["old"], changed["new"]) == ("VARCHAR2(50)", "VARCHAR2(200)")
    assert changed["schema"] == "app"  # the newer snapshot's native case
    assert out.report["dataset"] == "catalog-diff.a0000000.b0000000"
    assert out.report["counts"] == {"changed": 2, "added": 2, "removed": 2}


def test_a_removal_is_uncertain_when_the_newer_snapshot_saw_less(run, tmp_path):
    a = snapshot(tmp_path, "a", OLD_OBJECTS, OLD_COLUMNS)
    b = snapshot(
        tmp_path,
        "b",
        [("APP", "CUSTOMERS", "table")],
        OLD_COLUMNS[:2],
        coverage=[
            Coverage("objects", "collected", visibility="accessible"),
            Coverage("columns", "partial", visibility="all"),
        ],
    )
    counts = run(a=a, b=b).report["counts"]
    assert counts == {"uncertain_removal": 3}  # two objects and LEGACY


def test_cross_engine_compares_logical_types(run, tmp_path):
    a = snapshot(
        tmp_path,
        "a",
        [("APP", "T", "table")],
        [
            col("T", "ID", "NUMBER(10,0)", "integer", False),
            col("T", "AMOUNT", "NUMBER(12,2)", "decimal"),
        ],
    )
    b = snapshot(
        tmp_path,
        "b",
        [("app", "t", "table")],
        [
            col("t", "id", "integer", "integer", False, schema="app"),
            col("t", "amount", "double precision", "float", schema="app"),
        ],
        platform="postgres",
    )
    out = run(a=a, b=b)
    assert out.report["cross_engine"] is True
    assert [
        (r["column"], r["old"], r["new"]) for r in out.report["changes"] if r["level"] == "column"
    ] == [("amount", "decimal", "float")]
    assert {
        "native_a": "NUMBER(10,0)",
        "native_b": "integer",
        "logical_type": "integer",
    } in out.report["type_pairs"]


def test_a_tampered_snapshot_is_refused(run, tmp_path):
    a = snapshot(tmp_path, "a", OLD_OBJECTS, OLD_COLUMNS)
    b = snapshot(tmp_path, "b", OLD_OBJECTS, OLD_COLUMNS)
    with (tmp_path / "b" / "objects.jsonl").open("a") as fh:
        fh.write("{}\n")
    out = run(a=a, b=b)
    assert out.result.errors[0].code == "INTEGRITY_FAILED"
    assert run(a=a).result.errors[0].code == "MISSING_PARAMS"
    assert run(a=a, b=str(tmp_path / "nope")).result.errors[0].code == "SNAPSHOT_UNREADABLE"
