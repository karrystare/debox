"""Lake tables: Delta write, read, history, describe and listing over lake scopes."""

from __future__ import annotations

import datetime as dt
import decimal
import sqlite3

import pytest

pa = pytest.importorskip("pyarrow")
pytest.importorskip("deltalake")

import debox  # noqa: E402
from debox.contracts import Status  # noqa: E402

SENTINEL = "ROW-SENTINEL-91c2"


@pytest.fixture
def home(tmp_path):
    return tmp_path / "Công Việc home"


@pytest.fixture
def run(home):
    def run(op, value=None, **params):
        return debox.run(op, params, settings={"home": str(home)}, value=value)

    return run


def ok(out):
    assert out.result.status is Status.SUCCESS, out.result.errors
    return out


def code(out):
    return out.result.errors[0].code


def orders(n=2, note="x"):
    return pa.table(
        {
            "id": pa.array(range(n), pa.int64()),
            "amt": pa.array(
                [decimal.Decimal("1.50"), None][:n] + [None] * max(0, n - 2), pa.decimal128(18, 2)
            ),
            "ts": pa.array(
                [dt.datetime(2026, 12, 6, tzinfo=dt.UTC)] * n, pa.timestamp("us", "UTC")
            ),
            "note": pa.array([note] * n, pa.string()),
        }
    )


@pytest.fixture
def lake(run):
    ok(run("storage.create", scope="work/sales", kind="lake"))
    return run


def test_write_then_read_exact_types(lake):
    out = ok(lake("lake.write", table="sales.orders", value=orders()))
    assert out.report["version"] == 0 and out.report["rows"] == 2
    back = ok(lake("lake.read", table="sales.orders"))
    assert back.value.select(["id", "amt", "ts", "note"]).equals(orders())
    assert back.report["version"] == 0 and back.result.metrics["rows"] == 2


def test_zero_row_table_keeps_schema(lake):
    ok(lake("lake.write", table="sales.empty", value=orders(0)))
    back = ok(lake("lake.read", table="sales.empty")).value
    assert back.num_rows == 0 and back.schema.field("amt").type == pa.decimal128(18, 2)


def test_append_and_overwrite_versions(lake):
    ok(lake("lake.write", table="sales.orders", value=orders()))
    assert ok(lake("lake.write", table="sales.orders", value=orders())).report["version"] == 1
    assert ok(lake("lake.read", table="sales.orders")).value.num_rows == 4
    out = ok(lake("lake.write", table="sales.orders", value=orders(1), mode="overwrite"))
    assert out.report["version"] == 2
    assert ok(lake("lake.read", table="sales.orders")).value.num_rows == 1
    assert ok(lake("lake.read", table="sales.orders", version=0)).value.num_rows == 2


def test_schema_mismatch_refused(lake):
    ok(lake("lake.write", table="sales.orders", value=orders()))
    assert code(lake("lake.write", table="sales.orders", value=pa.table({"x": [1]}))) == (
        "SCHEMA_MISMATCH"
    )


def test_overwrite_replaces_columns(lake):
    ok(lake("lake.write", table="sales.orders", value=orders()))
    new = pa.table({"x": pa.array([1, 2, 3], pa.int32())})
    out = ok(lake("lake.write", table="sales.orders", value=new, mode="overwrite"))
    assert out.report["version"] == 1
    assert ok(lake("lake.read", table="sales.orders")).value.select(["x"]).equals(new)
    old = ok(lake("lake.read", table="sales.orders", version=0)).value
    assert "amt" in old.column_names and old.num_rows == 2
    seen = ok(lake("lake.sql", sql="SELECT sum(x) AS s FROM sales.orders")).value.to_pylist()
    assert seen == [{"s": 6}]


def test_history_has_run_id(lake):
    first = ok(lake("lake.write", table="sales.orders", value=orders()))
    second = ok(lake("lake.write", table="sales.orders", value=orders()))
    commits = ok(lake("lake.history", table="sales.orders")).report["commits"]
    assert [c["version"] for c in commits] == [1, 0]
    assert commits[0]["run_id"] == second.result.run_id
    assert commits[1]["run_id"] == first.result.run_id


def test_tables_lists_and_ignores_non_tables(lake, home):
    ok(lake("lake.write", table="sales.orders", value=orders(3)))
    (home / "files/work/sales/notes").mkdir()
    (home / "files/work/sales/notes/readme.txt").write_text("x", encoding="utf-8")
    from deltalake import write_deltalake

    write_deltalake(str(home / "files/work/sales/Bad.Name"), orders())
    out = ok(lake("lake.tables"))
    rows = out.report["tables"]
    assert [r["table"] for r in rows] == ["sales.orders"]
    assert rows[0]["rows"] == 3 and rows[0]["bytes"] > 0 and rows[0]["scope"] == "work/sales"
    assert [w.code for w in out.result.warnings] == ["BAD_TABLE_NAME"]
    described = ok(lake("lake.describe", table="sales.orders")).report
    assert [c["name"] for c in described["columns"]] == ["id", "amt", "ts", "note"]
    assert described["columns"][1]["type"] == "decimal128(18, 2)"


def test_unknown_names(lake):
    assert code(lake("lake.read", table="nope.t")) == "LAKE_NOT_FOUND"
    assert code(lake("lake.read", table="sales.nope")) == "TABLE_NOT_FOUND"
    assert code(lake("lake.read", table="sales")) == "INVALID_PARAMS"
    assert code(lake("lake.write", table="sales.Bad", value=orders())) == "INVALID_PARAMS"
    assert code(lake("lake.write", table="sales.t", value=[1, 2])) == "INVALID_PARAMS"


def test_deleting_lake_scope_removes_tables(lake):
    ok(lake("lake.write", table="sales.orders", value=orders()))
    ok(lake("storage.delete", scope="work/sales"))
    assert ok(lake("lake.tables")).report["tables"] == []


def test_classification_blocked(lake):
    ok(lake("storage.create", scope="vault/hr", kind="lake", classification="confidential"))
    ok(lake("storage.create", scope="open", kind="lake", classification="internal"))
    ok(lake("lake.write", table="hr.staff", value=orders()))
    staff = ok(lake("lake.read", table="hr.staff")).value
    assert staff.schema.metadata[b"debox.classification"] == b"confidential"
    assert code(lake("lake.write", table="open.copy", value=staff)) == "CLASSIFICATION_BLOCKED"
    ok(lake("lake.write", table="open.copy", value=staff, allow_classification=True))
    ok(lake("lake.write", table="open.fresh", value=orders()))  # unstamped: not checked


def test_no_row_values_in_history(lake, home):
    ok(lake("lake.write", table="sales.orders", value=orders(note=SENTINEL)))
    ok(lake("lake.read", table="sales.orders"))
    con = sqlite3.connect(home / "state" / "registry.sqlite")
    try:
        for table in ("runs", "run_events"):
            for row in con.execute(f"SELECT * FROM {table}"):
                assert SENTINEL not in " ".join(str(v) for v in row)
    finally:
        con.close()


def test_cli_read_prints_a_preview(lake, home, capsys, monkeypatch):
    from debox.cli import main

    ok(lake("lake.write", table="sales.orders", value=orders(3)))
    monkeypatch.setenv("DEBOX_HOME", str(home))
    assert main(["lake", "read", "sales.orders", "--limit", "2"]) == 0
    out = capsys.readouterr().out
    assert "sales.orders" in out and out.count("2026-12-06") == 2
