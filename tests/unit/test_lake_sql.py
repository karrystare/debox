"""``lake.sql``: one DuckDB session over every lake table; scratch only on request."""

from __future__ import annotations

import subprocess
import sys

import pytest

pa = pytest.importorskip("pyarrow")
pytest.importorskip("deltalake")
pytest.importorskip("duckdb")

from test_lake import ok, orders  # noqa: E402  (tests/unit is on sys.path)

from debox.handlers import build_dispatcher  # noqa: E402
from debox.modules.database import AdapterRegistry  # noqa: E402


@pytest.fixture
def home(tmp_path):
    return tmp_path / "Công Việc home"


@pytest.fixture
def session(home):
    with build_dispatcher({"home": str(home)}, adapters=AdapterRegistry([])) as d:

        def call(op, value=None, **params):
            return d.dispatch(op, params, value=value)

        call.dispatcher = d
        yield call


def code(out):
    return out.result.errors[0].code


@pytest.fixture
def lakes(session):
    ok(session("storage.create", scope="work/sales", kind="lake"))
    ok(session("storage.create", scope="crm", kind="lake", classification="confidential"))
    ok(session("lake.write", table="sales.orders", value=orders(2)))
    customers = pa.table({"id": pa.array([0, 1], pa.int64()), "name": ["An", "Bình"]})
    ok(session("lake.write", table="crm.customer", value=customers))
    return session


def test_join_across_two_lakes(lakes):
    out = ok(
        lakes(
            "lake.sql",
            sql="SELECT o.id, c.name FROM sales.orders o JOIN crm.customer c USING (id) "
            "ORDER BY o.id",
        )
    )
    assert out.value.to_pylist() == [{"id": 0, "name": "An"}, {"id": 1, "name": "Bình"}]
    assert out.report["versions"] == {"sales.orders": 0, "crm.customer": 0}
    assert out.report["classification"] == "confidential"
    assert out.value.schema.metadata[b"debox.classification"] == b"confidential"


def test_timestamps_stay_utc(lakes, monkeypatch):
    monkeypatch.setenv("TZ", "Asia/Ho_Chi_Minh")
    out = ok(lakes("lake.sql", sql="SELECT ts FROM sales.orders"))
    assert out.value.schema.field("ts").type == pa.timestamp("us", "UTC")


def test_non_select_refused(lakes):
    out = lakes("lake.sql", sql="SELECT 1; DROP VIEW sales.orders")
    assert code(out) == "READ_ONLY_SQL"
    assert code(lakes("lake.sql", sql="CREATE TABLE t AS SELECT 1")) == "READ_ONLY_SQL"


def test_row_limit(lakes):
    assert code(lakes("lake.sql", sql="SELECT * FROM range(10)", max_rows=5)) == "ROW_LIMIT"
    assert ok(lakes("lake.sql", sql="SELECT * FROM range(5)", max_rows=5)).value.num_rows == 5


def test_reading_never_opens_scratch(lakes, home):
    ok(lakes("lake.sql", sql="SELECT * FROM sales.orders"))
    ok(lakes("lake.read", table="sales.orders"))
    assert not (home / "files/duckdb/debox.duckdb").exists()


def test_scratch_tables_persist(lakes, home):
    sql = "CREATE TABLE recent AS SELECT * FROM sales.orders"
    ok(lakes("lake.sql", sql=sql, scratch=True))
    lakes.dispatcher.shutdown()
    with build_dispatcher({"home": str(home)}, adapters=AdapterRegistry([])) as d:
        out = d.dispatch("lake.sql", {"sql": "SELECT count(*) AS n FROM scratch.recent"})
        assert out.value.to_pylist() == [{"n": 2}]
    from debox.storage.scope import Scope

    assert Scope(home, "duckdb").record()["classification"] == "confidential"


def test_scratch_busy(lakes, home):
    from debox.storage.scope import system_scope

    path = system_scope(home, "duckdb").root / "debox.duckdb"
    holder = subprocess.Popen(
        [
            sys.executable,
            "-c",
            f"import duckdb,time; c=duckdb.connect({str(path)!r}); "
            "print('ready', flush=True); time.sleep(60)",
        ],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout.readline().strip() == "ready"
        out = lakes("lake.sql", sql="CREATE TABLE t AS SELECT 1 AS x", scratch=True)
        assert code(out) == "SCRATCH_BUSY"
        assert ok(lakes("lake.sql", sql="SELECT count(*) FROM sales.orders")).value.num_rows == 1
    finally:
        holder.kill()
        holder.wait()


def test_refresh_sees_other_writes(lakes, home):
    assert ok(lakes("lake.sql", sql="SELECT * FROM sales.orders")).value.num_rows == 2
    with build_dispatcher({"home": str(home)}, adapters=AdapterRegistry([])) as other:
        other.dispatch("lake.write", {"table": "sales.orders"}, value=orders(2))
    assert ok(lakes("lake.sql", sql="SELECT * FROM sales.orders")).value.num_rows == 2
    assert "sales.orders" in ok(lakes("lake.refresh")).report["tables"]
    out = ok(lakes("lake.sql", sql="SELECT * FROM sales.orders"))
    assert out.value.num_rows == 4 and out.report["versions"] == {"sales.orders": 1}


def test_own_write_is_seen_at_once(lakes):
    ok(lakes("lake.sql", sql="SELECT 1"))
    ok(lakes("lake.write", table="sales.orders", value=orders(2)))
    assert ok(lakes("lake.sql", sql="SELECT * FROM sales.orders")).value.num_rows == 4


def test_no_extension_or_file_access(lakes, home, tmp_path):
    """Lakes are read through Arrow; DuckDB itself may not load extensions or touch files
    outside the scratch folder (no COPY TO, read_parquet or ATTACH elsewhere)."""
    table = home / "files" / "work" / "sales" / "orders"
    outside = str(tmp_path / "leak.csv")
    for sql in (
        f"SELECT * FROM delta_scan('{table}')",
        f"SELECT * FROM read_parquet('{table}/*.parquet')",
    ):
        assert code(lakes("lake.sql", sql=sql)) == "SQL_ERROR", sql
    for sql in (
        f"COPY (SELECT * FROM crm.customer) TO '{outside}'",
        f"ATTACH '{tmp_path / 'x.duckdb'}' AS x",
        "INSTALL delta",
        "SET enable_external_access = true",
    ):
        assert code(lakes("lake.sql", sql=sql, scratch=True)) == "READ_ONLY_SQL", sql
    assert (
        code(lakes("lake.sql", sql=f"CREATE TABLE t AS FROM read_csv('{outside}')", scratch=True))
        == "SQL_ERROR"
    )
    assert not (tmp_path / "leak.csv").exists()


def test_result_classified_fail_closed(lakes):
    """Any result carries the strictest level the session can reach: unqualified names in
    scratch mode, internal dataset names and scratch copies all resolve to lake data."""
    from debox.lake.core import classification_of

    ok(lakes("lake.sql", sql="CREATE TABLE cp AS SELECT * FROM crm.customer", scratch=True))
    for sql, scratch in (
        ("SELECT * FROM scratch.cp", False),
        ("SELECT * FROM customer", True),
        ("SELECT 1 AS x", False),
    ):
        out = ok(lakes("lake.sql", sql=sql, scratch=scratch))
        assert classification_of(out.value) == "confidential", sql
        assert out.report["classification"] == "confidential"
    ok(lakes("storage.create", scope="pub", kind="lake", classification="public"))
    t = ok(lakes("lake.sql", sql="SELECT * FROM scratch.cp")).value
    assert code(lakes("lake.write", table="pub.leak", value=t)) == "CLASSIFICATION_BLOCKED"


def test_sql_error_keeps_values_out_of_history(lakes, home):
    import sqlite3

    customers = pa.table({"id": pa.array([5, 6], pa.int64()), "name": ["O'Brien", "Zed"]})
    ok(lakes("lake.write", table="crm.customer", value=customers))
    for sql in (
        "SELECT CAST(name AS INT) FROM crm.customer",
        "SELECT strptime(name, '%Y') FROM crm.customer",
        "SELECT error(name) FROM crm.customer",
        "SELECT CAST(name AS DATE) FROM crm.customer WHERE id = 5",
    ):
        out = lakes("lake.sql", sql=sql)
        assert code(out) == "SQL_ERROR", sql
        for value in ("Bình", "An", "Brien", "Zed"):
            assert value not in out.result.errors[0].message, (sql, out.result.errors[0].message)
    rows = repr(
        sqlite3.connect(home / "state" / "registry.sqlite").execute("SELECT * FROM runs").fetchall()
    )
    for value in ("Bình", "Brien", "Zed"):
        assert value not in rows
    # errors about the SQL itself keep their text, so they can be fixed
    out = lakes("lake.sql", sql="SELECT nme FROM crm.customer")
    assert "nme" in out.result.errors[0].message


def test_scratch_cannot_change_lake_views(lakes):
    out = lakes(
        "lake.sql",
        sql="DROP VIEW memory.sales.orders; CREATE VIEW memory.sales.orders AS SELECT 999 AS id",
        scratch=True,
    )
    assert code(out) == "LAKE_VIEWS_CHANGED"
    rows = ok(lakes("lake.sql", sql="SELECT id FROM sales.orders ORDER BY id")).value.to_pylist()
    assert rows == [{"id": 0}, {"id": 1}]


def test_failed_scratch_batch_still_raises_classification(lakes, home):
    from debox.storage.scope import Scope

    out = lakes(
        "lake.sql",
        sql="CREATE TABLE cp AS SELECT * FROM crm.customer; SELECT * FROM nope",
        scratch=True,
    )
    assert code(out) == "SQL_ERROR"
    assert Scope(home, "duckdb").classification() == "confidential"


def test_broken_table_is_skipped(lakes, home):
    (home / "files" / "work" / "sales" / "broken" / "_delta_log").mkdir(parents=True)
    out = ok(lakes("lake.refresh"))
    out = ok(lakes("lake.sql", sql="SELECT count(*) AS n FROM sales.orders"))
    assert out.value.to_pylist() == [{"n": 2}]
    assert any(w.code == "BAD_TABLE" for w in out.result.warnings)
    tables = ok(lakes("lake.tables"))
    assert [r["table"] for r in tables.report["tables"]] == ["crm.customer", "sales.orders"]
    assert any(w.code == "BAD_TABLE" for w in tables.result.warnings)
    assert any(w.code == "BAD_TABLE" for w in ok(lakes("lake.refresh")).result.warnings)


def test_reading_scratch_does_not_lock_it(home, lakes):
    def other():
        return build_dispatcher({"home": str(home)}, adapters=AdapterRegistry([]))

    with other() as writer:
        ok(writer.dispatch("lake.sql", {"sql": "CREATE TABLE t AS SELECT 1 AS x", "scratch": True}))
    out = ok(lakes("lake.sql", sql="SELECT * FROM scratch.t"))  # this session keeps running
    assert out.value.num_rows == 1
    with other() as writer:
        ok(writer.dispatch("lake.sql", {"sql": "INSERT INTO t VALUES (2)", "scratch": True}))
        busy = lakes("lake.sql", sql="SELECT * FROM scratch.t")  # while the writer holds it
        assert code(busy) == "SCRATCH_BUSY"
