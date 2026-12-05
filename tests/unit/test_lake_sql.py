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


def test_no_delta_extension_loaded(lakes):
    out = ok(lakes("lake.sql", sql="SELECT extension_name FROM duckdb_extensions() WHERE loaded"))
    assert "delta" not in [r["extension_name"] for r in out.value.to_pylist()]


def test_reserved_alias_refused(lakes):
    assert code(lakes("storage.mark", scope="work/sales", alias="main")) == "INVALID_PARAMS"


def test_cli_sql(lakes, home, capsys, monkeypatch):
    from debox.cli import main

    monkeypatch.setenv("DEBOX_HOME", str(home))
    assert main(["lake", "sql", "SELECT name FROM crm.customer ORDER BY id", "--limit", "1"]) == 0
    out = capsys.readouterr().out
    assert "An" in out and "Bình" not in out
