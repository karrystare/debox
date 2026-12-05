"""``db.dump`` over a SQLite file: scope layout, dump.json, partial, resume, publish, attach."""

from __future__ import annotations

import json
import sqlite3

import pytest

import debox
from debox.contracts import Status

pq = pytest.importorskip("pyarrow.parquet")
pytest.importorskip("duckdb")


@pytest.fixture
def run(tmp_path):
    path = tmp_path / "src.db"
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE cust_a (id INTEGER PRIMARY KEY, name TEXT);
        CREATE TABLE cust_b (id INTEGER, amount DECIMAL(10,2));
        CREATE TABLE other (x INTEGER);
        INSERT INTO cust_a VALUES (1, 'An'), (2, 'Bình');
        INSERT INTO cust_b VALUES (1, 1.25);
        INSERT INTO other VALUES (1);
        """
    )
    con.commit()
    con.close()
    home = tmp_path / "home"

    def run(operation, **params):
        base = {"platform": "sqlite", "path": str(path)} if operation.startswith("db.") else {}
        return debox.run(operation, {**base, **params}, settings={"home": str(home)})

    run.home, run.db = home, path
    return run


def test_dump_layout_ddl_and_attach(run):
    out = run("db.dump", schema="main", include=["CUST*"], with_ddl=True, jobs=2)
    assert out.result.status is Status.SUCCESS, out.result.errors
    root = run.home / "files" / out.report["scope"]
    assert out.report["scope"].startswith("dumps/sqlite/")
    document = json.loads((root / "dump.json").read_text())
    tables = {t["table"]: t for t in document["tables"]}
    assert sorted(tables) == ["cust_a", "cust_b"]
    assert tables["cust_a"]["rows"] == 2 and tables["cust_a"]["ddl"] == "main/cust_a/ddl.sql"
    assert tables["cust_b"]["columns"][1]["native_type"] == "DECIMAL(10,2)"
    assert "CREATE TABLE cust_a" in (root / "main/cust_a/ddl.sql").read_text()
    assert pq.read_table(root / "main/cust_a/part-0000.parquet").num_rows == 2
    assert run("ws.create", workspace="w").result.status is Status.SUCCESS
    out = run("ws.attach", workspace="w", scope=out.report["scope"], as_schema="legacy")
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert out.report["views"] == ["legacy.cust_a", "legacy.cust_b"]
    rows = run("ws.sql", workspace="w", sql="SELECT count(*) AS n FROM legacy.cust_a")
    assert rows.report["rows"] == [{"n": 2}]
    rows = run("ws.attach", workspace="w", all=True)
    assert rows.result.status is Status.SUCCESS, rows.result.errors


def test_failed_table_is_partial_then_resume_and_publish(run):
    con = sqlite3.connect(run.db)
    con.execute("INSERT INTO cust_b VALUES (2, 1.005)")  # does not fit DECIMAL(10,2)
    con.commit()
    con.close()
    first = run("db.dump", schema="main")
    assert first.result.status is Status.PARTIAL
    assert first.report["failed"] == ["cust_b"]
    con = sqlite3.connect(run.db)
    con.execute("DELETE FROM cust_b WHERE id = 2")
    con.commit()
    con.close()
    again = run("db.dump", schema="main", resume=first.result.run_id, publish=True)
    assert again.result.status is Status.SUCCESS, again.result.errors
    assert again.report["scope"] == first.report["scope"]
    assert again.report["skipped"] == ["cust_a", "other"]
    assert len(again.report["published"]) == 3
    shown = run("dataset.show", dataset="main.cust_b")
    assert shown.result.status is Status.SUCCESS
    assert shown.report["versions"][0]["row_count"] == 1
