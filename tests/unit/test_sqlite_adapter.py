"""SQLite platform: storage-class typing, scope paths, read-only files and DDL order."""

from __future__ import annotations

import sqlite3
from decimal import Decimal
from pathlib import Path

import pytest

import debox
from debox.contracts import Status
from debox.storage import open_scope

pq = pytest.importorskip("pyarrow.parquet")


@pytest.fixture
def db(tmp_path):
    home = tmp_path / "home"
    path = open_scope(home, "inbox", create=True).path("legacy.db")
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE parent (id INTEGER PRIMARY KEY);
        CREATE TABLE child (id INTEGER, parent_id INTEGER REFERENCES parent, code,
          price DECIMAL(10,2), raw BLOB);
        CREATE INDEX child_ix ON child (parent_id);
        INSERT INTO child VALUES (1, NULL, 7, 1.25, x'00ff'), (2, NULL, 'x', 3, NULL);
        """
    )
    con.commit()
    con.close()

    def run(operation, **params):
        params = {"platform": "sqlite", "path": "scope:inbox/legacy.db", **params}
        return debox.run(operation, params, settings={"home": str(home)})

    run.path, run.home = path, home
    return run


def test_mixed_storage_classes_become_text_with_a_warning(db):
    before = db.path.read_bytes()
    out = db("db.extract", table="child", dataset="child")
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert [w.code for w in out.result.warnings] == ["SQLITE_MIXED_TYPES"]
    table = pq.read_table(Path(out.report["path"]) / "part-0000.parquet")
    assert table.column("code").to_pylist() == ["7", "x"]
    assert table.column("price").to_pylist() == [Decimal("1.25"), Decimal("3.00")]
    assert table.column("raw").to_pylist() == [b"\x00\xff", None]
    assert db.path.read_bytes() == before  # opened read-only


def test_a_decimal_that_would_round_fails(db):
    con = sqlite3.connect(db.path)
    con.execute("INSERT INTO child (id, price) VALUES (3, 1.005)")
    con.commit()
    con.close()
    out = db("db.extract", table="main.child", dataset="child", columns=["price"])
    assert out.result.status is Status.FAILED


def test_connection_test_and_ddl_order(db):
    out = db("db.connection_test")
    stages = {s["name"]: s["status"] for s in out.report["stages"]}
    assert stages == {
        "login": "passed",
        "round_trip": "passed",
        "unicode": "passed",
        "integrity": "passed",
    }
    out = db("db.ddl", dataset="ddl")
    assert out.result.status is Status.SUCCESS, out.result.errors
    version = db.home / "datasets/ddl" / out.report["version_id"]
    order = (version / "order.txt").read_text().split()
    names = [p.rsplit("/", 1)[1].removesuffix(".sql") for p in order]
    assert names.index("parent") < names.index("child") < names.index("child_ix")
    text = "".join((version / p).read_text() for p in order)
    assert "CREATE TABLE parent" in text and "CREATE INDEX child_ix" in text


def test_missing_and_bad_files(db, tmp_path):
    out = db("db.connection_test", path=str(tmp_path / "nope.db"))
    assert out.result.errors[0].code == "SQLITE_FILE_NOT_FOUND"
    (tmp_path / "text.db").write_text("not a database at all, just text" * 10)
    out = db("db.connection_test", path=str(tmp_path / "text.db"))
    assert out.result.errors[0].code == "SQLITE_NOT_A_DATABASE"
