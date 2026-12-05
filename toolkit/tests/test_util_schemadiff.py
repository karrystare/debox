from __future__ import annotations

import sqlite3

import pytest

from tool_harness import load_util, run_util

sd = load_util("schemadiff")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(sd, "DEFAULT_ENV", tmp_path / "none")


def database(path, ddl):
    con = sqlite3.connect(path)
    con.executescript(ddl)
    con.close()
    return f"sqlite:///{path.as_posix()}"


SOURCE = """
CREATE TABLE orders (id INTEGER PRIMARY KEY, name VARCHAR(50) NOT NULL, amount NUMERIC(10,2),
                     note TEXT);
CREATE TABLE gone (id INTEGER);
"""
TARGET = """
CREATE TABLE orders (id INTEGER PRIMARY KEY, name VARCHAR(80), amount NUMERIC(10,2),
                     extra INTEGER);
CREATE TABLE added (id INTEGER);
"""


def test_sqlite_differences(tmp_path, capsys):
    environ = {"SCHEMADIFF_SOURCE": database(tmp_path / "s.db", SOURCE),
               "SCHEMADIFF_TARGET": database(tmp_path / "t.db", TARGET)}  # fmt: skip
    code, data, _ = run_util(sd, [], environ, capsys)
    assert code == 1 and data["error"]["code"] == "DIFFERENT"
    kinds = {(d["table"], d["column"], d["kind"]) for d in data["result"]["differences"]}
    assert kinds == {
        ("added", None, "table missing on source"),
        ("gone", None, "table missing on target"),
        ("orders", "name", "type differs"),
        ("orders", "name", "nullability differs"),
        ("orders", "note", "column missing on target"),
        ("orders", "extra", "column missing on source"),
    }
    code, data, _ = run_util(sd, ["--tables", "orders", "--ignore-nullability"], environ, capsys)
    assert {d["kind"] for d in data["result"]["differences"]} == {
        "type differs", "column missing on target", "column missing on source"}  # fmt: skip


def test_identical_exits_0(tmp_path, capsys):
    environ = {"SCHEMADIFF_SOURCE": database(tmp_path / "s.db", SOURCE),
               "SCHEMADIFF_TARGET": database(tmp_path / "t.db", SOURCE)}  # fmt: skip
    code, data, _ = run_util(sd, [], environ, capsys)
    assert code == 0 and data["result"]["differences"] == []


def ora(name, typ, length=None, precision=None, scale=None, nullable="Y"):
    return sd.make_column("oracle", ("T", name, typ, length, precision, scale, nullable, 1))


def pg(name, typ, length=None, precision=None, scale=None, nullable="YES"):
    return sd.make_column("postgres", ("t", name, typ, length, precision, scale, nullable, 1))


@pytest.mark.parametrize(
    ("left", "right", "expected"),
    [
        (ora("c", "VARCHAR2", 50), pg("c", "character varying", 50), []),
        (ora("c", "VARCHAR2", 50), pg("c", "character varying", 40), ["type"]),
        (ora("c", "NUMBER", 0, 10, 0), pg("c", "bigint", None, 64, 0), []),
        (ora("c", "NUMBER", 0, 12, 2), pg("c", "numeric", None, 12, 2), []),
        (ora("c", "NUMBER", 0, 12, 2), pg("c", "numeric", None, 12, 4), ["type"]),
        (ora("c", "DATE", 7), pg("c", "timestamp without time zone"), []),
        (ora("c", "DATE", 7), pg("c", "date"), ["type"]),
        (ora("c", "TIMESTAMP(6)", 0), pg("c", "timestamp with time zone"), []),
        (ora("c", "CLOB", 0), pg("c", "text"), []),
        (ora("c", "BLOB", 0), pg("c", "bytea"), []),
        (ora("c", "BINARY_DOUBLE", 0), pg("c", "double precision", None, 53), []),
        (ora("c", "VARCHAR2", 5, nullable="N"), pg("c", "character varying", 5), ["nullability"]),
    ],
)  # fmt: skip
def test_cross_engine_families(left, right, expected):
    assert sd.column_differences(("oracle", "postgres"), left, right, True) == expected


def test_same_engine_compares_names():
    a = sd.make_column("mysql", ("t", "c", "int", None, 10, 0, "YES", 1))
    b = sd.make_column("mysql", ("t", "c", "bigint", None, 19, 0, "YES", 1))
    assert sd.column_differences(("mysql", "mysql"), a, b, True) == ["type"]
    c = sd.make_column("mssql", ("t", "c", "varchar", -1, None, None, "YES", 1))
    d = sd.make_column("postgres", ("t", "c", "text", None, None, None, "YES", 1))
    assert sd.column_differences(("mssql", "postgres"), c, d, True) == []


class FakeCursor:
    def __init__(self, log, rows):
        self.log, self.rows = log, rows

    def execute(self, sql, params=None):
        self.log.append((sql, params))

    def fetchall(self):
        return self.rows

    def close(self):
        pass


class FakeCon:
    def __init__(self, rows):
        self.log, self.rows = [], rows

    def cursor(self):
        return FakeCursor(self.log, self.rows)


def test_catalog_queries_bind_the_schema():
    rows = [("ORDERS", "ID", "NUMBER", 0, 10, 0, "N", 1)]
    con = FakeCon(rows)
    tables = sd.read_schema(con, "oracle", "SALES")
    assert tables["orders"]["id"].nullable is False
    sql, params = con.log[0]
    assert "all_tab_columns" in sql and sql.endswith("c.owner = :1") and params == ("SALES",)
    for engine in ("postgres", "mysql", "mssql"):
        con = FakeCon([])
        sd.read_schema(con, engine, "app")
        sql, params = con.log[0]
        assert "lower(c.table_schema) = lower(%s)" in sql and params == ("app",)


def test_missing_settings(capsys):
    code, data, _ = run_util(sd, [], {}, capsys)
    assert code == 2 and data["error"]["code"] == "MISSING_SETTING"
