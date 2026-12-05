from __future__ import annotations

import json
import sqlite3

import pytest

from tool_harness import load_util, run_util

ex = load_util("explain")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(ex, "DEFAULT_ENV", tmp_path / "none")


def sqlite_env(tmp_path):
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, customer INTEGER, total REAL)")
    con.execute("CREATE TABLE lines (order_id INTEGER, sku TEXT)")
    con.execute("CREATE INDEX lines_order ON lines (order_id)")
    con.close()
    return {"EXPLAIN_URL": f"sqlite:///{path.as_posix()}"}


def test_sqlite_tree_and_flags(tmp_path, capsys):
    sql = "select o.id, l.sku from orders o join lines l on l.order_id = o.id where o.total > 5"
    code, data, _ = run_util(ex, ["--sql", sql], sqlite_env(tmp_path), capsys)
    assert code == 0, data
    plan = data["result"]["plan"]
    # SQLite picks which side to scan; one side is scanned, the other searched by key.
    assert any(line.strip().startswith("SEARCH") for line in plan)
    scans = [line.strip() for line in plan if line.strip().startswith("SCAN")]
    assert data["result"]["flags"] == [f"full scan: {scan}" for scan in scans] and scans


def test_statement_from_file_is_not_executed(tmp_path, capsys):
    environ = sqlite_env(tmp_path)
    query = tmp_path / "q.sql"
    query.write_text("-- remove old\nDELETE FROM orders WHERE id < 10;\n", encoding="utf-8")
    con = sqlite3.connect(tmp_path / "a.db")
    con.execute("INSERT INTO orders VALUES (1, 1, 1)")
    con.commit()
    code, data, _ = run_util(ex, [str(query)], environ, capsys)
    assert code == 0, data
    assert con.execute("SELECT count(*) FROM orders").fetchone()[0] == 1


@pytest.mark.parametrize(
    "sql", ["drop table orders", "select 1; delete from orders", "  ", "grant select on t to x"]
)
def test_refused_before_connecting(sql, capsys, monkeypatch):
    monkeypatch.setattr(ex, "connect", lambda *a: pytest.fail("must not connect"))
    code, data, _ = run_util(ex, ["--sql", sql], {"EXPLAIN_URL": "postgresql://u@h/db"}, capsys)
    assert code == 2 and data["error"]["code"] in ("BAD_SQL", "MISSING_INPUT")


class FakeCursor:
    def __init__(self, con):
        self.con, self.sets, self.description = con, [], None

    def execute(self, sql, params=None):
        self.con.log.append(sql)
        answer = self.con.answer(sql)
        if isinstance(answer, Exception):
            raise answer
        self.sets, self.last = answer, sql

    def fetchall(self):
        if self.last.startswith("EXPLAIN PLAN"):  # like oracledb: no rows to fetch
            raise RuntimeError("DPY-1003: the executed statement does not return rows")
        return self.sets.pop(0) if self.sets else []

    def nextset(self):
        return bool(self.sets)

    def close(self):
        pass


class FakeCon:
    def __init__(self, answer):
        self.answer, self.log, self.rolled_back = answer, [], False

    def cursor(self):
        return FakeCursor(self)

    def rollback(self):
        self.rolled_back = True

    def close(self):
        pass


PG_PLAN = [
    {
        "Plan": {
            "Node Type": "Hash Join",
            "Total Cost": 120.5,
            "Plan Rows": 40,
            "Hash Cond": "(l.order_id = o.id)",
            "Plans": [
                {
                    "Node Type": "Seq Scan",
                    "Relation Name": "lines",
                    "Total Cost": 30,
                    "Plan Rows": 2000,
                },
                {
                    "Node Type": "Index Scan",
                    "Relation Name": "orders",
                    "Index Name": "orders_pkey",
                    "Total Cost": 8,
                    "Plan Rows": 1,
                },
            ],
        }
    }
]


def run_fake(monkeypatch, capsys, url, answer, sql="select 1 from t"):
    con = FakeCon(answer)
    monkeypatch.setattr(ex, "connect", lambda target, timeout: con)
    code, data, _ = run_util(ex, ["--sql", sql], {"EXPLAIN_URL": url}, capsys)
    return con, code, data


def test_postgres_json_tree(monkeypatch, capsys):
    con, code, data = run_fake(monkeypatch, capsys, "postgresql://u@h/db",
                               lambda sql: [[(json.dumps(PG_PLAN),)]])  # fmt: skip
    assert code == 0, data
    assert data["result"]["plan"][0] == "-> Hash Join (cost=120.5 rows=40)"
    assert data["result"]["plan"][2] == "  -> Seq Scan on lines (cost=30 rows=2000)"
    assert data["result"]["flags"] == ["full scan: -> Seq Scan on lines (cost=30 rows=2000)"]
    assert con.log == ["EXPLAIN (FORMAT JSON) select 1 from t"]


def test_mysql_tree_and_mariadb_fallback(monkeypatch, capsys):
    tree = "-> Filter: (t.a = 1)  (cost=1 rows=1)\n    -> Table scan on t  (cost=1 rows=10)"
    _, code, data = run_fake(monkeypatch, capsys, "mysql://u@h/db", lambda sql: [[(tree,)]])
    assert code == 0 and len(data["result"]["flags"]) == 1

    def maria(sql):
        if "FORMAT=TREE" in sql:
            return RuntimeError("You have an error in your SQL syntax")
        return [[(1, "SIMPLE", "t", None, "ALL", None, None, None, None, 10, 100.0, "Using where")]]

    _, code, data = run_fake(monkeypatch, capsys, "mysql://u@h/db", maria)
    assert code == 0 and data["result"]["plan"][0].startswith("id=1 select_type=SIMPLE table=t")
    assert data["result"]["flags"] and "type=ALL" in data["result"]["flags"][0]


def test_mssql_showplan_wraps_statement(monkeypatch, capsys):
    def answer(sql):
        if sql.startswith("SET"):
            return []
        return [[("select 1 from t",)], [("  |--Table Scan(OBJECT:([db].[dbo].[t]))",)]]

    con, code, data = run_fake(monkeypatch, capsys, "mssql://u@h/db", answer)
    assert code == 0, data
    assert con.log == ["SET SHOWPLAN_TEXT ON", "select 1 from t", "SET SHOWPLAN_TEXT OFF"]
    assert data["result"]["plan"] == ["  |--Table Scan(OBJECT:([db].[dbo].[t]))"]


def test_oracle_explain_plan_rolls_back(monkeypatch, capsys):
    def answer(sql):
        if sql.startswith("EXPLAIN PLAN"):
            return []
        return [[("| 0 | SELECT STATEMENT  |",), ("|*1 |  TABLE ACCESS FULL| T |",)]]

    con, code, data = run_fake(monkeypatch, capsys, "oracle://u@h/svc", answer)
    assert code == 0, data
    assert con.log[0].startswith("EXPLAIN PLAN SET STATEMENT_ID = 'kit") and con.rolled_back
    assert "DBMS_XPLAN.DISPLAY" in con.log[1] and len(data["result"]["flags"]) == 1


def test_settings(tmp_path, capsys):
    assert run_util(ex, [], {}, capsys)[1]["error"]["code"] == "MISSING_INPUT"
    assert run_util(ex, [str(tmp_path / "no.sql")], {}, capsys)[1]["error"]["code"] == \
        "FILE_NOT_FOUND"  # fmt: skip
    assert run_util(ex, ["--sql", "select 1"], {}, capsys)[1]["error"]["code"] == \
        "MISSING_SETTING"  # fmt: skip
