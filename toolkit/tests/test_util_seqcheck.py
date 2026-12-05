from __future__ import annotations

import sqlite3

import pytest

from tool_harness import load_util, run_util

sq = load_util("seqcheck")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(sq, "DEFAULT_ENV", tmp_path / "none")


def sqlite_db(path, near=False):
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE a (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT)")
    con.execute("CREATE TABLE b (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT)")
    con.execute("INSERT INTO a (v) VALUES ('x')")
    start = 9223372036854775000 if near else 10
    con.execute(f"INSERT INTO b (id, v) VALUES ({start}, 'y')")
    con.commit()
    con.close()
    return {"SEQCHECK_URL": f"sqlite:///{path.as_posix()}"}


def test_sqlite_ok_and_near(tmp_path, capsys):
    code, data, _ = run_util(sq, ["--all"], sqlite_db(tmp_path / "ok.db"), capsys)
    assert code == 0, data
    assert {s["name"]: s["current"] for s in data["result"]["sequences"]} == {"a": 1, "b": 10}
    code, data, _ = run_util(sq, [], sqlite_db(tmp_path / "near.db", near=True), capsys)
    assert code == 1 and data["error"]["code"] == "NEAR_LIMIT" and data["result"]["near"] == 1


def test_sqlite_without_autoincrement(tmp_path, capsys):
    path = tmp_path / "plain.db"
    sqlite3.connect(path).execute("CREATE TABLE t (id INTEGER PRIMARY KEY)").connection.close()
    code, data, _ = run_util(sq, [], {"SEQCHECK_URL": f"sqlite:///{path.as_posix()}"}, capsys)
    assert code == 0 and data["result"]["sequences"] == []


@pytest.mark.parametrize(
    ("row", "engine", "percent"),
    [
        (("s", "up", "sequence", 50, 1, 101, 1, "N", None), "oracle", 49.0),
        (("s", "down", "sequence", 26, 1, 101, -1, "N", None), "oracle", 75.0),
        (("s", "new", "sequence", None, 1, 100, 1, False, None), "postgres", 0.0),
        (("s", "t.id", "auto_increment", 2000000000, 1, None, 1, "N", "int(11)"), "mysql", 93.13),
        (("s", "t.id", "auto_increment", 200, 1, None, 1, "N", "tinyint unsigned"), "mysql", 78.35),
        (("s", "t.id", "identity", 250, 250, None, 1, 0, "tinyint(3)"), "mssql", 98.04),
        (("s", "t.id", "identity", 99990, 1, None, 1, 0, "decimal(5)"), "mssql", 99.99),
    ],
)  # fmt: skip
def test_usage(row, engine, percent):
    assert sq.usage(row, engine)["percent"] == percent


def test_cycling_is_listed_not_failed(monkeypatch, capsys):
    rows = [("APP", "LOOP_SEQ", "sequence", 99, 1, 100, 1, "Y", None),
            ("APP", "FULL_SEQ", "sequence", 95, 1, 100, 1, "N", None)]  # fmt: skip

    class Cur:
        def execute(self, sql, params=None):
            self.sql, self.params = sql, params

        def fetchall(self):
            return rows if "all_sequences" in self.sql else [("APP",)]

        def close(self):
            pass

    class Con:
        def cursor(self):
            return Cur()

        def close(self):
            pass

    monkeypatch.setattr(sq, "connect", lambda target, timeout: Con())
    code, data, out = run_util(sq, [], {"SEQCHECK_URL": "oracle://app@h/svc"}, capsys)
    assert code == 1 and data["result"]["near"] == 1
    assert {s["name"]: s["cycle"] for s in data["result"]["sequences"]} == {
        "LOOP_SEQ": True, "FULL_SEQ": False}  # fmt: skip


def test_mysql_literal_percent_survives_binding():
    sql = sq.SEQUENCE_SQL["mysql"][0]
    bound = sq.bind("mysql", sql)
    assert "'%%auto_increment%%'" in bound and bound.endswith("lower(%s)")
    assert (bound.replace("%s", "'app'") % ()).count("'%auto_increment%'") == 1


def test_bad_settings(tmp_path, capsys):
    assert run_util(sq, [], {}, capsys)[1]["error"]["code"] == "MISSING_SETTING"
    environ = sqlite_db(tmp_path / "x.db")
    assert run_util(sq, ["--warn", "0"], environ, capsys)[1]["error"]["code"] == "BAD_SETTING"
