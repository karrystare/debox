from __future__ import annotations

import csv
import sqlite3

import pytest

from tool_harness import load_util, run_util

sr = load_util("sqlrun")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(sr, "DEFAULT_ENV", tmp_path / "none")


def texts(script, engine):
    statements, _ = sr.split_sql(script, engine)
    return [s.sql for s in statements]


def test_split_respects_quotes_and_comments():
    script = (
        "-- header; not a statement\n"
        "select 'a;b', \"x;y\" from t; /* c;d */\n"
        "\n"
        "insert into t values ('it''s; fine');\n"
        "-- trailing comment only\n"
    )
    statements, _ = sr.split_sql(script, "postgres")
    assert [s.sql for s in statements] == [
        "-- header; not a statement\nselect 'a;b', \"x;y\" from t",
        "/* c;d */\n\ninsert into t values ('it''s; fine')",
    ]
    assert [s.line for s in statements] == [2, 4]


def test_split_postgres_dollar_bodies():
    script = (
        "create function f() returns int as $$ begin return 1; end; $$ language plpgsql;\n"
        "do $body$ begin perform 1; end $body$;\nselect 2;"
    )
    assert len(texts(script, "postgres")) == 3
    assert texts(script, "postgres")[0].endswith("language plpgsql")


def test_split_oracle_blocks_slash_and_sqlplus():
    script = (
        "SET DEFINE OFF\n"
        "PROMPT creating\n"
        "create table t (id number);\n"
        "create or replace procedure p as\nbegin\n  insert into t values (1);\nend;\n/\n"
        "begin\n  p;\n  p;\nend;\n/\n"
        "select * from t\n/\n"
        "SET TRANSACTION READ ONLY;\n"
    )
    statements, skipped = sr.split_sql(script, "oracle")
    assert skipped == [1, 2]
    assert [s.sql for s in statements] == [
        "create table t (id number)",
        "create or replace procedure p as\nbegin\n  insert into t values (1);\nend;",
        "begin\n  p;\n  p;\nend;",
        "select * from t",
        "SET TRANSACTION READ ONLY",
    ]
    assert [s.line for s in statements] == [3, 4, 9, 14, 16]


def test_split_tsql_go_batches():
    script = (
        "create procedure p as\nbegin\n  select 1;\n  select 2;\nend\nGO\n"
        "insert into t values (1); insert into t values (2);\ngo\n"
    )
    assert texts(script, "mssql") == [
        "create procedure p as\nbegin\n  select 1;\n  select 2;\nend",
        "insert into t values (1); insert into t values (2);",
    ]
    assert texts("select 1; select 2", "mssql") == ["select 1", "select 2"]


def test_split_mysql_delimiter():
    script = (
        "DELIMITER //\n"
        "create procedure p() begin select 1; select 2; end//\n"
        "DELIMITER ;\n"
        "select `a;b` from t;\n"
    )
    assert texts(script, "mysql") == [
        "create procedure p() begin select 1; select 2; end",
        "select `a;b` from t",
    ]


def test_split_sqlite_trigger():
    script = (
        "create trigger tr after insert on t begin\n  update t set n = 1;\n  select 2;\nend;\n"
        "select 3;"
    )
    assert texts(script, "sqlite") == [
        "create trigger tr after insert on t begin\n  update t set n = 1;\n  select 2;\nend",
        "select 3",
    ]


def db(tmp_path):
    path = tmp_path / "app.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE t (id INTEGER, name TEXT)")
    con.executemany("INSERT INTO t VALUES (?, ?)", [(i, f"n{i}") for i in range(1, 6)])
    con.commit()
    con.close()
    return path, {"SQLRUN_URL": f"sqlite:///{path.as_posix()}"}


def count(path, sql="SELECT count(*) FROM t"):
    con = sqlite3.connect(path)
    try:
        return con.execute(sql).fetchone()[0]
    finally:
        con.close()


SCRIPT = "insert into t values (9, 'x');\ncreate table u (a int);\nselect * from t order by id;"


def test_rolls_back_by_default(tmp_path, capsys):
    path, environ = db(tmp_path)
    code, data, _ = run_util(sr, ["--sql", SCRIPT], environ, capsys)
    assert code == 0, data
    result = data["result"]
    assert result["committed"] is False
    assert [s.get("affected") for s in result["statements"]][:1] == [1]
    assert result["statements"][2]["rows"] == 6
    assert all(s["ms"] >= 0 for s in result["statements"]) and result["ms"] >= 0
    assert count(path) == 5
    assert count(path, "SELECT count(*) FROM sqlite_master WHERE name = 'u'") == 0


def test_commit_keeps_changes(tmp_path, capsys):
    path, environ = db(tmp_path)
    code, data, _ = run_util(sr, ["--sql", SCRIPT, "--commit"], environ, capsys)
    assert code == 0 and data["result"]["committed"] is True
    assert count(path) == 6


def test_results_to_csv_with_max_rows(tmp_path, capsys):
    _, environ = db(tmp_path)
    out = tmp_path / "res"
    code, data, _ = run_util(
        sr,
        [
            "--sql",
            "select * from t order by id; select 1 as one",
            "--out",
            str(out),
            "--max-rows",
            "2",
        ],
        environ,
        capsys,
    )
    assert code == 0, data
    first = data["result"]["statements"][0]
    assert first["rows"] == 2 and first["truncated"] is True and first["files"] == ["001.csv"]
    with (out / "001.csv").open(encoding="utf-8", newline="") as handle:
        assert list(csv.reader(handle)) == [["id", "name"], ["1", "n1"], ["2", "n2"]]
    assert (out / "002.csv").read_text(encoding="utf-8").splitlines() == ["one", "1"]


def test_existing_results_folder_needs_force(tmp_path, capsys):
    _, environ = db(tmp_path)
    out = tmp_path / "res"
    out.mkdir()
    (out / "keep.txt").write_text("x", encoding="utf-8")
    code, data, _ = run_util(sr, ["--sql", "select 1", "--out", str(out)], environ, capsys)
    assert code == 2 and data["error"]["code"] == "OUTPUT_EXISTS"
    code, _, _ = run_util(sr, ["--sql", "select 1", "--out", str(out), "--force"], environ, capsys)
    assert code == 0 and not (out / "keep.txt").exists()


def test_stops_at_first_error_and_rolls_back(tmp_path, capsys):
    path, environ = db(tmp_path)
    script = tmp_path / "patch.sql"
    script.write_text("insert into t values (7, 'a');\n\nselect nope from t;\ndelete from t;\n",
                      encoding="utf-8")  # fmt: skip
    code, data, _ = run_util(sr, [str(script), "--commit"], environ, capsys)
    assert code == 1 and data["error"]["code"] == "STATEMENT_FAILED"
    assert "#2 (line 3)" in data["error"]["message"]
    assert len(data["result"]["statements"]) == 2 and data["result"]["committed"] is False
    assert count(path) == 5


def test_continue_runs_the_rest(tmp_path, capsys):
    path, environ = db(tmp_path)
    script = "insert into t values (7, 'a');\nselect nope from t;\ndelete from t where id = 1;"
    code, data, _ = run_util(sr, ["--sql", script, "--continue", "--commit"], environ, capsys)
    assert code == 1 and data["error"]["code"] == "SOME_FAILED"
    assert data["result"]["failed"] == 1 and data["result"]["committed"] is True
    assert count(path) == 5  # one added, one deleted


def test_dry_run_connects_to_nothing(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(sr, "connect", lambda *a: pytest.fail("must not connect"))
    environ = {"SQLRUN_URL": "oracle://u@h:1521/svc"}
    script = (
        "create table a (x number);\ncreate user bob identified by Hunter2x;\nselect 1 from dual;"
    )
    code, data, out = run_util(sr, ["--sql", script, "--dry-run"], environ, capsys)
    assert code == 0, data
    assert [s["line"] for s in data["result"]["statements"]] == [1, 2, 3]
    assert "Hunter2x" not in str(data)
    assert any("commits DDL on its own: statements #1, #2" in w for w in data["warnings"])


def test_transaction_statements_warned(tmp_path, capsys):
    _, environ = db(tmp_path)
    code, data, _ = run_util(sr, ["--sql", "select 1; commit;", "--dry-run"], environ, capsys)
    assert code == 0 and any("#2" in w for w in data["warnings"])


@pytest.mark.parametrize("script", ["", "-- only a comment\n/* and this */"])
def test_nothing_to_run(script, tmp_path, capsys):
    _, environ = db(tmp_path)
    code, data, _ = run_util(sr, ["--sql", script or " "], environ, capsys)
    assert code == 2 and data["error"]["code"] in ("NO_STATEMENTS", "MISSING_INPUT")


def test_missing_file(tmp_path, capsys):
    _, environ = db(tmp_path)
    code, data, _ = run_util(sr, [str(tmp_path / "nope.sql")], environ, capsys)
    assert code == 2 and data["error"]["code"] == "FILE_NOT_FOUND"


class FakeCursor:
    def __init__(self, con):
        self.con, self.description, self.rowcount = con, None, 1

    def execute(self, sql, params=None):
        self.con.log.append(sql)
        if "bad" in sql:
            raise RuntimeError('relation "bad" does not exist')

    def close(self):
        pass


class FakeCon:
    def __init__(self):
        self.log, self.ended = [], None

    def cursor(self):
        return FakeCursor(self)

    def commit(self):
        self.ended = "commit"

    def rollback(self):
        self.ended = "rollback"

    def close(self):
        pass


def test_postgres_continue_uses_savepoints(monkeypatch, capsys):
    con = FakeCon()
    monkeypatch.setattr(sr, "connect", lambda target, timeout: con)
    environ = {"SQLRUN_URL": "postgresql://u@h/db", "SQLRUN_PASSWORD": "pw-" + "s3cret"}
    code, data, _ = run_util(
        sr,
        [
            "--sql",
            "insert into a values (1); insert into bad values (2); update a set x = 1",
            "--continue",
        ],
        environ,
        capsys,
    )
    assert code == 1 and con.ended == "rollback"
    assert con.log == [
        "SAVEPOINT sqlrun_1", "insert into a values (1)", "RELEASE SAVEPOINT sqlrun_1",
        "SAVEPOINT sqlrun_2", "insert into bad values (2)", "ROLLBACK TO SAVEPOINT sqlrun_2",
        "SAVEPOINT sqlrun_3", "update a set x = 1", "RELEASE SAVEPOINT sqlrun_3",
    ]  # fmt: skip
    assert "s3cret" not in str(data)


def test_csv_lines_end_with_lf(tmp_path, capsys):
    _, environ = db(tmp_path)
    out = tmp_path / "res"
    code, _, _ = run_util(sr, ["--sql", "select 5 as total", "--out", str(out)], environ, capsys)
    assert code == 0 and (out / "001.csv").read_bytes() == b"total\n5\n"


def test_first_line_decodes_driver_bytes():
    exc = RuntimeError(208, b"Invalid object name 'x'.DB-Lib error message 20018\nGeneral error\n")
    assert sr.first_line(exc) == "208 Invalid object name 'x'.DB-Lib error message 20018"
    assert sr.first_line(RuntimeError("line one\nline two")) == "line one"
