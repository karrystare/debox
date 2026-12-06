from __future__ import annotations

import sqlite3

import pytest

from tool_harness import load_util, run_util

lt = load_util("loadtable")
CSV = 'id,ten,ngay,tien\n1,Nguyễn An,2026-01-02,12.50\n2,"Trần, B",2026-02-03,7\n3,Lê C,,1\n'


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(lt, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "t.db"
    sqlite3.connect(path).close()
    return path


def env_for(db, **extra):
    return {"LOADTABLE_URL": f"sqlite:///{db.as_posix()}", **extra}


def write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def rows(db, sql):
    with sqlite3.connect(db) as con:
        return con.execute(sql).fetchall()


def test_create_then_append_then_truncate(tmp_path, db, capsys):
    data = write(tmp_path, "c.csv", CSV)
    code, out, _ = run_util(lt, [data, "--table", "khach", "--create"], env_for(db), capsys)
    assert code == 0, out["error"]
    assert out["result"]["loaded"] == 3 and "CREATE TABLE khach" in out["result"]["create"]
    assert rows(db, "SELECT ten, ngay, tien FROM khach ORDER BY id")[1] == (
        "Trần, B",
        "2026-02-03",
        7.0,
    )
    assert run_util(lt, [data, "--table", "khach"], env_for(db), capsys)[0] == 0
    assert rows(db, "SELECT count(*) FROM khach") == [(6,)]
    assert run_util(lt, [data, "--table", "khach", "--truncate"], env_for(db), capsys)[0] == 0
    assert rows(db, "SELECT count(*) FROM khach") == [(3,)]


def test_dry_run_writes_nothing(tmp_path, db, capsys):
    data = write(tmp_path, "c.csv", CSV)
    code, out, _ = run_util(lt, [data, "--table", "khach", "--dry-run"], env_for(db), capsys)
    assert code == 0 and out["result"]["loaded"] == 0 and out["result"]["file_rows"] == 3
    assert rows(db, "SELECT count(*) FROM sqlite_master") == [(0,)]


def test_missing_table_needs_create(tmp_path, db, capsys):
    data = write(tmp_path, "c.csv", CSV)
    code, out, _ = run_util(lt, [data, "--table", "khach"], env_for(db), capsys)
    assert code == 2 and out["error"]["code"] == "NO_TABLE"


def test_columns_matched_by_name_map_and_skip(tmp_path, db, capsys):
    with sqlite3.connect(db) as con:
        con.execute('CREATE TABLE t ("ID" INTEGER, full_name TEXT, other TEXT)')
    data = write(tmp_path, "c.csv", CSV)
    code, out, _ = run_util(lt, [data, "--table", "t", "--map", "ten=full_name"], env_for(db),
                            capsys)  # fmt: skip
    assert code == 2 and out["error"]["code"] == "COLUMNS" and "ngay" in out["error"]["message"]
    code, out, _ = run_util(lt, [data, "--table", "t", "--map", "ten=full_name", "--skip-extra"],
                            env_for(db), capsys)  # fmt: skip
    assert code == 0 and out["result"]["columns"] == ["ID", "full_name"]
    assert rows(db, "SELECT * FROM t ORDER BY 1")[0] == (1, "Nguyễn An", None)


def test_a_refused_batch_keeps_nothing(tmp_path, db, capsys):
    with sqlite3.connect(db) as con:
        con.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, ten TEXT NOT NULL)")
    data = write(tmp_path, "c.csv", "id,ten\n1,a\n2,b\n2,dup\n")
    code, out, _ = run_util(lt, [data, "--table", "t"], env_for(db, LOADTABLE_BATCH="1"), capsys)
    assert code == 1 and out["error"]["code"] == "LOAD_FAILED"
    assert "Rows 3-3" in out["error"]["message"] and "dup" not in out["error"]["message"]
    assert rows(db, "SELECT count(*) FROM t") == [(0,)]


def test_parquet_and_json_lines(tmp_path, db, capsys):
    duckdb = pytest.importorskip("duckdb")
    parquet = tmp_path / "p.parquet"
    duckdb.sql("SELECT 1 AS id, 'x' AS v UNION ALL SELECT 2, 'y'").write_parquet(str(parquet))
    code, out, _ = run_util(lt, [str(parquet), "--table", "p", "--create"], env_for(db), capsys)
    assert code == 0 and out["result"]["loaded"] == 2
    lines = write(tmp_path, "j.jsonl", '{"id": 1, "v": "a"}\n{"id": 2, "v": "b"}\n')
    code, out, _ = run_util(lt, [lines, "--table", "p"], env_for(db), capsys)
    assert code == 0 and rows(db, "SELECT count(*) FROM p") == [(4,)]


@pytest.mark.parametrize(("engine", "expected"), [
    ("oracle", ['"id" NUMBER(19)', '"name" VARCHAR2(50 CHAR)', '"amount" NUMBER(18,2)',
                '"note" CLOB', '"at" TIMESTAMP']),
    ("postgres", ['"id" bigint', '"name" text', '"amount" numeric(18,2)', '"at" timestamp']),
    ("mysql", ["`id` bigint", "`name` varchar(50)", "`note` longtext", "`at` datetime(6)"]),
    ("mssql", ["[id] bigint", "[name] nvarchar(50)", "[note] nvarchar(max)", "[ok] bit"]),
])  # fmt: skip
def test_create_types_per_engine(engine, expected):
    columns = [lt.FileColumn("id", "BIGINT"), lt.FileColumn("name", "VARCHAR", 12),
               lt.FileColumn("amount", "DECIMAL(18,2)"), lt.FileColumn("note", "VARCHAR", 20000),
               lt.FileColumn("at", "TIMESTAMP"), lt.FileColumn("ok", "BOOLEAN")]  # fmt: skip
    sql = lt.create_sql(engine, "t", columns, [c.name for c in columns])
    for part in expected:
        assert part in sql


@pytest.mark.parametrize(
    ("argv", "error"),
    [
        ([], "BAD_INPUT"),
        (["missing.csv", "--table", "t"], "BAD_INPUT"),
        (["SELF", "--table", "bad;name"], "BAD_INPUT"),
        (["SELF", "--table", "t", "--map", "x"], "BAD_INPUT"),
    ],
)
def test_bad_input(tmp_path, db, argv, error, capsys):
    data = write(tmp_path, "c.csv", CSV)
    argv = [data if a == "SELF" else a for a in argv]
    code, out, _ = run_util(lt, argv, env_for(db), capsys)
    assert code == 2 and out["error"]["code"] == error


def test_url_is_required(tmp_path, capsys):
    data = write(tmp_path, "c.csv", CSV)
    code, out, _ = run_util(lt, [data, "--table", "t"], {}, capsys)
    assert code == 2 and out["error"]["code"] == "MISSING_SETTING"


def test_password_never_printed(tmp_path, capsys, monkeypatch):
    secret = "pw-" + "load5"

    def refuse(target, timeout):
        raise RuntimeError(f"ORA-01017: invalid username/password for {target.password}")

    monkeypatch.setattr(lt, "connect", refuse)
    data = write(tmp_path, "c.csv", CSV)
    code, out, err = run_util(lt, [data, "--table", "t"], {
        "LOADTABLE_URL": "oracle://svc@db.example.invalid:1521/ORCL",
        "LOADTABLE_PASSWORD": secret}, capsys)  # fmt: skip
    assert code == 3 and out["error"]["code"] == "LOGIN_FAILED"
    assert secret not in str(out) + err
