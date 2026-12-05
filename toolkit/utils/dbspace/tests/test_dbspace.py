from __future__ import annotations

import sqlite3

import pytest

from tool_harness import load_util, run_util

ds = load_util("dbspace")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(ds, "DEFAULT_ENV", tmp_path / "none")


def test_sqlite_sizes(tmp_path, capsys):
    path = tmp_path / "a.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE big (v TEXT)")
    con.executemany("INSERT INTO big VALUES (?)", [("x" * 500,)] * 200)
    con.execute("CREATE TABLE small (v TEXT)")
    con.commit()
    con.close()
    code, data, _ = run_util(ds, [], {"DBSPACE_URL": f"sqlite:///{path.as_posix()}"}, capsys)
    assert code == 0, data
    (storage,) = data["result"]["storage"]
    assert storage["used"] == path.stat().st_size and storage["percent"] is None
    objects = data["result"]["objects"]
    if objects:  # dbstat is optional in SQLite builds
        assert objects[0]["name"] == "big"
    else:
        assert any("dbstat" in w for w in data["warnings"])


class FakeCon:
    def __init__(self, answers):
        self.answers, self.log = answers, []

    def cursor(self):
        con = self

        class Cur:
            def execute(self, sql, params=None):
                con.log.append((sql, params))
                for key, value in con.answers.items():
                    if key in sql:
                        if isinstance(value, Exception):
                            raise value
                        self.rows = value
                        return
                self.rows = [("APP",)]

            def fetchall(self):
                return self.rows

            def close(self):
                pass

        return Cur()

    def close(self):
        pass


def test_oracle_full_tablespace_fails(monkeypatch, capsys):
    con = FakeCon(
        {
            "dba_segments": [
                ("APP", "ORDERS", "table", 5 * 1024**3),
                ("APP", "ORDERS_PK", "index", 10),
            ],
            "dba_tablespace_usage_metrics": [("USERS", 95, 100), ("SYSTEM", 10, 100)],
        }
    )
    monkeypatch.setattr(ds, "connect", lambda target, timeout: con)
    code, data, out = run_util(ds, ["--schema", "app"], {"DBSPACE_URL": "oracle://u@h/s"}, capsys)
    assert code == 1 and data["error"]["code"] == "SPACE_LOW"
    assert "USERS 95.0%" in data["error"]["message"] and "SYSTEM" not in data["error"]["message"]
    assert data["result"]["objects"][0]["bytes"] == 5 * 1024**3
    assert ":1" in con.log[0][0] and con.log[0][1] == ("APP",) and "FETCH FIRST 20" in con.log[0][0]


def test_oracle_without_dba_views_falls_back(monkeypatch, capsys):
    denied = RuntimeError("ORA-00942: table or view does not exist")
    con = FakeCon({"dba_segments": denied, "user_segments": [("APP", "T", "table", 100)],
                   "dba_tablespace_usage_metrics": denied})  # fmt: skip
    monkeypatch.setattr(ds, "connect", lambda target, timeout: con)
    code, data, _ = run_util(ds, [], {"DBSPACE_URL": "oracle://u@h/s"}, capsys)
    assert code == 0, data
    assert data["result"]["objects"][0]["name"] == "T" and data["result"]["storage"] == []
    assert len(data["warnings"]) == 2


def test_mssql_capped_file(monkeypatch, capsys):
    con = FakeCon({"dm_db_partition_stats": [("dbo", "t", "table", 8192)],
                   "database_files": [("kit", 900, 1000), ("kit_log", 10, None)]})  # fmt: skip
    monkeypatch.setattr(ds, "connect", lambda target, timeout: con)
    code, data, _ = run_util(ds, ["--warn", "95"], {"DBSPACE_URL": "mssql://u@h/db"}, capsys)
    assert code == 0, data
    assert [s["percent"] for s in data["result"]["storage"]] == [90.0, None]
    code, data, _ = run_util(ds, ["--warn", "90"], {"DBSPACE_URL": "mssql://u@h/db"}, capsys)
    assert code == 1


def test_mysql_binds_schema_twice(monkeypatch, capsys):
    con = FakeCon({"index_length FROM": [("kit", "t", "table", 10)],
                   "GROUP BY table_schema": [("kit", 10, None)]})  # fmt: skip
    monkeypatch.setattr(ds, "connect", lambda target, timeout: con)
    code, data, _ = run_util(ds, [], {"DBSPACE_URL": "mysql://u@h/kit"}, capsys)
    assert code == 0, data
    first = next(params for sql, params in con.log if "index_length FROM" in sql)
    assert len(first) == 2


def test_settings(capsys, tmp_path):
    assert run_util(ds, [], {}, capsys)[1]["error"]["code"] == "MISSING_SETTING"
    path = tmp_path / "a.db"
    sqlite3.connect(path).close()
    environ = {"DBSPACE_URL": f"sqlite:///{path.as_posix()}"}
    assert run_util(ds, ["--warn", "0"], environ, capsys)[1]["error"]["code"] == "BAD_SETTING"


@pytest.mark.parametrize(("value", "text"), [(None, "-"), (512, "512 B"), (1536, "1.5 KiB"),
                                             (5 * 1024**3, "5.0 GiB")])  # fmt: skip
def test_size(value, text):
    assert ds.size(value) == text
