from __future__ import annotations

import sqlite3

import pytest

from tool_harness import load_util, run_util

cc = load_util("charsetcheck")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(cc, "DEFAULT_ENV", tmp_path / "none")


def test_sqlite_round_trip_ok(tmp_path, capsys):
    path = tmp_path / "a.db"
    sqlite3.connect(path).close()
    environ = {"CHARSETCHECK_URL": f"sqlite:///{path.as_posix()}"}
    code, data, _ = run_util(cc, [], environ, capsys)
    assert code == 0, data
    assert data["result"]["settings"] == {"encoding": "UTF-8"}
    assert [t["ok"] for t in data["result"]["round_trips"]] == [True, True]
    assert data["result"]["text"] == cc.SAMPLE


class LossyCon:
    """Answers like a database that turns non-Latin-1 letters into '?'."""

    def __init__(self, settings):
        self.settings, self.log = settings, []

    def cursor(self):
        con = self

        class Cur:
            def execute(self, sql, params=None):
                con.log.append((sql, params))
                if "nls_" in sql or "SERVERPROPERTY" in sql:
                    self.rows = list(con.settings.items())
                    return
                text = params[0] if params else sql.split("'", 1)[1].rsplit("'", 1)[0]
                lossy = "".join(c if ord(c) < 256 else "?" for c in text)
                self.rows = [(text if params else lossy,)]

            def fetchall(self):
                return self.rows

            def close(self):
                pass

        return Cur()

    def close(self):
        pass


def test_oracle_mojibake_and_advice(monkeypatch, capsys):
    con = LossyCon({"NLS_CHARACTERSET": "WE8ISO8859P1"})
    monkeypatch.setattr(cc, "connect", lambda target, timeout: con)
    code, data, _ = run_util(cc, [], {"CHARSETCHECK_URL": "oracle://u@h/svc"}, capsys)
    assert code == 1 and data["error"]["code"] == "MOJIBAKE"
    trips = {t["path"]: t for t in data["result"]["round_trips"]}
    assert trips["bind value"]["ok"] and not trips["literal in SQL"]["ok"]
    assert trips["literal in SQL"]["detail"].startswith("character 5: sent 'ễ' U+1EC5")
    assert "NVARCHAR2" in data["result"]["advice"][0]
    assert any(sql.endswith("FROM dual") and params == (cc.SAMPLE,) for sql, params in con.log)


def test_mssql_varchar_literal_only_warns(monkeypatch, capsys):
    con = LossyCon({"server_collation": "SQL_Latin1_General_CP1_CI_AS",
                    "database_collation": "SQL_Latin1_General_CP1_CI_AS"})  # fmt: skip

    original = con.cursor

    def cursor():
        cur = original()
        execute = cur.execute

        def run(sql, params=None):
            if sql.startswith("SELECT N'"):
                cur.rows = [(sql[9:-1].replace("''", "'"),)]
                return
            execute(sql, params)

        cur.execute = run
        return cur

    con.cursor = cursor
    monkeypatch.setattr(cc, "connect", lambda target, timeout: con)
    code, data, _ = run_util(cc, [], {"CHARSETCHECK_URL": "mssql://sa@h/db"}, capsys)
    assert code == 0, data
    trips = {t["path"]: t["ok"] for t in data["result"]["round_trips"]}
    assert trips == {"bind value": True, "N'...' literal": True, "'...' literal (VARCHAR)": False}
    assert any("NVARCHAR" in w for w in data["warnings"])


@pytest.mark.parametrize(
    ("engine", "settings", "word"),
    [("mysql", {"character_set_server": "latin1", "character_set_client": "utf8mb4"}, "latin1"),
     ("mysql", {"character_set_database": "utf8mb3"}, "utf8mb3"),
     ("postgres", {"server_encoding": "UTF8", "client_encoding": "LATIN1"}, "client_encoding"),
     ("oracle", {"NLS_CHARACTERSET": "UTF8"}, "CESU-8"),
     ("mssql", {"database_collation": "Vietnamese_CI_AS"}, "code page 1258")],
)  # fmt: skip
def test_advice(engine, settings, word):
    assert any(word in note for note in cc.advice(engine, settings))


def test_clean_settings_give_no_advice():
    assert cc.advice("oracle", {"NLS_CHARACTERSET": "AL32UTF8"}) == []
    assert cc.advice("mssql", {"database_collation": "Latin1_General_100_CI_AS_SC_UTF8"}) == []
    assert cc.advice("postgres", {"server_encoding": "UTF8", "client_encoding": "UTF8"}) == []


def test_postgres_bind_is_typed():
    assert cc.round_trips("postgres")[0][1] == "SELECT CAST(? AS TEXT)"


def test_missing_url(capsys):
    assert run_util(cc, [], {}, capsys)[1]["error"]["code"] == "MISSING_SETTING"
