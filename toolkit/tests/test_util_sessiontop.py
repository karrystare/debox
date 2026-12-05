from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

st = load_util("sessiontop")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(st, "DEFAULT_ENV", tmp_path / "none")


class FakeCon:
    def __init__(self, rows, error=None, locks=None):
        self.rows, self.error, self.locks, self.log = rows, error, locks, []

    def cursor(self):
        con = self

        class Cur:
            def execute(self, sql, params=None):
                con.log.append(sql)
                if "innodb_lock_waits" in sql:
                    if con.locks is None:
                        raise RuntimeError("Table 'sys.innodb_lock_waits' doesn't exist")
                    self.out = con.locks
                    return
                if con.error:
                    raise RuntimeError(con.error)
                self.out = con.rows

            def fetchall(self):
                return self.out

            def close(self):
                pass

        return Cur()

    def close(self):
        pass


def install(monkeypatch, con):
    monkeypatch.setattr(st, "connect", lambda target, timeout: con)


PG = {"SESSIONTOP_URL": "postgresql://u@h/db", "SESSIONTOP_PASSWORD": "pw-zz9"}


def test_blocked_sessions_fail(monkeypatch, capsys):
    install(monkeypatch, FakeCon([
        ("101", "app", "10.0.0.5", "psql", 40, "Lock:relation", "102", "select * from orders"),
        ("102", "etl", "10.0.0.6", "job", 600, "ClientRead", "", "lock table orders"),
        ("103", "bi", "local", "x", 5, "active", None, "select 1"),
    ]))  # fmt: skip
    code, data, out = run_util(st, [], PG, capsys)
    assert code == 1 and data["error"]["code"] == "BLOCKING"
    assert data["result"]["blockers"] == ["102"] and data["result"]["blocked"] == 1
    assert [s["id"] for s in data["result"]["sessions"]] == ["102", "101", "103"]
    assert "pw-zz9" not in out + str(data)


def test_long_running_and_off(monkeypatch, capsys):
    install(monkeypatch, FakeCon([("7", "a", "h", "p", 400, "x", None, "select 1")]))
    code, data, _ = run_util(st, [], PG, capsys)
    assert code == 1 and data["error"]["code"] == "LONG_RUNNING"
    assert run_util(st, ["--long", "0"], PG, capsys)[0] == 0
    assert run_util(st, ["--long", "500"], PG, capsys)[0] == 0


def test_mysql_lock_waits(monkeypatch, capsys):
    install(monkeypatch, FakeCon([("5", "a", "h", "db", 3, "updating", None, "update t set x=1"),
                                  ("6", "b", "h", "db", 9, "Sleep", None, "")],
                                 locks=[("5", "6")]))  # fmt: skip
    code, data, _ = run_util(st, [], {"SESSIONTOP_URL": "mysql://u@h/db"}, capsys)
    assert code == 1 and data["result"]["blockers"] == ["6"]


def test_mariadb_without_sys_schema(monkeypatch, capsys):
    install(monkeypatch, FakeCon([("5", "a", "h", "db", 3, "x", None, "select 1")]))
    code, data, _ = run_util(st, [], {"SESSIONTOP_URL": "mysql://u@h/db"}, capsys)
    assert code == 0, data


def test_oracle_without_grant(monkeypatch, capsys):
    install(monkeypatch, FakeCon([], error="ORA-00942: table or view does not exist"))
    code, data, _ = run_util(st, [], {"SESSIONTOP_URL": "oracle://u@h/svc"}, capsys)
    assert code == 3 and data["error"]["code"] == "NO_CATALOG_RIGHTS"


def test_sqlite_unsupported(tmp_path, capsys):
    path = tmp_path / "a.db"
    path.write_bytes(b"")
    code, data, _ = run_util(st, [], {"SESSIONTOP_URL": f"sqlite:///{path.as_posix()}"}, capsys)
    assert code == 2 and data["error"]["code"] == "UNSUPPORTED"
    assert run_util(st, [], {}, capsys)[1]["error"]["code"] == "MISSING_SETTING"


@pytest.mark.parametrize(
    ("sql", "expected"),
    [("ALTER USER app IDENTIFIED BY \"S3cr#t\" ACCOUNT UNLOCK",
      "ALTER USER app IDENTIFIED BY *** ACCOUNT UNLOCK"),
     ("CREATE USER x WITH PASSWORD 'abc123'", "CREATE USER x WITH PASSWORD ***"),
     ("ALTER LOGIN sa WITH PASSWORD = 'Kit#1', CHECK_POLICY = OFF",
      "ALTER LOGIN sa WITH PASSWORD = ***, CHECK_POLICY = OFF"),
     ("exec x 'Server=a;User Id=b;Password=c9;'", "exec x 'Server=a;User Id=b;Password=***;'"),
     ("select   1\n from t", "select 1 from t")],
)  # fmt: skip
def test_mask(sql, expected):
    assert st.mask(sql) == expected
