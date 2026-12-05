from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

gd = load_util("grantdiff")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(gd, "DEFAULT_ENV", tmp_path / "none")


class FakeCursor:
    def __init__(self, con):
        self.con = con

    def execute(self, sql, params=None):
        self.con.log.append((sql, params))
        if self.con.error:
            raise RuntimeError(self.con.error)
        self.rows = [(g,) for g in self.con.grants.get(params[0], [])]

    def fetchall(self):
        return self.rows

    def close(self):
        pass


class FakeCon:
    def __init__(self, grants, error=None):
        self.grants, self.error, self.log = grants, error, []

    def cursor(self):
        return FakeCursor(self)

    def close(self):
        pass


def install(monkeypatch, cons):
    def fake_connect(target, timeout):
        return cons[target.host]

    monkeypatch.setattr(gd, "connect", fake_connect)


def test_one_database_differences(monkeypatch, capsys):
    con = FakeCon({"APP_READER": ["SYSTEM CREATE SESSION", "SELECT ON SALES.ORDERS"],
                   "APP_NEW": ["SYSTEM CREATE SESSION", "ROLE REPORTING"]})  # fmt: skip
    install(monkeypatch, {"uat": con})
    environ = {"GRANTDIFF_URL": "oracle://admin@uat:1521/svc", "GRANTDIFF_PASSWORD": "pw-1x9"}
    code, data, out = run_util(gd, ["--a", "app_reader", "--b", "app_new"], environ, capsys)
    assert code == 1 and data["error"]["code"] == "DIFFERENT"
    assert data["result"]["only_a"] == ["SELECT ON SALES.ORDERS"]
    assert data["result"]["only_b"] == ["ROLE REPORTING"] and data["result"]["common"] == 1
    sql, params = con.log[0]
    assert "dba_sys_privs" in sql and ":3" in sql and params == ("APP_READER",) * 3
    assert "pw-1x9" not in out + str(data)


def test_two_databases_same_grants(monkeypatch, capsys):
    install(monkeypatch, {"uat": FakeCon({"etl": ["SELECT ON public.t"]}),
                          "prod": FakeCon({"etl": ["SELECT ON public.t"]})})  # fmt: skip
    environ = {"GRANTDIFF_URL": "postgresql://u@uat/db", "GRANTDIFF_OTHER_URL":
               "postgresql://u@prod/db", "GRANTDIFF_A": "etl", "GRANTDIFF_B": "etl"}  # fmt: skip
    code, data, _ = run_util(gd, ["--show-common"], environ, capsys)
    assert (
        code == 0 and data["result"]["common"] == 1 and data["result"]["b"]["engine"] == "postgres"
    )


def test_missing_grantee_warns(monkeypatch, capsys):
    install(monkeypatch, {"h": FakeCon({"a": ["X ON s.t"]})})
    environ = {"GRANTDIFF_URL": "mssql://u@h/db"}
    code, data, _ = run_util(gd, ["--a", "a", "--b", "nobody"], environ, capsys)
    assert code == 1 and any("nobody has no grants" in w for w in data["warnings"])


def test_oracle_without_dba_views_is_refused(monkeypatch, capsys):
    install(monkeypatch, {"h": FakeCon({}, error="ORA-00942: table or view does not exist")})
    environ = {"GRANTDIFF_URL": "oracle://u@h/svc"}
    code, data, _ = run_util(gd, ["--a", "x", "--b", "y"], environ, capsys)
    assert code == 3 and data["error"]["code"] == "NO_CATALOG_RIGHTS"


def test_sqlite_unsupported_and_settings(tmp_path, capsys):
    db = tmp_path / "a.db"
    db.write_bytes(b"")
    environ = {"GRANTDIFF_URL": f"sqlite:///{db.as_posix()}"}
    code, data, _ = run_util(gd, ["--a", "x", "--b", "y"], environ, capsys)
    assert code == 2 and data["error"]["code"] == "UNSUPPORTED"
    assert run_util(gd, [], environ, capsys)[1]["error"]["code"] == "MISSING_SETTING"
    assert run_util(gd, [], {}, capsys)[1]["error"]["code"] == "MISSING_SETTING"


@pytest.mark.parametrize(
    ("engine", "name", "expected"),
    [("oracle", "app", "APP"), ("oracle", '"MixedCase"', "MixedCase"),
     ("mysql", "app_user", "'app\\_user'@'%'"), ("mysql", "'app'@'10.%'", "'app'@'10.%'"),
     ("postgres", "App", "App")],
)  # fmt: skip
def test_grantee_spelling(engine, name, expected):
    assert gd.grantee_value(engine, name) == expected
