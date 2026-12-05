from __future__ import annotations

import sqlite3

import pytest

from tool_harness import load_util, run_util

rc = load_util("rowcountcompare")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(rc, "DEFAULT_ENV", tmp_path / "none")


def database(path, tables):
    con = sqlite3.connect(path)
    for name, rows in tables.items():
        con.execute(f'CREATE TABLE "{name}" (id INTEGER)')
        con.executemany(f'INSERT INTO "{name}" VALUES (?)', [(i,) for i in range(rows)])
    con.commit()
    con.close()
    return f"sqlite:///{path.as_posix()}" if path.is_absolute() else path


def env(tmp_path, source, target, **extra):
    values = {
        "ROWCOUNTCOMPARE_SOURCE": database(tmp_path / "s.db", source),
        "ROWCOUNTCOMPARE_TARGET": database(tmp_path / "t.db", target),
    }
    values.update(extra)
    return values


def test_named_tables_equal_and_different(tmp_path, capsys):
    environ = env(tmp_path, {"orders": 3, "lines": 10}, {"orders": 3, "lines": 7, "x": 1},
                  ROWCOUNTCOMPARE_TABLES="orders,lines")  # fmt: skip
    code, data, _ = run_util(rc, [], environ, capsys)
    assert code == 1 and data["error"]["code"] == "MISMATCH"
    by = {t["source"]: t for t in data["result"]["tables"]}
    assert by["orders"]["match"] and by["orders"]["source_rows"] == 3
    assert by["lines"]["difference"] == -3 and by["lines"]["percent"] == -30.0


def test_all_equal_exits_0_and_mapping(tmp_path, capsys):
    environ = env(tmp_path, {"orders": 2}, {"orders_copy": 2})
    code, data, _ = run_util(rc, ["--tables", "orders=orders_copy"], environ, capsys)
    assert code == 0, data
    assert data["result"]["tables"][0]["target"] == "orders_copy"


def test_schema_mode_matches_case_and_reports_missing(tmp_path, capsys):
    environ = env(tmp_path, {"Orders": 2, "Odd Name": 1, "gone": 4}, {"orders": 2, "Odd Name": 1})
    code, data, _ = run_util(rc, ["--schema", "main"], environ, capsys)
    assert code == 1
    by = {t["source"]: t for t in data["result"]["tables"]}
    assert by['"Orders"']["target"] == '"orders"' and by['"Orders"']["match"]
    assert by['"Odd Name"']["match"]
    assert by['"gone"']["target"] is None and by['"gone"']["error"] == "missing on the target"


def test_quoted_typed_name_and_missing_table(tmp_path, capsys):
    environ = env(tmp_path, {"Odd Name": 1}, {"Odd Name": 1})
    code, data, _ = run_util(rc, ["--tables", '"Odd Name",nope'], environ, capsys)
    assert code == 1
    by = {t["source"]: t for t in data["result"]["tables"]}
    assert by['"Odd Name"']["match"]
    assert by["nope"]["source_rows"] is None and "no such table" in by["nope"]["error"]


def test_typed_names_per_engine():
    assert rc.typed_name("mysql", 'sales."Order Lines"') == "sales.`Order Lines`"
    assert rc.typed_name("oracle", "SALES.ORDERS") == "SALES.ORDERS"
    with pytest.raises(rc.UtilError):
        rc.typed_name("postgres", "orders; drop table x")


def test_bind_styles():
    sql = "SELECT a FROM t WHERE b = ? AND c LIKE 'x%' AND d = ?"
    assert rc.bind("oracle", sql) == "SELECT a FROM t WHERE b = :1 AND c LIKE 'x%' AND d = :2"
    assert rc.bind("postgres", sql) == "SELECT a FROM t WHERE b = %s AND c LIKE 'x%%' AND d = %s"


def test_settings_errors(tmp_path, capsys):
    code, data, _ = run_util(rc, [], {}, capsys)
    assert code == 2 and data["error"]["code"] == "MISSING_SETTING"
    environ = env(tmp_path, {"a": 1}, {"a": 1})
    assert run_util(rc, [], environ, capsys)[1]["error"]["code"] == "MISSING_SETTING"
    environ["ROWCOUNTCOMPARE_TARGET"] = "db2://x@y/z"
    code, data, _ = run_util(rc, ["--tables", "a"], environ, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_URL"


def test_login_refused_maps_to_3(tmp_path, capsys, monkeypatch):
    environ = env(tmp_path, {"a": 1}, {"a": 1}, ROWCOUNTCOMPARE_TARGET="postgresql://u@db:5432/x",
                  ROWCOUNTCOMPARE_TARGET_PASSWORD="pw-secret-1")  # fmt: skip

    def refuse(target, timeout):
        if target.engine == "postgres":
            raise RuntimeError('FATAL: password authentication failed for user "u"')
        return sqlite3.connect(target.path)

    monkeypatch.setattr(rc, "connect", refuse)
    code, data, out = run_util(rc, ["--tables", "a"], environ, capsys)
    assert code == 3 and data["error"]["code"] == "LOGIN_FAILED"
    assert "pw-secret-1" not in str(data) + out
