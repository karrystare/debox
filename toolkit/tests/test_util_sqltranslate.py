from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

st = load_util("sqltranslate")
pytest.importorskip("sqlglot")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(st, "DEFAULT_ENV", tmp_path / "none")


def write(tmp_path, text):
    path = tmp_path / "q.sql"
    path.write_text(text, encoding="utf-8")
    return path


def test_oracle_to_postgres_clean(tmp_path, capsys):
    path = write(tmp_path, "select nvl(a, 0), decode(b, 1, 'x', 'y') from t where d > sysdate")
    code, data, _ = run_util(st, [str(path), "--from", "oracle", "--to", "postgres"], {}, capsys)
    assert code == 0, data
    sql = data["result"]["sql"]
    assert "COALESCE(a, 0)" in sql and "CASE" in sql and "CURRENT_TIMESTAMP" in sql


def test_untranslatable_listed_and_still_written(tmp_path, capsys):
    path = write(tmp_path, "select a.id, rownum, my_fn(a.x), seq_o.nextval from a, b "
                           "where a.id = b.id(+);\nselect id from emp start with mgr is null "
                           "connect by prior id = mgr")  # fmt: skip
    out = tmp_path / "out.sql"
    argv = [str(path), "--from", "oracle", "--to", "mysql", "--out", str(out)]
    code, data, _ = run_util(st, argv, {}, capsys)
    assert code == 1 and data["error"]["code"] == "UNTRANSLATED"
    issues = [(i["statement"], i["issue"].split(":")[0].split(" (")[0]) for i in
              data["result"]["issues"]]  # fmt: skip
    assert (1, "ROWNUM") in issues and (1, "seq_o.NEXTVAL") in issues
    assert any(s == 1 and "my_fn" in i for s, i in issues)
    assert any(s == 1 and "(+)" in i["issue"] for i in data["result"]["issues"]
               for s in [i["statement"]])  # fmt: skip
    assert (2, "CONNECT BY hierarchy") in issues
    assert out.read_text(encoding="utf-8").count(";") == 2


def test_to_spark(tmp_path, capsys):
    path = write(tmp_path, "SELECT TOP 5 ISNULL(a, 0) FROM dbo.t")
    code, data, _ = run_util(st, [str(path), "--from", "tsql", "--to", "spark"], {}, capsys)
    assert code == 0, data
    assert "COALESCE" in data["result"]["sql"] and "LIMIT 5" in data["result"]["sql"]


def test_errors(tmp_path, capsys):
    path = write(tmp_path, "select 1")
    assert run_util(st, [str(path)], {}, capsys)[1]["error"]["code"] == "MISSING_INPUT"
    code, data, _ = run_util(st, [str(path), "--from", "oracle", "--to", "cobol"], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_DIALECT"
    out = tmp_path / "o.sql"
    out.write_text("keep", encoding="utf-8")
    argv = [str(path), "--from", "oracle", "--to", "postgres", "--out", str(out)]
    assert run_util(st, argv, {}, capsys)[1]["error"]["code"] == "OUTPUT_EXISTS"
    assert out.read_text(encoding="utf-8") == "keep"
    argv = [str(path), "--from", "oracle", "--to", "postgres", "--out", str(path), "--force"]
    assert run_util(st, argv, {}, capsys)[1]["error"]["code"] == "OUTPUT_EXISTS"
