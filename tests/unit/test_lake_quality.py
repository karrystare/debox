"""lake.profile and lake.check over Delta tables."""

from __future__ import annotations

import pytest

pa = pytest.importorskip("pyarrow")
pytest.importorskip("deltalake")
pytest.importorskip("duckdb")

import debox  # noqa: E402
from debox.contracts import Status  # noqa: E402


@pytest.fixture
def home(tmp_path):
    return tmp_path / "home"


@pytest.fixture
def run(home):
    def run(op, value=None, **params):
        return debox.run(op, params, settings={"home": str(home)}, value=value)

    return run


@pytest.fixture
def lake(run):
    assert run("storage.create", scope="work/sales", kind="lake").result.status is Status.SUCCESS
    t = pa.table({"id": [1, 2, 2], "note": ["a", None, "c"]})
    assert run("lake.write", t, table="sales.orders").result.status is Status.SUCCESS
    return run


def test_profile_lake_table(lake):
    out = lake("lake.profile", table="sales.orders")
    cols = out.report["columns"]
    assert [c["column_name"] for c in cols] == ["id", "note"]
    assert all("null_percentage" in c for c in cols)


def test_check_reports_failures_and_samples(lake):
    rules = [
        {"type": "unique", "columns": ["id"]},
        {"type": "not_null", "column": "note", "level": "warn"},
        {"type": "row_count", "min": 1},
    ]
    out = lake("lake.check", table="sales.orders", rules=rules)
    assert out.result.status is Status.FAILED
    assert [e.code for e in out.result.errors] == ["RULE_FAILED"]
    assert [w.code for w in out.result.warnings] == ["RULE_WARNING"]
    verdicts = out.report["rules"]
    assert [v["passed"] for v in verdicts] == [False, False, True]
    assert verdicts[0]["sample"]


def test_check_warn_only_succeeds(lake):
    rules = [{"type": "not_null", "column": "note", "level": "warn"}]
    assert lake("lake.check", table="sales.orders", rules=rules).result.status is Status.SUCCESS


def test_check_relationship_to_other_lake_table(lake):
    lake("lake.write", pa.table({"id": [1, 2]}), table="sales.customers")
    rule = {"type": "relationship", "column": "id", "to": "sales.customers", "to_column": "id"}
    assert lake("lake.check", table="sales.orders", rules=[rule]).result.status is Status.SUCCESS
    lake("lake.write", pa.table({"id": [3], "note": ["q"]}), table="sales.orders")
    out = lake("lake.check", table="sales.orders", rules=[rule])
    assert out.report["rules"][0]["violations"] == 1


def test_check_at_version(lake):
    lake("lake.write", pa.table({"id": [9], "note": ["z"]}), table="sales.orders", mode="append")
    rules = [{"type": "row_count", "max": 3}]
    assert lake("lake.check", table="sales.orders", rules=rules).result.status is Status.FAILED
    out = lake("lake.check", table="sales.orders", rules=rules, version=0)
    assert out.result.status is Status.SUCCESS and out.report["version"] == 0


def test_check_rules_file_toml(lake, tmp_path):
    f = tmp_path / "r.toml"
    f.write_text('[[rules]]\ntype = "not_null"\ncolumn = "note"\n')
    out = lake("lake.check", table="sales.orders", rules_file=str(f))
    assert out.result.status is Status.FAILED and out.report["rules"][0]["violations"] == 1


def test_check_sql_rule_reads_data(lake):
    rules = [{"type": "sql", "sql": "SELECT * FROM data WHERE id > 1"}]
    out = lake("lake.check", table="sales.orders", rules=rules)
    assert out.report["rules"][0]["violations"] == 2


def test_check_unknown_table(lake):
    out = lake("lake.check", table="sales.nope", rules=[{"type": "row_count", "min": 1}])
    assert out.result.errors[0].code == "TABLE_NOT_FOUND"
    assert lake("lake.profile", table="sales.nope").result.errors[0].code == "TABLE_NOT_FOUND"


def test_facade(lake, home):
    with debox.Datasets(settings={"home": str(home)}) as ds:
        assert len(ds.profile("sales.orders")) == 2
        rows = ds.check("sales.orders", [{"type": "unique", "columns": ["id"]}])
        assert rows[0]["passed"] is False


def test_check_cli(lake, home, capsys, monkeypatch):
    from debox.cli import main

    monkeypatch.setenv("DEBOX_HOME", str(home))
    rules = '[{"type": "unique", "columns": ["id"]}]'
    assert main(["lake", "check", "sales.orders", "--rules", rules]) == 5
    captured = capsys.readouterr()
    assert "RULE_FAILED" in captured.err and "duplicates" in captured.out
    assert main(["lake", "profile", "sales.orders"]) == 0
    assert "null_percentage" in capsys.readouterr().out


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM data WHERE false); CREATE OR REPLACE VIEW sales.orders AS "
        "SELECT 666 AS id; SELECT * FROM (SELECT 1 WHERE false",
        "CREATE TABLE x AS SELECT 1",
    ],
)
def test_sql_rule_refuses_non_select(lake, sql):
    out = lake("lake.check", table="sales.orders", rules=[{"type": "sql", "sql": sql}])
    assert out.result.errors[0].code == "INVALID_RULES"
    q = lake("lake.sql", sql="SELECT max(id) AS m FROM sales.orders")
    assert q.value.to_pylist() == [{"m": 2}]


def test_reports_carry_classification(lake, run):
    run("storage.create", scope="work/hr", kind="lake", classification="restricted")
    run("lake.write", pa.table({"id": [1]}), table="hr.staff", allow_classification=True)
    assert lake("lake.profile", table="sales.orders").report["classification"] in (None, "internal")
    rel = {"type": "relationship", "column": "id", "to": "hr.staff", "to_column": "id"}
    out = lake("lake.check", table="sales.orders", rules=[rel])
    assert out.report["classification"] == "restricted"
    sql = {"type": "sql", "sql": "SELECT * FROM data WHERE false"}
    out = lake("lake.check", table="sales.orders", rules=[sql])
    assert out.report["classification"] == "restricted"  # sql can read any lake view


def test_bad_rule_shapes_are_typed_errors(lake):
    rel = {"type": "relationship", "column": "id", "to": ["x"], "to_column": "id"}
    out = lake("lake.check", table="sales.orders", rules=[rel])
    assert out.result.errors[0].code == "INVALID_RULES"
    bad = {"type": "expect", "expr": "nope > 1"}
    out = lake("lake.check", table="sales.orders", rules=[bad])
    assert out.result.errors[0].code == "INVALID_RULES"
