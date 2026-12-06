"""Rules engine over any DuckDB view."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

duckdb = pytest.importorskip("duckdb")
from debox.lake.rules import evaluate, load_rules  # noqa: E402

NOW = datetime.now(UTC)


def run(rules, rows="(VALUES (1, 'a'), (2, 'b'), (3, 'c')) t(amount, label)", **kw):
    con = duckdb.connect()
    con.execute(f"CREATE VIEW v AS SELECT * FROM {rows}")
    return evaluate(con, "v", load_rules({"rules": rules}), NOW, **kw)


def test_row_count_bounds():
    (v,) = run([{"type": "row_count", "min": 5}])
    assert v["passed"] is False and v["violations"] == 0 and v["level"] == "error"
    assert run([{"type": "row_count", "min": 1, "max": 3}])[0]["passed"] is True


def test_columns_expect_types():
    (v,) = run(
        [{"type": "columns", "expect": {"amount": "integer", "label": "integer", "x": "string"}}]
    )
    assert not v["passed"]
    assert {(r["column"]) for r in v["sample"]} == {"label", "x"}
    assert run([{"type": "columns", "expect": ["amount", "label"]}])[0]["passed"]


def test_expect_expression():
    rows = "(VALUES (-1), (2)) t(amount)"
    (v,) = run([{"type": "expect", "expr": "amount >= 0"}], rows)
    assert v["violations"] == 1 and v["sample"] == [{"amount": -1}]


def test_warn_level_passes_through():
    (v,) = run([{"type": "row_count", "min": 5, "level": "warn"}])
    assert v["passed"] is False and v["level"] == "warn"


def test_sql_rule_kept():
    (v,) = run([{"type": "sql", "sql": "SELECT * FROM data WHERE amount > 1"}])
    assert v["violations"] == 2 and not v["passed"]


def test_relationship_uses_views():
    con = duckdb.connect()
    con.execute("CREATE VIEW v AS SELECT * FROM (VALUES (1), (9)) t(k)")
    con.execute("CREATE VIEW other AS SELECT * FROM (VALUES (1)) t(k)")
    rule = {"type": "relationship", "column": "k", "to": "lk.t", "to_column": "k"}
    (v,) = evaluate(con, "v", [rule], NOW, views={"lk.t": "other"})
    assert v["violations"] == 1


def test_malformed_expression_is_invalid_rules():
    from debox.runtime import HandlerError

    with pytest.raises(HandlerError) as exc:
        run([{"type": "expect", "expr": "amount >="}])
    assert exc.value.code == "INVALID_RULES"


@pytest.mark.parametrize(
    "rule",
    [
        {"type": "columns", "expect": "amount"},
        {"type": "columns", "expect": []},
        {"type": "columns", "expect": [["a"]]},
        {"type": "columns", "expect": {"amount": "int"}},
        {"type": "columns", "expect": {"amount": 3}},
        {"type": "row_count"},
        {"type": "row_count", "min": 1, "level": "fatal"},
        {"type": "expect"},
    ],
)
def test_bad_rule_shapes_rejected(rule):
    from debox.runtime import HandlerError

    with pytest.raises(HandlerError) as exc:
        load_rules({"rules": [rule]})
    assert exc.value.code == "INVALID_RULES"
