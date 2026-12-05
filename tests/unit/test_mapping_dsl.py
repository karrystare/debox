"""The mapping expression language: rejection, and SQL and Python agreeing."""

from __future__ import annotations

from datetime import date
from decimal import Decimal

import pytest

from debox.mapping.dsl import ExpressionError, parse, to_python, to_sql

duckdb = pytest.importorskip("duckdb")
COLUMNS = ("CLIENT_NM", "DOB", "AMT", "CODE")
ROWS = [
    {"CLIENT_NM": "  Ann Lee ", "DOB": "19800131", "AMT": 12.345, "CODE": "X"},
    {"CLIENT_NM": None, "DOB": "20001231", "AMT": -2.5, "CODE": None},
]


@pytest.mark.parametrize(
    "expr",
    [
        "__import__('os')",
        "CLIENT_NM.__class__",
        "CLIENT_NM[0]",
        "OTHER",
        "eval('1')",
        "trim(CLIENT_NM, chars=' ')",
        "trim(*CLIENT_NM)",
        "CLIENT_NM + 'x'",
        "(lambda: 1)()",
        "cast(AMT, 'text; DROP TABLE t')",
        "cast(AMT, CODE)",
        "parse_date(DOB, CODE)",
        "substr(CLIENT_NM)",
        "True",
        "-CLIENT_NM",
        "[CLIENT_NM]",
    ],
)
def test_rejected(expr):
    with pytest.raises(ExpressionError):
        parse(expr, COLUMNS)


@pytest.mark.parametrize(
    "expr",
    [
        "trim(CLIENT_NM)",
        "upper(trim(CLIENT_NM))",
        "lower(CODE)",
        "substr(trim(CLIENT_NM), 1, 3)",
        "substr(DOB, 5)",
        "concat(CODE, '-', trim(CLIENT_NM))",
        "coalesce(CODE, CLIENT_NM, 'none')",
        "cast(AMT, 'decimal(12,2)')",
        "cast(AMT, 'varchar')",
        "cast(substr(DOB, 1, 4), 'integer')",
        "parse_date(DOB, '%Y%m%d')",
        "nullif(CODE, 'X')",
        "round(AMT, 1)",
        "round(-2.5)",
    ],
)
def test_sql_and_python_agree(expr):
    con = duckdb.connect()
    con.execute("CREATE TABLE t (CLIENT_NM VARCHAR, DOB VARCHAR, AMT DOUBLE, CODE VARCHAR)")
    con.executemany("INSERT INTO t VALUES (?, ?, ?, ?)", [list(r.values()) for r in ROWS])
    sql = [r[0] for r in con.execute(f"SELECT {to_sql(expr, COLUMNS)} FROM t").fetchall()]
    fn = to_python(expr, COLUMNS)
    assert [fn(r) for r in ROWS] == sql


def test_examples():
    assert to_python("parse_date(DOB, '%Y%m%d')", COLUMNS)(ROWS[0]) == date(1980, 1, 31)
    assert to_python("cast(AMT, 'decimal(12,2)')", COLUMNS)(ROWS[0]) == Decimal("12.35")
    assert to_sql("trim(CLIENT_NM)", COLUMNS) == 'trim("CLIENT_NM")'
