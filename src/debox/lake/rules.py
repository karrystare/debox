"""Quality rules over any DuckDB view: load, validate and evaluate.

Rule types: not_null, unique, accepted_values, range, relationship, freshness, sql
(each compiles to a query returning the violating rows), plus row_count (min/max),
columns (expected names, or name -> type family) and expect (a boolean expression).
Every rule has an optional ``level`` of ``error`` (default) or ``warn``.
"""

from __future__ import annotations

import ast
import tomllib
from collections.abc import Mapping
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory
from debox.mapping import dsl
from debox.runtime import HandlerError
from debox.storage.scope import parse_age

SAMPLE_ROWS = 20
RULES = {
    "not_null": ({"column"}, set()),
    "unique": ({"columns"}, set()),
    "accepted_values": ({"column", "values"}, set()),
    "range": ({"column"}, {"min", "max"}),
    "relationship": ({"column", "to", "to_column"}, set()),
    "freshness": ({"column", "max_age"}, set()),
    "sql": ({"sql"}, set()),
    "row_count": (set(), {"min", "max"}),
    "columns": ({"expect"}, set()),
    "expect": ({"expr"}, set()),
}
# source family -> target families it converts to without an explicit cast
WIDENS = {
    "integer": {"decimal", "float"},
    "decimal": {"float"},
    "date": {"timestamp"},
}


def family(type_name: Any) -> str:
    t = str(type_name or "").lower()
    for prefix, fam in (
        ("bool", "boolean"),
        ("int", "integer"),
        ("uint", "integer"),
        ("bigint", "integer"),
        ("smallint", "integer"),
        ("tinyint", "integer"),
        ("decimal", "decimal"),
        ("numeric", "decimal"),
        ("number", "decimal"),
        ("float", "float"),
        ("double", "float"),
        ("real", "float"),
        ("halffloat", "float"),
        ("string", "string"),
        ("large_string", "string"),
        ("utf8", "string"),
        ("varchar", "string"),
        ("char", "string"),
        ("text", "string"),
        ("date", "date"),
        ("timestamp", "timestamp"),
        ("binary", "binary"),
        ("large_binary", "binary"),
        ("bytea", "binary"),
    ):
        if t.startswith(prefix):
            return fam
    return "other"


def compatible(source: str, target: str) -> bool:
    if "other" in (source, target) or source == target:
        return True
    if target == "string":
        return source != "binary"
    return target in WIDENS.get(source, set())


def load_rules(params: Mapping[str, Any]) -> list[dict[str, Any]]:
    if ("rules" in params) == ("rules_file" in params):
        raise _invalid("MISSING_PARAMS", "Give exactly one of rules or rules_file.")
    if "rules_file" in params:
        path = Path(str(params["rules_file"])).expanduser()
        try:
            rules = tomllib.loads(path.read_text(encoding="utf-8")).get("rules", [])
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise _invalid("RULES_UNREADABLE", f"{path.name}: {type(exc).__name__}") from exc
    else:
        rules = params["rules"]
    if not isinstance(rules, list) or not rules or not all(isinstance(r, Mapping) for r in rules):
        raise _invalid("INVALID_RULES", "rules must be a non-empty list of tables")
    for n, rule in enumerate(rules, 1):
        kind = rule.get("type")
        if kind not in RULES:
            raise _invalid("INVALID_RULES", f"rule {n}: type must be one of {', '.join(RULES)}")
        required, optional = RULES[kind]
        fields = set(rule) - {"type", "name", "level"}
        if required - fields or fields - required - optional:
            raise _invalid(
                "INVALID_RULES",
                f"rule {n} ({kind}) takes {', '.join(sorted(required | optional))}",
            )
        if kind in ("range", "row_count") and not ({"min", "max"} & fields):
            raise _invalid("INVALID_RULES", f"rule {n} ({kind}) needs min or max")
        if kind == "relationship" and not isinstance(rule["to"], str):
            raise _invalid("INVALID_RULES", f"rule {n} (relationship) to must be LAKE.TABLE text")
        if kind == "sql" and not isinstance(rule["sql"], str):
            raise _invalid("INVALID_RULES", f"rule {n} (sql) sql must be text")
        if kind == "columns":
            _check_expect(n, rule["expect"])
        if rule.get("level", "error") not in ("error", "warn"):
            raise _invalid("INVALID_RULES", f"rule {n}: level must be error or warn")
    return [dict(r) for r in rules]


FAMILIES = {"boolean", "integer", "decimal", "float", "string", "date", "timestamp", "binary"}


def _check_expect(n: int, expect: Any) -> None:
    if isinstance(expect, list):
        ok = bool(expect) and all(isinstance(x, str) for x in expect)
    elif isinstance(expect, Mapping):
        ok = (
            bool(expect)
            and all(
                isinstance(k, str) and v in FAMILIES
                for k, v in expect.items()
                if isinstance(v, str)
            )
            and all(isinstance(v, str) for v in expect.values())
        )
    else:
        ok = False
    if not ok:
        raise _invalid(
            "INVALID_RULES",
            f"rule {n} (columns): expect must be a non-empty list of names or a mapping "
            f"of name -> one of {', '.join(sorted(FAMILIES))}",
        )


def violations(
    rule: Mapping[str, Any], now: datetime, views: Mapping[str, str] = {}, view: str = "data"
) -> tuple[str, list[Any]]:
    """The query selecting violating rows from view ``data``, and its parameters."""
    kind = rule["type"]
    src = _ident(view)
    if kind == "not_null":
        return f"SELECT * FROM {src} WHERE {_ident(rule['column'])} IS NULL", []
    if kind == "unique":
        keys = ", ".join(_ident(c) for c in rule["columns"])
        return (
            f"SELECT {keys}, count(*) AS duplicates FROM {src} "
            f"WHERE ({' AND '.join(f'{_ident(c)} IS NOT NULL' for c in rule['columns'])}) "
            f"GROUP BY {keys} HAVING count(*) > 1",
            [],
        )
    if kind == "accepted_values":
        marks = ", ".join("?" for _ in rule["values"])
        column = _ident(rule["column"])
        return f"SELECT * FROM {src} WHERE {column} NOT IN ({marks})", list(rule["values"])
    if kind == "range":
        column, tests, args = _ident(rule["column"]), [], []
        if "min" in rule:
            tests.append(f"{column} < ?")
            args.append(rule["min"])
        if "max" in rule:
            tests.append(f"{column} > ?")
            args.append(rule["max"])
        return f"SELECT * FROM {src} WHERE {' OR '.join(tests)}", args
    if kind == "relationship":
        column, other = _ident(rule["column"]), _ident(rule["to_column"])
        return (
            f"SELECT * FROM {src} WHERE {column} IS NOT NULL AND {column} NOT IN "
            f"(SELECT {other} FROM {_ident(views[rule['to']])} WHERE {other} IS NOT NULL)",
            [],
        )
    if kind == "freshness":
        cutoff = now - timedelta(seconds=parse_age(rule["max_age"]))
        return (
            f"SELECT max({_ident(rule['column'])}) AS newest FROM {src} "
            f"HAVING max({_ident(rule['column'])}) IS NULL "
            f"OR max({_ident(rule['column'])})::TIMESTAMPTZ < ?::TIMESTAMPTZ",
            [cutoff.isoformat()],
        )
    return rule["sql"], []


def evaluate(
    con,
    view: str,
    rules: list[dict[str, Any]],
    now: datetime,
    *,
    sample: int = SAMPLE_ROWS,
    views: Mapping[str, str] = {},
) -> list[dict[str, Any]]:
    """Run ``rules`` over ``view``; one verdict per rule."""
    import duckdb

    v = _ident(view)
    described = con.execute(f"DESCRIBE {v}").fetchall()
    columns = {r[0]: r[1] for r in described}
    verdicts = []
    for n, rule in enumerate(rules, 1):
        label = rule.get("name") or f"{n}:{rule['type']}"
        kind = rule["type"]
        try:
            if kind == "row_count":
                total = con.execute(f"SELECT count(*) FROM {v}").fetchall()[0][0]
                bad = (rule.get("min") is not None and total < rule["min"]) or (
                    rule.get("max") is not None and total > rule["max"]
                )
                count, rows = 0, ([{"rows": total}] if bad else [])
                failed = bad
            elif kind == "columns":
                rows = _column_problems(rule["expect"], columns)
                count, failed = len(rows), bool(rows)
                rows = rows[:sample]
            else:
                if kind == "expect":
                    sql, args = _expect(rule["expr"], v, columns), []
                else:
                    if kind == "sql":
                        _single_select(con, rule["sql"])
                    if kind == "sql" and view != "data":  # user SQL reads view "data"
                        con.execute(f"CREATE OR REPLACE TEMP VIEW data AS SELECT * FROM {v}")
                    sql, args = violations(rule, now, views, view)
                count = con.execute(f"SELECT count(*) FROM ({sql})", args).fetchall()[0][0]
                cursor = con.execute(f"SELECT * FROM ({sql}) LIMIT {int(sample)}", args)
                names = [d[0] for d in cursor.description]
                rows = [dict(zip(names, row, strict=True)) for row in cursor.fetchall()]
                failed = count > 0
        except (duckdb.Error, dsl.ExpressionError) as exc:
            # row values can appear in other DuckDB errors: keep the text of SQL/schema errors only
            kept = isinstance(exc, dsl.ExpressionError) or type(exc).__name__ in SQL_TEXT_ERRORS
            text = (str(exc).splitlines() or [""])[0][:300] if kept else type(exc).__name__
            raise _invalid("INVALID_RULES", f"{label}: {text}") from exc
        verdicts.append(
            {
                "rule": label,
                "type": kind,
                "name": rule.get("name"),
                "level": rule.get("level", "error"),
                "passed": not failed,
                "violations": count,
                "sample": rows,
            }
        )
    return verdicts


SQL_TEXT_ERRORS = ("ParserException", "BinderException", "CatalogException")


def _single_select(con, sql: Any) -> None:
    """A ``sql`` rule runs on the shared session connection: one SELECT, nothing else."""
    import duckdb

    try:
        statements = con.extract_statements(sql)
    except duckdb.Error as exc:
        raise _invalid("INVALID_RULES", f"sql rule: {type(exc).__name__}") from exc
    if len(statements) != 1 or statements[0].type.name != "SELECT":
        raise _invalid("INVALID_RULES", "a sql rule must be exactly one SELECT statement")


def _column_problems(expect: Any, columns: Mapping[str, str]) -> list[dict[str, Any]]:
    wanted = dict.fromkeys(expect) if isinstance(expect, list) else dict(expect)
    problems = []
    for name, fam in wanted.items():
        if name not in columns:
            problems.append({"column": name, "problem": "missing"})
        elif fam is not None and family(columns[name]) != fam:
            problems.append(
                {"column": name, "problem": f"expected {fam}, found {family(columns[name])}"}
            )
    return problems


def _expect(expr: str, view: str, columns: Mapping[str, str]) -> str:
    # shortcut: comparisons/and/or/not over mapping.dsl operands; Task 7 moves to pipeline.dsl
    try:
        tree = ast.parse(expr.strip(), mode="eval").body
    except (SyntaxError, AttributeError) as exc:
        raise dsl.ExpressionError(f"not a valid expression: {exc}") from exc
    test = _bool(tree, columns)
    return f"SELECT * FROM {view} WHERE NOT COALESCE({test}, false)"


_OPS = {
    ast.Eq: "=", ast.NotEq: "<>", ast.Lt: "<", ast.LtE: "<=", ast.Gt: ">", ast.GtE: ">=",
}  # fmt: skip


def _bool(node: ast.AST, columns: Mapping[str, str]) -> str:
    if isinstance(node, ast.BoolOp):
        glue = " AND " if isinstance(node.op, ast.And) else " OR "
        return "(" + glue.join(_bool(v, columns) for v in node.values) + ")"
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return f"(NOT {_bool(node.operand, columns)})"
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and type(node.ops[0]) in _OPS:
        left, right = (
            dsl.to_sql(ast.unparse(x), columns) for x in (node.left, node.comparators[0])
        )
        return f"({left} {_OPS[type(node.ops[0])]} {right})"
    return dsl.to_sql(ast.unparse(node), columns)


def _ident(name: Any) -> str:
    if not isinstance(name, str) or not name:
        raise _invalid("INVALID_RULES", "column names must be strings")
    return '"' + name.replace('"', '""') + '"'


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
