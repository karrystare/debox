"""The mapping expression language: a few whitelisted calls over declared source columns.

An expression is parsed with ``ast`` (``mode="eval"``) and only these nodes are
accepted: a call to one of ``FUNCTIONS`` (positional arguments only), a name that is one
of the rule's declared source columns, and a literal (string, number, ``None``, or a
negative number). Nothing is evaluated: there is no ``eval``, no attribute access, no
subscripts and no operators. A valid expression compiles to DuckDB SQL (``to_sql``) and
to a Python callable over a row mapping (``to_python``) with the same NULL behavior:
every function returns NULL when an argument is NULL, except ``coalesce`` and ``concat``
(which skips NULLs, as DuckDB does).
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Collection, Mapping
from datetime import date, datetime
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

# name -> (min args, max args); None means any number (at least min)
FUNCTIONS: dict[str, tuple[int, int | None]] = {
    "trim": (1, 1),
    "upper": (1, 1),
    "lower": (1, 1),
    "substr": (2, 3),
    "concat": (1, None),
    "coalesce": (1, None),
    "cast": (2, 2),
    "parse_date": (2, 2),
    "nullif": (2, 2),
    "round": (1, 2),
}
CAST_TYPE = re.compile(
    r"^(varchar|integer|bigint|double|boolean|date|timestamp|decimal\((\d{1,2}),\s*(\d{1,2})\))$"
)


class ExpressionError(ValueError):
    """The expression is not in the language. The message is safe to show."""


def parse(expr: str, columns: Collection[str]) -> ast.expr:
    """Check ``expr`` against the language; return its tree."""
    if not isinstance(expr, str) or not expr.strip():
        raise ExpressionError("expression must be non-empty text")
    try:
        tree = ast.parse(expr.strip(), mode="eval").body
    except SyntaxError as exc:
        raise ExpressionError(f"not a valid expression: {exc.msg}") from exc
    _check(tree, set(columns))
    return tree


def _check(node: ast.AST, columns: set[str]) -> None:
    if isinstance(node, ast.Constant):
        if not isinstance(node.value, str | int | float | type(None)) or isinstance(
            node.value, bool
        ):
            raise ExpressionError(f"literal {node.value!r} is not allowed")
        return
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        if isinstance(node.operand, ast.Constant) and type(node.operand.value) in (int, float):
            return
        raise ExpressionError("'-' is only allowed before a number")
    if isinstance(node, ast.Name):
        if node.id not in columns:
            raise ExpressionError(f"{node.id!r} is not a declared source column of this rule")
        return
    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name) or node.func.id not in FUNCTIONS:
            name = node.func.id if isinstance(node.func, ast.Name) else "this call"
            raise ExpressionError(f"{name!r} is not allowed; use {', '.join(FUNCTIONS)}")
        if node.keywords or any(isinstance(a, ast.Starred) for a in node.args):
            raise ExpressionError(f"{node.func.id}: positional arguments only")
        low, high = FUNCTIONS[node.func.id]
        if len(node.args) < low or (high is not None and len(node.args) > high):
            raise ExpressionError(f"{node.func.id}: wrong number of arguments")
        if node.func.id == "cast" and not (
            _is_str(node.args[1]) and CAST_TYPE.match(node.args[1].value.lower())
        ):
            raise ExpressionError("cast: the type must be a literal such as 'decimal(12,2)'")
        if node.func.id == "parse_date" and not _is_str(node.args[1]):
            raise ExpressionError("parse_date: the format must be a string literal")
        for arg in node.args:
            _check(arg, columns)
        return
    raise ExpressionError(f"{type(node).__name__} is not allowed in a mapping expression")


def _is_str(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


# -- DuckDB SQL ---------------------------------------------------------------------------


def to_sql(expr: str, columns: Collection[str]) -> str:
    return _sql(parse(expr, columns))


def _sql(node: ast.AST) -> str:
    if isinstance(node, ast.Constant):
        if node.value is None:
            return "NULL"
        if isinstance(node.value, str):
            return "'" + node.value.replace("'", "''") + "'"
        return repr(node.value)
    if isinstance(node, ast.UnaryOp):
        return "-" + repr(node.operand.value)
    if isinstance(node, ast.Name):
        return '"' + node.id.replace('"', '""') + '"'
    name, args = node.func.id, node.args
    if name == "cast":
        return f"CAST({_sql(args[0])} AS {args[1].value.upper()})"
    if name == "parse_date":
        return f"CAST(strptime({_sql(args[0])}, {_sql(args[1])}) AS DATE)"
    if name == "concat":  # DuckDB concat skips NULLs; keep that explicit
        return "concat(" + ", ".join(_sql(a) for a in args) + ")"
    return f"{name}(" + ", ".join(_sql(a) for a in args) + ")"


# -- Python -------------------------------------------------------------------------------


def to_python(expr: str, columns: Collection[str]) -> Callable[[Mapping[str, Any]], Any]:
    """A function of one row (column name -> value)."""
    return _py(parse(expr, columns))


def _py(node: ast.AST) -> Callable[[Mapping[str, Any]], Any]:
    if isinstance(node, ast.Constant):
        value = node.value
        return lambda row: value
    if isinstance(node, ast.UnaryOp):
        value = -node.operand.value
        return lambda row: value
    if isinstance(node, ast.Name):
        column = node.id
        return lambda row: row[column]
    name = node.func.id
    args = [_py(a) for a in node.args]
    if name == "coalesce":
        return lambda row: next((v for v in (a(row) for a in args) if v is not None), None)
    if name == "concat":
        return lambda row: "".join(str(v) for v in (a(row) for a in args) if v is not None)
    if name == "cast":
        convert = _caster(node.args[1].value.lower())
        return _strict(lambda v, _t: convert(v), args)
    return _strict(_IMPLEMENTATIONS[name], args)


def _strict(fn: Callable[..., Any], args: list[Callable]) -> Callable[[Mapping[str, Any]], Any]:
    def call(row: Mapping[str, Any]) -> Any:
        values = [a(row) for a in args]
        return None if any(v is None for v in values) else fn(*values)

    return call


def _substr(text: str, start: int, length: int | None = None) -> str:
    begin = max(start - 1, 0)  # SQL positions start at 1
    return text[begin:] if length is None else text[begin : begin + length]


def _round(value: Any, digits: int = 0) -> Any:
    rounded = Decimal(str(value)).quantize(Decimal(1).scaleb(-digits), rounding=ROUND_HALF_UP)
    return rounded if isinstance(value, Decimal) else type(value)(rounded)


_IMPLEMENTATIONS: dict[str, Callable[..., Any]] = {
    "trim": lambda s: s.strip(" "),
    "upper": lambda s: s.upper(),
    "lower": lambda s: s.lower(),
    "substr": _substr,
    "parse_date": lambda s, fmt: datetime.strptime(s, fmt).date(),
    "nullif": lambda a, b: None if a == b else a,
    "round": _round,
}


def _caster(type_name: str) -> Callable[[Any], Any]:
    match = CAST_TYPE.match(type_name)
    if match[2]:
        quantum = Decimal(1).scaleb(-int(match[3]))
        return lambda v: Decimal(str(v)).quantize(quantum, rounding=ROUND_HALF_UP)
    return {
        "varchar": str,
        "integer": int,
        "bigint": int,
        "double": float,
        "boolean": lambda v: v if isinstance(v, bool) else str(v).lower() in ("true", "1", "t"),
        "date": lambda v: v if isinstance(v, date) else date.fromisoformat(str(v)),
        "timestamp": lambda v: v if isinstance(v, datetime) else datetime.fromisoformat(str(v)),
    }[type_name]
