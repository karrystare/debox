"""Executable forms of an approved revision: DuckDB SQL over view ``src``, or Python.

SQL selects one column per field rule. A lookup becomes a ``LEFT JOIN`` on a ``VALUES``
table, matching keys as text (as ``mapping.validate`` does); with ``on_missing = "error"``
a non-NULL key without an entry stops the query with ``error()``. The Python form is a
module whose ``transform(row)`` returns the target row; it compiles each expression with
``debox.mapping.dsl`` (no ``eval``), so it needs debox installed.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from . import dsl

MISSING = "debox mapping: a lookup has no entry for a source key"


def header(revision: Mapping[str, Any], sha256: str, comment: str) -> str:
    return (
        f"{comment} debox mapping {revision['project']} r{revision['rev']} sha256 {sha256}\n"
        f"{comment} source {revision['source']['ref']} -> target {revision['target']['ref']}\n"
    )


def to_sql(revision: Mapping[str, Any], sha256: str) -> str:
    columns, joins = [], []
    for n, rule in enumerate(revision["fields"]):
        alias = f"lk{n}"
        if rule["kind"] == "direct":
            value = _ident(rule["source"][0])
        elif rule["kind"] == "expression":
            value = dsl.to_sql(rule["expr"], rule["source"])
        else:
            lookup = revision["lookups"][rule["lookup"]]
            keys = [f"__k{i}" for i in range(len(rule["source"]))]
            rows = [
                "("
                + ", ".join(
                    [*(_literal(str(v)) for v in e["source"]), _literal(e["target"]), "TRUE"]
                )
                + ")"
                for e in lookup["entries"]
            ]
            names = ", ".join([*keys, "__v", "__hit"])
            table = (
                f"(VALUES {', '.join(rows)}) AS {alias}({names})"
                if rows
                else f"(SELECT {', '.join(f'NULL::VARCHAR AS {k}' for k in keys)}, NULL AS __v, "
                f"NULL::BOOLEAN AS __hit WHERE false) AS {alias}"
            )
            on = " AND ".join(
                f"CAST(src.{_ident(c)} AS VARCHAR) = {alias}.{k}"
                for c, k in zip(rule["source"], keys, strict=True)
            )
            joins.append(f"LEFT JOIN {table} ON {on}")
            value = f"{alias}.__v"
            if lookup["on_missing"] == "error":
                present = " AND ".join(f"src.{_ident(c)} IS NOT NULL" for c in rule["source"])
                value = (
                    f"CASE WHEN {present} AND {alias}.__hit IS NULL "
                    f"THEN error({_literal(MISSING)}) ELSE {alias}.__v END"
                )
        columns.append(f"  {value} AS {_ident(rule['target'])}")
    return (
        header(revision, sha256, "--")
        + "SELECT\n"
        + ",\n".join(columns)
        + "\nFROM src"
        + "".join(f"\n{j}" for j in joins)
        + "\n"
    )


def to_python(revision: Mapping[str, Any], sha256: str) -> str:
    rules = [
        (r["target"], r["kind"], list(r["source"]), r.get("expr"), r.get("lookup"))
        for r in revision["fields"]
    ]
    lookups = {
        name: {
            "on_missing": lk["on_missing"],
            "entries": {tuple(str(v) for v in e["source"]): e["target"] for e in lk["entries"]},
        }
        for name, lk in revision["lookups"].items()
    }
    return (
        header(revision, sha256, "#")
        + f'''"""transform(row) maps one source row (column -> value) to a target row."""

from debox.mapping.dsl import to_python

RULES = {rules!r}
LOOKUPS = {lookups!r}
_EXPRESSIONS = {{t: to_python(e, s) for t, kind, s, e, _ in RULES if kind == "expression"}}


def transform(row):
    out = {{}}
    for target, kind, source, _, lookup in RULES:
        if kind == "direct":
            out[target] = row[source[0]]
        elif kind == "expression":
            out[target] = _EXPRESSIONS[target](row)
        else:
            key = tuple(row[c] for c in source)
            table = LOOKUPS[lookup]
            if None in key:
                out[target] = None
            elif tuple(str(v) for v in key) in table["entries"]:
                out[target] = table["entries"][tuple(str(v) for v in key)]
            elif table["on_missing"] == "error":
                raise LookupError({MISSING!r})
            else:
                out[target] = None
    return out
'''
    )


def _ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _literal(value: Any) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, int | float):
        return repr(value)
    return "'" + str(value).replace("'", "''") + "'"
