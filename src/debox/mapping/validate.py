"""``mapping.validate``: findings ``{level, code, where, message}`` for one revision.

Errors block approval; warnings do not, except ``UNMAPPED_SOURCE``, which is an error at
approval (``strict``). Column names match case-insensitively; types compare by family
(``family``), so an Arrow ``decimal128(12,2)`` and a catalog ``decimal`` agree.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping
from typing import Any

from debox.datasets.quality import connect

from . import dsl
from .store import MappingStore

SAMPLE = 20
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


def validate(store: MappingStore, revision: Mapping[str, Any], *, strict: bool) -> list[dict]:
    findings: list[dict[str, Any]] = []

    def add(level: str, code: str, where: str, message: str, **extra: Any) -> None:
        findings.append({"level": level, "code": code, "where": where, "message": message, **extra})

    source_cols = {c["name"].lower(): c for c in store.columns(revision["source"])}
    target_cols = {c["name"].lower(): c for c in store.columns(revision["target"])}
    lookups = revision["lookups"]

    seen: dict[str, int] = {}
    used_sources: set[str] = set()
    for n, rule in enumerate(revision["fields"]):
        where = f"fields[{n}] {rule['target']}"
        target = rule["target"].lower()
        if target in seen:
            add(
                "error",
                "CONFLICTING_RULES",
                where,
                f"{rule['target']} already has a rule (fields[{seen[target]}])",
            )
        seen.setdefault(target, n)
        if target not in target_cols:
            add("error", "UNKNOWN_TARGET_COLUMN", where, f"{rule['target']} is not in the target")
        for column in rule["source"]:
            used_sources.add(column.lower())
            if column.lower() not in source_cols:
                add("error", "UNKNOWN_SOURCE_COLUMN", where, f"{column} is not in the source")
        if target in target_cols and all(c.lower() in source_cols for c in rule["source"]):
            got = _result_family(rule, source_cols, lookups)
            want = family(target_cols[target]["type"])
            if not compatible(got, want):
                add("error", "TYPE_INCOMPATIBLE", where, f"{got} to {want} needs an explicit cast")

    for name, column in target_cols.items():
        if not column["nullable"] and name not in seen:
            add(
                "error",
                "UNMAPPED_REQUIRED_TARGET",
                column["name"],
                f"{column['name']} is NOT NULL and has no rule",
            )

    decisions = {u["source"].lower(): u["decision"] for u in revision["unmapped"]}
    for name, column in source_cols.items():
        if name not in used_sources and decisions.get(name, "pending") == "pending":
            add(
                "error" if strict else "warning",
                "UNMAPPED_SOURCE",
                column["name"],
                f"{column['name']} has no rule and no decision",
            )

    for name, lookup in lookups.items():
        targets: dict[tuple, list[Any]] = {}
        for entry in lookup["entries"]:
            targets.setdefault(tuple(entry["source"]), []).append(entry["target"])
        for key, values in targets.items():
            if len(values) > 1:
                distinct = {repr(v) for v in values}
                add(
                    "error" if len(distinct) > 1 else "warning",
                    "AMBIGUOUS_KEY" if len(distinct) > 1 else "DUPLICATE_KEY",
                    f"lookups.{name}",
                    f"key {list(key)} maps to {values}",
                )
        missing = [k for k in lookup["key"] if k.lower() not in source_cols]
        for column in missing:
            add(
                "error",
                "UNKNOWN_SOURCE_COLUMN",
                f"lookups.{name}",
                f"{column} is not in the source",
            )
        if lookup["on_missing"] == "error" and not missing:
            values, sample, _ = unmapped_values(store, revision, lookup, source_cols, set(targets))
            if values:
                add(
                    "error",
                    "UNMAPPED_VALUES",
                    f"lookups.{name}",
                    f"{values} distinct source keys have no entry",
                    sample=sample,
                )
    return findings


def _result_family(rule: Mapping, source_cols: Mapping, lookups: Mapping) -> str:
    if rule["kind"] == "direct":
        return family(source_cols[rule["source"][0].lower()]["type"])
    if rule["kind"] == "lookup":
        kinds = {_py_family(e["target"]) for e in lookups[rule["lookup"]]["entries"]}
        return kinds.pop() if len(kinds) == 1 else "other"

    def walk(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return family(source_cols[node.id.lower()]["type"])
        if isinstance(node, ast.Constant | ast.UnaryOp):
            return _py_family(node.value if isinstance(node, ast.Constant) else -1)
        name = node.func.id
        if name == "cast":
            return family(node.args[1].value)
        if name == "parse_date":
            return "date"
        if name in ("trim", "upper", "lower", "substr", "concat"):
            return "string"
        return walk(node.args[0])  # coalesce, nullif, round keep their first argument's type

    return walk(dsl.parse(rule["expr"], rule["source"]))


def _py_family(value: Any) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "string"
    return "other"


def unmapped_values(store, revision, lookup, source_cols, known) -> tuple[int, list, int]:
    """Distinct non-NULL source keys without a lookup entry: count, sample, all keys."""
    directory, files = store.source_files(revision["source"])
    if not files:
        return 0, [], 0
    con = connect([directory])
    try:
        listed = ", ".join("'" + str(f.resolve()).replace("'", "''") + "'" for f in files)
        names = [
            '"' + source_cols[k.lower()]["name"].replace('"', '""') + '"' for k in lookup["key"]
        ]
        cols = ", ".join(f"CAST({n} AS VARCHAR)" for n in names)
        rows = con.execute(
            f"SELECT DISTINCT {cols} FROM read_parquet([{listed}]) "
            f"WHERE {' AND '.join(f'{n} IS NOT NULL' for n in names)} ORDER BY ALL"
        ).fetchall()
    finally:
        con.close()
    as_text = {tuple(str(v) for v in key) for key in known}
    missing = [list(r) for r in rows if tuple(r) not in as_text]
    return len(missing), missing[:SAMPLE], len(rows)
