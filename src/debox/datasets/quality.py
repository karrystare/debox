"""``dataset.profile`` and ``dataset.check``: local profiling and quality rules (S0).

Both run in an in-memory DuckDB over a published version's Parquet files, with file
access limited to the versions involved. ``profile`` is DuckDB's ``SUMMARIZE`` (mode
``local``: every row, no sampling). ``check`` compiles each rule to a query returning
the violating rows; a rule fails when there is at least one, with up to 20 sample rows.

Rules come inline (``rules``: a list of tables) or from a TOML file (``rules_file``)
holding ``[[rules]]`` entries:

    [[rules]]
    type = "not_null"            # column
    column = "customer_id"
    [[rules]]
    type = "unique"              # columns (one or more)
    columns = ["customer_id"]
    [[rules]]
    type = "accepted_values"     # column, values
    [[rules]]
    type = "range"               # column, min and/or max (inclusive)
    [[rules]]
    type = "relationship"        # column, to (a dataset ref), to_column
    [[rules]]
    type = "freshness"           # column (a timestamp), max_age ("24h", "7d")
    [[rules]]
    type = "sql"                 # sql: a query over view "data" returning violations

Any failed rule makes the result ``failed`` with category ``quality`` (exit code 5).
"""

from __future__ import annotations

import os
import tomllib
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory, Issue, Status
from debox.runtime import HandlerError, Outcome
from debox.storage.scope import parse_age

from .registry import DatasetIndex

SAMPLE_ROWS = 20
RULES = {
    "not_null": ({"column"}, set()),
    "unique": ({"columns"}, set()),
    "accepted_values": ({"column", "values"}, set()),
    "range": ({"column"}, {"min", "max"}),
    "relationship": ({"column", "to", "to_column"}, set()),
    "freshness": ({"column", "max_age"}, set()),
    "sql": ({"sql"}, set()),
}


def connect(directories: list[Path]):
    """In-memory DuckDB that may read only ``directories``."""
    try:
        import duckdb
    except ImportError as exc:
        raise HandlerError(
            ErrorCategory.UNSUPPORTED,
            "DRIVER_MISSING",
            "Profiling needs DuckDB: install the 'data' extra (uv sync --extra data).",
        ) from exc
    con = duckdb.connect()
    allowed = ", ".join(_literal(str(d.resolve()) + os.sep) for d in directories)
    con.execute(f"SET allowed_directories = [{allowed}]")
    con.execute("SET enable_external_access = false")
    con.execute("SET lock_configuration = true")
    return con


def attach(con, index: DatasetIndex, ref: str, view: str) -> dict[str, Any]:
    """Create view ``view`` over a version's Parquet files; return the version."""
    version = index.resolve(ref, include_expired=True)
    manifest, directory = index.manifest(version)
    files = [
        str((directory / f.path).resolve()) for f in manifest.files if f.path.endswith(".parquet")
    ]
    if not files:
        raise _invalid("NOT_TABULAR", f"{version['version_id']} has no Parquet files.")
    listed = ", ".join(_literal(f) for f in files)
    con.execute(f'CREATE VIEW "{view}" AS SELECT * FROM read_parquet([{listed}])')
    return version


def profile(index: DatasetIndex, ref: str) -> Outcome:
    version = index.resolve(ref, include_expired=True)
    con = connect([index.home / version["path"]])
    try:
        attach(con, index, ref, "data")
        cursor = con.execute("SUMMARIZE SELECT * FROM data")
        names = [d[0] for d in cursor.description]
        columns = [dict(zip(names, row, strict=True)) for row in cursor.fetchall()]
        rows = con.execute("SELECT count(*) FROM data").fetchall()[0][0]
    finally:
        con.close()
    return Outcome(
        metrics={"rows": rows, "columns": len(columns)},
        report={
            "version_id": version["version_id"],
            "mode": "local",
            "filters": None,
            "sample": None,
            "coverage": {"rows": rows, "of": rows},
            "columns": columns,
        },
    )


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
        fields = set(rule) - {"type", "name"}
        if required - fields or fields - required - optional:
            raise _invalid(
                "INVALID_RULES",
                f"rule {n} ({kind}) takes {', '.join(sorted(required | optional))}",
            )
        if kind == "range" and not ({"min", "max"} & fields):
            raise _invalid("INVALID_RULES", f"rule {n} (range) needs min or max")
    return [dict(r) for r in rules]


def violations(rule: Mapping[str, Any], now: datetime) -> tuple[str, list[Any]]:
    """The query selecting violating rows from view ``data``, and its parameters."""
    kind = rule["type"]
    if kind == "not_null":
        return f"SELECT * FROM data WHERE {_ident(rule['column'])} IS NULL", []
    if kind == "unique":
        keys = ", ".join(_ident(c) for c in rule["columns"])
        return (
            f"SELECT {keys}, count(*) AS duplicates FROM data "
            f"WHERE ({' AND '.join(f'{_ident(c)} IS NOT NULL' for c in rule['columns'])}) "
            f"GROUP BY {keys} HAVING count(*) > 1",
            [],
        )
    if kind == "accepted_values":
        marks = ", ".join("?" for _ in rule["values"])
        column = _ident(rule["column"])
        return f"SELECT * FROM data WHERE {column} NOT IN ({marks})", list(rule["values"])
    if kind == "range":
        column, tests, args = _ident(rule["column"]), [], []
        if "min" in rule:
            tests.append(f"{column} < ?")
            args.append(rule["min"])
        if "max" in rule:
            tests.append(f"{column} > ?")
            args.append(rule["max"])
        return f"SELECT * FROM data WHERE {' OR '.join(tests)}", args
    if kind == "relationship":
        column, other = _ident(rule["column"]), _ident(rule["to_column"])
        return (
            f"SELECT * FROM data WHERE {column} IS NOT NULL AND {column} NOT IN "
            f"(SELECT {other} FROM ref WHERE {other} IS NOT NULL)",
            [],
        )
    if kind == "freshness":
        cutoff = now - timedelta(seconds=parse_age(rule["max_age"]))
        return (
            f"SELECT max({_ident(rule['column'])}) AS newest FROM data "
            f"HAVING max({_ident(rule['column'])}) IS NULL "
            f"OR max({_ident(rule['column'])})::TIMESTAMPTZ < ?::TIMESTAMPTZ",
            [cutoff.isoformat()],
        )
    return rule["sql"], []


def check(index: DatasetIndex, ref: str, rules: list[dict[str, Any]]) -> Outcome:
    version = index.resolve(ref, include_expired=True)
    refs = {
        r["to"]: index.resolve(r["to"], include_expired=True)
        for r in rules
        if r["type"] == "relationship"
    }
    con = connect([index.home / version["path"], *(index.home / v["path"] for v in refs.values())])
    import duckdb

    results, errors = [], []
    now = datetime.now(UTC)
    try:
        attach(con, index, ref, "data")
        for n, rule in enumerate(rules, 1):
            label = rule.get("name") or f"{n}:{rule['type']}"
            con.execute("DROP VIEW IF EXISTS ref")
            if rule["type"] == "relationship":
                attach(con, index, rule["to"], "ref")
            sql, args = violations(rule, now)
            try:
                count = con.execute(f"SELECT count(*) FROM ({sql})", args).fetchall()[0][0]
                cursor = con.execute(f"SELECT * FROM ({sql}) LIMIT {SAMPLE_ROWS}", args)
                names = [d[0] for d in cursor.description]
                sample = [dict(zip(names, row, strict=True)) for row in cursor.fetchall()]
            except duckdb.Error as exc:
                raise _invalid(
                    "INVALID_RULES", f"{label}: {str(exc).splitlines()[0][:300]}"
                ) from exc
            status = "passed" if count == 0 else "failed"
            results.append(
                {
                    "rule": label,
                    "type": rule["type"],
                    "status": status,
                    "violations": count,
                    "sample": sample,
                }
            )
            if count:
                errors.append(
                    Issue("RULE_FAILED", f"{label}: {count} violating rows", ErrorCategory.QUALITY)
                )
    finally:
        con.close()
    return Outcome(
        status=Status.FAILED if errors else Status.SUCCESS,
        metrics={"rules": len(results), "failed": len(errors)},
        errors=tuple(errors),
        report={"version_id": version["version_id"], "mode": "local", "rules": results},
    )


def _ident(name: Any) -> str:
    if not isinstance(name, str) or not name:
        raise _invalid("INVALID_RULES", "column names must be strings")
    return '"' + name.replace('"', '""') + '"'


def _literal(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
