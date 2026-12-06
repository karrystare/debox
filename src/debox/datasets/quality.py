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
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory, Issue, Status
from debox.lake.rules import RULES, evaluate, load_rules, violations  # noqa: F401
from debox.runtime import HandlerError, Outcome

from .registry import DatasetIndex

SAMPLE_ROWS = 20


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


def check(index: DatasetIndex, ref: str, rules: list[dict[str, Any]]) -> Outcome:
    version = index.resolve(ref, include_expired=True)
    refs = {
        r["to"]: index.resolve(r["to"], include_expired=True)
        for r in rules
        if r["type"] == "relationship"
    }
    con = connect([index.home / version["path"], *(index.home / v["path"] for v in refs.values())])
    errors = []
    try:
        attach(con, index, ref, "data")
        views = {}
        for to in refs:
            views[to] = f"ref{len(views)}"
            attach(con, index, to, views[to])
        verdicts = evaluate(con, "data", rules, datetime.now(UTC), sample=SAMPLE_ROWS, views=views)
        results = []
        for v in verdicts:
            failed = not v["passed"] and v["level"] == "error"
            results.append(
                {
                    "rule": v["rule"],
                    "type": v["type"],
                    "status": "failed" if failed else "passed",
                    "violations": v["violations"],
                    "sample": v["sample"],
                }
            )
            if failed:
                errors.append(
                    Issue(
                        "RULE_FAILED",
                        f"{v['rule']}: {v['violations']} violating rows",
                        ErrorCategory.QUALITY,
                    )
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
