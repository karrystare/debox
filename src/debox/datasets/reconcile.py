"""``dataset.reconcile`` (S0): do two versions hold the same rows?

Columns match by name case-insensitively (engines fold names differently). Each side is
reduced to canonical text per column before comparing:

* NULL stays JSON ``null``, distinct from ``''``;
* integers and decimals become ``DECIMAL(38, s)`` at the wider scale of the two sides;
* timestamps with a time zone become UTC ISO; dates and naive timestamps become ISO;
* strings are NFC-normalized; binary becomes hex;
* floats are left out of the row hash and compared with ``float_tolerance``.

Steps: row counts; duplicate keys per side (reported, then excluded); key coverage
(only left, only right, both); row hashes; a mismatch row per differing column; and
optional financial groups (``group_by`` + ``measures``) summed exactly as
``DECIMAL(38, s)`` and compared at tolerance 0. ``exclude`` skips columns that differ by
design (load timestamps, audit columns).

The result is a ``report`` version with ``summary.parquet``, ``mismatches.parquet`` and
``groups.parquet``, whose inputs are both versions. Any difference makes the result
``failed`` with category ``quality`` (exit 5).
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

from debox.contracts import ColumnSchema, ErrorCategory, Issue, SourceReference, Status
from debox.runtime import HandlerError, Outcome

from .publish import DatasetWriter, parquet_module
from .quality import attach, connect
from .registry import DatasetIndex

NUMERIC = re.compile(r"^(TINYINT|SMALLINT|INTEGER|BIGINT|HUGEINT|U\w*INT|DECIMAL\((\d+),(\d+)\))$")
FLOAT = ("FLOAT", "DOUBLE", "REAL")
SAMPLE = 100


def _types(con, view: str) -> dict[str, tuple[str, str]]:
    """lower name -> (native name, DuckDB type)."""
    return {r[0].lower(): (r[0], r[1]) for r in con.execute(f"DESCRIBE {view}").fetchall()}


def _scale(duck_type: str) -> int | None:
    match = NUMERIC.match(duck_type.upper().replace(" ", ""))
    if not match:
        return None
    return int(match[3]) if match[3] else 0


def _canonical(column: str, duck_type: str, scale: int | None) -> str:
    ref = _ident(column)
    upper = duck_type.upper()
    if scale is not None:
        return f"CAST(CAST({ref} AS DECIMAL(38,{scale})) AS VARCHAR)"
    if upper.startswith("TIMESTAMP WITH TIME ZONE"):
        return f"strftime({ref} AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ')"
    if upper.startswith(("TIMESTAMP", "DATE")):
        return f"strftime(CAST({ref} AS TIMESTAMP), '%Y-%m-%dT%H:%M:%S.%f')"
    if upper in ("VARCHAR",) or upper.startswith("VARCHAR"):
        return f"nfc_normalize({ref})"
    if upper == "BLOB":
        return f"hex({ref})"
    return f"CAST({ref} AS VARCHAR)"


def reconcile(
    index: DatasetIndex,
    left: str,
    right: str,
    *,
    keys: Sequence[str],
    group_by: Sequence[str] = (),
    measures: Sequence[str] = (),
    exclude: Sequence[str] = (),
    float_tolerance: float = 1e-9,
    dataset: str | None,
    run_id: str,
) -> Outcome:
    lv = index.resolve(left, include_expired=True)
    rv = index.resolve(right, include_expired=True)
    con = connect([index.home / lv["path"], index.home / rv["path"]])
    try:
        attach(con, index, left, "l")
        attach(con, index, right, "r")
        lt, rt = _types(con, "l"), _types(con, "r")
        skip = {c.lower() for c in exclude}
        shared = [c for c in lt if c in rt and c not in skip]
        wanted = [c.lower() for c in (*keys, *group_by, *measures)]
        missing = [c for c in wanted if c not in shared]
        if missing:
            raise _invalid("UNKNOWN_COLUMNS", f"Not in both versions: {', '.join(missing)}")
        if not keys:
            raise _invalid("MISSING_PARAMS", "keys (one or more columns) are required")

        floats = [c for c in shared if lt[c][1].upper() in FLOAT or rt[c][1].upper() in FLOAT]
        scales = {}
        for c in shared:
            ls, rs = _scale(lt[c][1]), _scale(rt[c][1])
            if ls is not None and rs is not None:
                scales[c] = max(ls, rs)
        exact = [c for c in shared if c not in floats]
        key_cols = [k.lower() for k in keys]

        def side(view: str, types: Mapping[str, tuple[str, str]]) -> str:
            canon = {c: _canonical(types[c][0], types[c][1], scales.get(c)) for c in exact}
            fields = ", ".join(f"{canon[c]} AS {_ident('c_' + c)}" for c in exact)
            floats_sql = "".join(
                f", CAST({_ident(types[c][0])} AS DOUBLE) AS {_ident('f_' + c)}" for c in floats
            )
            key_json = "to_json([" + ", ".join(canon[k] for k in key_cols) + "])"
            row = "md5(to_json([" + ", ".join(canon[c] for c in exact) + "]))"
            return f"SELECT {key_json} AS k, {row} AS h, {fields}{floats_sql} FROM {view}"

        con.execute(f"CREATE TEMP TABLE cl AS {side('l', lt)}")
        con.execute(f"CREATE TEMP TABLE cr AS {side('r', rt)}")
        counts = {s: con.execute(f"SELECT count(*) FROM c{s}").fetchall()[0][0] for s in "lr"}
        dupes = {
            s: [
                r[0]
                for r in con.execute(
                    f"SELECT k FROM c{s} GROUP BY k HAVING count(*) > 1 ORDER BY k"
                ).fetchall()
            ]
            for s in "lr"
        }
        for s in "lr":  # duplicate keys are reported, then left out of the comparison
            con.execute(
                f"DELETE FROM c{s} WHERE k IN (SELECT k FROM c{s} GROUP BY k HAVING count(*) > 1)"
            )
        only_left = con.execute("SELECT count(*) FROM cl ANTI JOIN cr USING (k)").fetchall()[0][0]
        only_right = con.execute("SELECT count(*) FROM cr ANTI JOIN cl USING (k)").fetchall()[0][0]
        both = con.execute("SELECT count(*) FROM cl JOIN cr USING (k)").fetchall()[0][0]

        tests = [
            f"SELECT k, '{c}' AS \"column\", CAST(l.{_ident('c_' + c)} AS VARCHAR) AS left_value, "
            f"CAST(r.{_ident('c_' + c)} AS VARCHAR) AS right_value FROM cl l JOIN cr r USING (k) "
            f"WHERE l.h <> r.h AND l.{_ident('c_' + c)} IS DISTINCT FROM r.{_ident('c_' + c)}"
            for c in exact
            if c not in key_cols
        ] + [
            f"SELECT k, '{c}' AS \"column\", CAST(l.{_ident('f_' + c)} AS VARCHAR) AS left_value, "
            f"CAST(r.{_ident('f_' + c)} AS VARCHAR) AS right_value FROM cl l JOIN cr r USING (k) "
            f"WHERE (l.{_ident('f_' + c)} IS NULL) <> (r.{_ident('f_' + c)} IS NULL) "
            f"OR abs(l.{_ident('f_' + c)} - r.{_ident('f_' + c)}) > {float(float_tolerance)!r}"
            for c in floats
        ]
        mismatches = (
            _rows(con, " UNION ALL ".join(tests) + ' ORDER BY k, "column"') if tests else []
        )
        mismatches += [
            {"k": k, "column": "<row>", "left_value": "present", "right_value": None}
            for k in _keys(con, "SELECT k FROM cl ANTI JOIN cr USING (k) ORDER BY k")
        ] + [
            {"k": k, "column": "<row>", "left_value": None, "right_value": "present"}
            for k in _keys(con, "SELECT k FROM cr ANTI JOIN cl USING (k) ORDER BY k")
        ]

        groups: list[dict[str, Any]] = []
        if group_by or measures:
            if not (group_by and measures):
                raise _invalid("INVALID_PARAMS", "group_by and measures go together")
            groups = _groups(
                con, lt, rt, [g.lower() for g in group_by], [m.lower() for m in measures], scales
            )
    finally:
        con.close()

    group_diffs = [g for g in groups if not g["equal"]]
    summary = {
        "left": lv["version_id"],
        "right": rv["version_id"],
        "left_rows": counts["l"],
        "right_rows": counts["r"],
        "left_duplicate_keys": len(dupes["l"]),
        "right_duplicate_keys": len(dupes["r"]),
        "only_left": only_left,
        "only_right": only_right,
        "matched_keys": both,
        "mismatched_values": sum(1 for m in mismatches if m["column"] != "<row>"),
        "group_differences": len(group_diffs),
        "float_columns": ", ".join(floats) or None,
        "excluded_columns": ", ".join(sorted(skip)) or None,
    }
    matched = not (mismatches or group_diffs or dupes["l"] or dupes["r"])
    name = dataset or f"reconcile.{lv['dataset']}.{rv['dataset']}"[:100]
    manifest, final = _publish(index, name, run_id, summary, mismatches, groups, lv, rv)
    index.index(final)
    errors = (
        ()
        if matched
        else (
            Issue(
                "RECONCILE_DIFFERENCES",
                f"{summary['mismatched_values']} value, {only_left + only_right} key and "
                f"{len(group_diffs)} group differences",
                ErrorCategory.QUALITY,
            ),
        )
    )
    return Outcome(
        status=Status.SUCCESS if matched else Status.FAILED,
        metrics={k: v for k, v in summary.items() if isinstance(v, int)},
        errors=errors,
        report={
            "matched": matched,
            "version_id": manifest.version_id,
            "path": str(final),
            "summary": summary,
            "duplicate_keys": {"left": dupes["l"][:SAMPLE], "right": dupes["r"][:SAMPLE]},
            "mismatches": mismatches[:SAMPLE],
            "groups": group_diffs[:SAMPLE],
        },
    )


def _groups(con, lt, rt, group_by, measures, scales) -> list[dict[str, Any]]:
    out = []
    for measure in measures:
        scale = scales.get(measure)
        if scale is None:
            raise _invalid("INVALID_PARAMS", f"measure {measure} must be a decimal or integer")

        def summed(view, types, measure=measure, scale=scale):
            dims = ", ".join(
                f"{_canonical(types[g][0], types[g][1], scales.get(g))} AS {_ident('g_' + g)}"
                for g in group_by
            )
            total = f"sum(CAST({_ident(types[measure][0])} AS DECIMAL(38,{scale})))"
            return f"SELECT {dims}, {total} AS total FROM {view} GROUP BY ALL"

        join = " AND ".join(
            f"l.{_ident('g_' + g)} IS NOT DISTINCT FROM r.{_ident('g_' + g)}" for g in group_by
        )
        dims = ", ".join(
            f"coalesce(l.{_ident('g_' + g)}, r.{_ident('g_' + g)}) AS {_ident(g)}" for g in group_by
        )
        rows = _rows(
            con,
            f"SELECT {dims}, CAST(l.total AS VARCHAR) AS left, CAST(r.total AS VARCHAR) AS right, "
            f"CAST(coalesce(l.total, 0) - coalesce(r.total, 0) AS VARCHAR) AS difference, "
            f"l.total IS NOT DISTINCT FROM r.total AS equal "
            f"FROM ({summed('l', lt)}) l FULL JOIN ({summed('r', rt)}) r ON {join} ORDER BY ALL",
        )
        for row in rows:
            group = {g: row.pop(g) for g in group_by}
            out.append({"measure": measure, "group": group, **row})
    return out


def _publish(index, name, run_id, summary, mismatches, groups, lv, rv):
    pq = parquet_module()
    import pyarrow as pa  # present whenever pyarrow.parquet is

    writer = DatasetWriter(index.home, name, run_id)
    try:
        pq.write_table(
            pa.table({k: [v] for k, v in summary.items()}), writer.staging / "summary.parquet"
        )
        mismatch_cols = ("k", "column", "left_value", "right_value")
        pq.write_table(
            pa.table({c: pa.array([m[c] for m in mismatches], pa.string()) for c in mismatch_cols}),
            writer.staging / "mismatches.parquet",
        )
        group_cols = ("measure", "group", "left", "right", "difference", "equal")
        pq.write_table(
            pa.table(
                {
                    c: pa.array(
                        [
                            json.dumps(g[c], ensure_ascii=False) if c == "group" else g[c]
                            for g in groups
                        ],
                        pa.bool_() if c == "equal" else pa.string(),
                    )
                    for c in group_cols
                }
            ),
            writer.staging / "groups.parquet",
        )
        return writer.publish(
            row_count=len(mismatches),
            columns=[ColumnSchema(c, "string") for c in mismatch_cols],
            fmt="report",
            source=SourceReference(input_version_ids=(lv["version_id"], rv["version_id"])),
            tool="dataset.reconcile",
        )
    except BaseException:
        writer.discard()
        raise


def _rows(con, sql: str) -> list[dict[str, Any]]:
    cursor = con.execute(sql)
    names = [d[0] for d in cursor.description]
    return [dict(zip(names, row, strict=True)) for row in cursor.fetchall()]


def _keys(con, sql: str) -> list[str]:
    return [r[0] for r in con.execute(sql).fetchall()]


def _ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
