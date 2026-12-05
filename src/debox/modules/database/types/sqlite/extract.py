"""SQLite batch reader: declared types and the storage classes actually present.

SQLite stores any value in any column, so the plan scans the selected rows once
(``typeof`` per column) before reading. The Arrow type follows the storage classes:
integer → int64, integer/real → float64, text → string, blob → binary. Two exceptions
follow the declared type: ``DECIMAL(p,s)`` / ``NUMERIC(p,s)`` → ``decimal128(p,s)``
(a value that would round fails), and text in a ``DATE`` / ``DATETIME`` / ``TIMESTAMP``
column → date32 / UTC timestamp (naive values are UTC, as SQLite's own date functions
write them; an unparseable value fails). Any other mix of storage classes is
``SQLITE_MIXED_TYPES`` and the column is read as text, never coerced silently.

Binds use ``:name``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from datetime import UTC, date, datetime
from decimal import Decimal, InvalidOperation
from typing import Any

from debox.contracts import ColumnSchema, Issue
from debox.modules.database.adapter import ExtractPlan

from .catalog import SCHEMA, _quote

LIMIT_BIND = "debox_limit"
DECIMAL = re.compile(r"^\s*(?:DECIMAL|NUMERIC)\s*\(\s*(\d+)\s*(?:,\s*(\d+)\s*)?\)\s*$", re.I)
NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]*$")


class SqliteBatchReader:
    def plan_table(self, connection, table, *, columns, exclude, where, binds, limit, options):
        pa = _pyarrow()
        schema, name = _table(table)
        if LIMIT_BIND in binds:
            raise ValueError(f"The bind name {LIMIT_BIND!r} is reserved.")
        info = {
            r[1]: (r[2], not r[3] and not r[5])
            for r in connection.execute(f"PRAGMA {schema}.table_xinfo({_quote(name)})")
        }
        if not info:
            raise ValueError(f"No table {name!r}.")
        by_lower = {k.lower(): k for k in info}

        def resolve(column: str) -> str:
            if column in info or column.lower() in by_lower:
                return column if column in info else by_lower[column.lower()]
            raise ValueError(f"No column named {column!r} in the table.")

        wanted = [resolve(c) for c in columns] if columns else list(info)
        dropped = {resolve(c) for c in exclude}
        chosen = [c for c in wanted if c not in dropped]
        if not chosen:
            raise ValueError("No columns left to extract.")
        source = f"{schema}.{_quote(name)}" + (f" WHERE ({where})" if where else "")
        return _plan(
            pa,
            connection,
            source,
            chosen,
            {c: info[c] for c in chosen},
            {**binds, LIMIT_BIND: limit},
            f" LIMIT :{LIMIT_BIND}",
            pushed=True,
        )

    def plan_query(self, connection, sql, *, binds, options):
        pa = _pyarrow()
        cur = connection.execute(f"SELECT * FROM ({sql}) LIMIT 0", dict(binds))
        names = [d[0] for d in cur.description or ()]
        if len(set(names)) != len(names):
            raise ValueError("The query returns two columns with the same name; alias them.")
        return _plan(
            pa,
            connection,
            f"({sql})",
            names,
            {n: ("", True) for n in names},
            dict(binds),
            "",
            pushed=False,
        )

    def batches(self, connection, plan: ExtractPlan, size: int) -> Iterator[Any]:
        pa = _pyarrow()
        cur = connection.execute(plan.sql, dict(plan.binds))
        try:
            while rows := cur.fetchmany(size):
                arrays = []
                for i, field in enumerate(plan.schema):
                    values = [_convert(row[i], field) for row in rows]
                    arrays.append(pa.array(values, type=field.type))
                yield pa.Table.from_arrays(arrays, schema=plan.schema)
        finally:
            cur.close()

    def cancel(self, connection) -> None:
        connection.interrupt()


def _plan(pa, connection, source, names, info, binds, limit_sql, *, pushed) -> ExtractPlan:
    probe = ", ".join(f"group_concat(DISTINCT typeof({_quote(n)}))" for n in names)
    seen = connection.execute(
        f"SELECT {probe} FROM {source}", binds_without_limit(binds)
    ).fetchone()
    select, fields, columns, warnings = [], [], [], []
    for n, classes in zip(names, seen, strict=True):
        declared, nullable = info[n]
        kinds = set((classes or "").split(",")) - {"", "null"}
        arrow, cast = _type(pa, declared, kinds)
        if arrow is None:
            arrow, cast = pa.large_string(), True
            warnings.append(
                Issue(
                    "SQLITE_MIXED_TYPES",
                    f"{n}: holds {', '.join(sorted(kinds))} values; read as text",
                )
            )
        q = _quote(n)
        select.append(f"CAST({q} AS TEXT) AS {q}" if cast else q)
        fields.append(pa.field(n, arrow))
        columns.append(ColumnSchema(n, str(arrow), declared or None, bool(nullable)))
    sql = f"SELECT {', '.join(select)} FROM {source}{limit_sql}"
    return ExtractPlan(
        sql=sql,
        binds=binds,
        columns=tuple(columns),
        schema=pa.schema(fields),
        warnings=tuple(warnings),
        limit_pushed_down=pushed,
    )


def binds_without_limit(binds: Mapping[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in binds.items() if k != LIMIT_BIND}


def _type(pa, declared: str, kinds: set[str]):
    """(Arrow type, read as text) for a column; ``(None, _)`` for a mix."""
    upper = declared.upper()
    if (m := DECIMAL.match(declared)) and kinds <= {"integer", "real", "text"}:
        precision, scale = int(m[1]), int(m[2] or 0)
        return (
            pa.decimal128(precision, scale) if precision <= 38 else pa.decimal256(precision, scale)
        ), False
    if kinds == {"text"} and upper in ("DATE",):
        return pa.date32(), False
    if kinds == {"text"} and upper in ("DATETIME", "TIMESTAMP"):
        return pa.timestamp("us", tz="UTC"), False
    if not kinds:
        return pa.large_string(), True
    if kinds == {"integer"}:
        return pa.int64(), False
    if kinds <= {"integer", "real"}:
        return pa.float64(), False
    if kinds == {"text"}:
        return pa.large_string(), False
    if kinds == {"blob"}:
        return pa.large_binary(), False
    return None, True


def _convert(value: Any, field) -> Any:
    import pyarrow as pa

    if value is None:
        return None
    t = field.type
    try:
        if pa.types.is_decimal(t):
            exact = Decimal(repr(value) if isinstance(value, float) else str(value))
            quantized = exact.quantize(Decimal(1).scaleb(-t.scale))
            if quantized != exact:
                raise ValueError("would round")
            return quantized
        if pa.types.is_date32(t):
            return date.fromisoformat(value)
        if pa.types.is_timestamp(t):
            parsed = datetime.fromisoformat(value)
            return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
        if pa.types.is_floating(t):
            return float(value)
    except (ValueError, InvalidOperation) as exc:
        raise ValueError(f"{field.name}: a value does not fit {t}") from exc
    return value


def _table(table: str) -> tuple[str, str]:
    schema, _, name = table.rpartition(".")
    schema = schema or SCHEMA
    if schema.lower() != SCHEMA or not NAME.match(name):
        raise ValueError("Give the table as name or main.name.")
    return SCHEMA, name


def _pyarrow():
    from debox.datasets.publish import parquet_module

    parquet_module()  # raises DRIVER_MISSING without the 'data' extra
    import pyarrow

    return pyarrow
