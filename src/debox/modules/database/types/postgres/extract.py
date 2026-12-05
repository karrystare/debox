"""PostgreSQL batch reader: bounded, exact-typed extracts as Arrow batches.

The plan describes the statement (``LIMIT 0``) and decides an explicit Arrow type for
every column from its PostgreSQL type before any row is fetched. Rows are then read
through a server-side (named) cursor with ``fetchmany`` and turned into Arrow with that
schema, so a value that does not fit fails instead of being coerced.

Type policy: integers keep their width; ``numeric(p,s)`` is ``decimal128(p,s)``
(``decimal256`` above 38 digits); unconstrained ``numeric`` follows the Oracle ``NUMBER``
policy (``number_as`` / ``number_scale``); ``timestamptz`` becomes UTC; ``timestamp``,
``date``, ``time``, ``bool`` and ``bytea`` map directly; every other type (json, jsonb,
uuid, inet, interval, arrays, enums, ...) is read as its PostgreSQL text form.

Binds use psycopg's named placeholders: ``%(name)s`` in ``where`` and in queries, and a
literal ``%`` must be written ``%%`` whenever binds are passed (always for tables).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator, Mapping
from typing import Any

from debox.contracts import ColumnSchema, ErrorCategory, Issue
from debox.modules.database.adapter import ExtractPlan
from debox.runtime import HandlerError

from .permissions import ObjectRef, RequirementError, quote

LIMIT_BIND = "debox_limit"
DEFAULT_NUMBER_SCALE = 10
NUMBER_AS = frozenset({"decimal", "double"})
# Field metadata on ``ExtractPlan.fetch_schema``: the column's type OID, and whether
# rows must be converted before Arrow sees them.
OID_KEY = b"debox.pg_oid"
CONVERT_KEY = b"debox.convert"

_WARNINGS = {
    "UNCONSTRAINED_NUMBER": "numeric without precision is extracted as a fixed-scale decimal; "
    "values that do not fit the scale fail rather than round.",
    "NUMBER_AS_DOUBLE": "numeric is extracted as a double by request; precision may be lost.",
}


class PostgresBatchReader:
    def plan_table(
        self,
        connection: Any,
        table: str,
        *,
        columns: list[str] | None,
        exclude: list[str],
        where: str | None,
        binds: Mapping[str, Any],
        limit: int,
        options: Mapping[str, Any],
    ) -> ExtractPlan:
        pa = _pyarrow()
        try:
            ref = ObjectRef.parse(table)
        except RequirementError as exc:
            raise ValueError(str(exc)) from exc
        if LIMIT_BIND in binds:
            raise ValueError(f"The bind name {LIMIT_BIND!r} is reserved.")
        number_as, number_scale = _number_options(options)
        _apply_statement_timeout(connection, options)
        described = _describe(connection, f"SELECT * FROM {ref.sql()}", None)
        attributes = _attributes(connection, ref)
        selected = _select(described, columns, exclude)
        sql = f"SELECT {', '.join(quote(d.name) for d in selected)} FROM {ref.sql()}"
        if where:
            sql += f" WHERE ({where})"  # trusted operator input; values still go through binds
        sql += f" LIMIT %({LIMIT_BIND})s"
        return _plan(
            pa,
            connection,
            sql,
            {**binds, LIMIT_BIND: limit},
            selected,
            number_as,
            number_scale,
            attributes,
            pushed=True,
        )

    def plan_query(
        self, connection: Any, sql: str, *, binds: Mapping[str, Any], options: Mapping[str, Any]
    ) -> ExtractPlan:
        pa = _pyarrow()
        number_as, number_scale = _number_options(options)
        _apply_statement_timeout(connection, options)
        described = _describe(connection, sql, dict(binds) or None)
        return _plan(
            pa, connection, sql, dict(binds), described, number_as, number_scale, {}, pushed=False
        )

    def batches(self, connection: Any, plan: ExtractPlan, size: int) -> Iterator[Any]:
        pa = _pyarrow()
        from psycopg.types.string import TextLoader

        fields = list(plan.fetch_schema)
        convert = [(f.metadata or {}).get(CONVERT_KEY) == b"float" for f in fields]
        with (
            connection.transaction(),
            connection.cursor(name=f"debox_{uuid.uuid4().hex}") as cur,
        ):
            for f in fields:
                if pa.types.is_large_string(f.type):
                    # Read json, uuid, arrays, ... as their text form, not Python objects.
                    cur.adapters.register_loader(int(f.metadata[OID_KEY]), TextLoader)
            cur.execute(plan.sql, dict(plan.binds) or None)
            while rows := cur.fetchmany(size):
                arrays = []
                for i, f in enumerate(plan.schema):
                    values = [row[i] for row in rows]
                    if convert[i]:
                        values = [None if v is None else float(v) for v in values]
                    arrays.append(pa.array(values, type=f.type))
                yield pa.Table.from_arrays(arrays, schema=plan.schema)

    def cancel(self, connection: Any) -> None:
        connection.cancel_safe()


class _Column:
    def __init__(self, name: str, oid: int, precision: int | None, scale: int | None) -> None:
        self.name, self.oid, self.precision, self.scale = name, oid, precision, scale


def _describe(connection: Any, sql: str, binds: Mapping[str, Any] | None) -> list[_Column]:
    """Column descriptions without fetching rows."""
    cur = connection.execute(f"SELECT * FROM ({sql}) AS debox_describe LIMIT 0", binds)
    return [_Column(d.name, d.type_code, d.precision, d.scale) for d in cur.description or ()]


def _attributes(connection: Any, ref: ObjectRef) -> dict[str, tuple[str, bool]]:
    """Native type spelling and nullability of a table's columns."""
    rows = connection.execute(
        "SELECT attname, format_type(atttypid, atttypmod), NOT attnotnull FROM pg_attribute "
        "WHERE attrelid = %s::regclass AND attnum > 0 AND NOT attisdropped",
        [ref.sql()],
    ).fetchall()
    return {name: (native, nullable) for name, native, nullable in rows}


def _type_names(connection: Any, oids: list[int]) -> dict[int, tuple[str, str]]:
    rows = connection.execute(
        "SELECT oid::int, typname, format_type(oid, NULL) FROM pg_type WHERE oid = ANY(%s)",
        [oids],
    ).fetchall()
    return {oid: (typname, spelled) for oid, typname, spelled in rows}


def _plan(
    pa, connection, sql, binds, described, number_as, number_scale, attributes, *, pushed
) -> ExtractPlan:
    names = _type_names(connection, sorted({d.oid for d in described}))
    fetch, final, schema_cols, warnings = [], [], [], []
    for d in described:
        typname, spelled = names.get(d.oid, ("", f"oid {d.oid}"))
        arrow_type, warning = map_type(pa, typname, d.precision, d.scale, number_as, number_scale)
        native, nullable = attributes.get(d.name, (None, True))
        if native is None:
            native = (
                f"numeric({d.precision},{d.scale or 0})"
                if typname == "numeric" and (d.precision is not None)
                else spelled
            )
        if warning:
            warnings.append(Issue(warning, f"{d.name}: {_WARNINGS[warning]}"))
        metadata = {OID_KEY: str(d.oid).encode()}
        if typname == "numeric" and pa.types.is_float64(arrow_type):
            metadata[CONVERT_KEY] = b"float"
        fetch.append(pa.field(d.name, arrow_type, metadata=metadata))
        final.append(pa.field(d.name, arrow_type))
        schema_cols.append(ColumnSchema(d.name, str(arrow_type), native, bool(nullable)))
    return ExtractPlan(
        sql=sql,
        binds=binds,
        columns=tuple(schema_cols),
        schema=pa.schema(final),
        fetch_schema=pa.schema(fetch),
        warnings=tuple(warnings),
        limit_pushed_down=pushed,
    )


def map_type(
    pa,
    typname: str,
    precision: int | None,
    scale: int | None,
    number_as: str = "decimal",
    number_scale: int = DEFAULT_NUMBER_SCALE,
) -> tuple[Any, str | None]:
    """(Arrow type, warning code) for a PostgreSQL type name (``pg_type.typname``)."""
    if typname == "numeric":
        if precision is None:
            if number_as == "double":
                return pa.float64(), "NUMBER_AS_DOUBLE"
            return pa.decimal128(38, number_scale), "UNCONSTRAINED_NUMBER"
        scale = scale or 0
        if precision > 38:
            return pa.decimal256(precision, scale), None
        return pa.decimal128(precision, scale), None
    simple = {
        "bool": pa.bool_(),
        "int2": pa.int16(),
        "int4": pa.int32(),
        "int8": pa.int64(),
        "oid": pa.int64(),
        "float4": pa.float32(),
        "float8": pa.float64(),
        "date": pa.date32(),
        "timestamp": pa.timestamp("us"),
        "timestamptz": pa.timestamp("us", tz="UTC"),
        "time": pa.time64("us"),
        "bytea": pa.large_binary(),
    }
    return simple.get(typname, pa.large_string()), None


def _select(described: list[_Column], columns: list[str] | None, exclude: list[str]):
    by_name = {d.name: d for d in described}

    def resolve(name: str) -> str:
        for candidate in (name, name.lower()):
            if candidate in by_name:
                return candidate
        raise ValueError(f"No column named {name!r} in the table.")

    wanted = [resolve(c) for c in columns] if columns else list(by_name)
    dropped = {resolve(c) for c in exclude}
    chosen = [by_name[n] for n in wanted if n not in dropped]
    if not chosen:
        raise ValueError("No columns left to extract.")
    return chosen


def _number_options(options: Mapping[str, Any]) -> tuple[str, int]:
    number_as = options.get("number_as", "decimal")
    if number_as not in NUMBER_AS:
        raise ValueError("number_as must be 'decimal' or 'double'.")
    scale = options.get("number_scale", DEFAULT_NUMBER_SCALE)
    if not isinstance(scale, int) or not 0 <= scale <= 38:
        raise ValueError("number_scale must be an integer from 0 to 38.")
    return number_as, scale


def _apply_statement_timeout(connection: Any, options: Mapping[str, Any]) -> None:
    seconds = options.get("call_timeout")
    if seconds is None:
        return
    if isinstance(seconds, bool) or not isinstance(seconds, int | float) or seconds <= 0:
        raise ValueError("call_timeout must be a positive number of seconds.")
    connection.execute(
        "SELECT set_config('statement_timeout', %s, false)", [str(int(seconds * 1000))]
    )


def _pyarrow():
    try:
        import pyarrow
    except ImportError as exc:
        raise HandlerError(
            ErrorCategory.UNSUPPORTED,
            "DRIVER_MISSING",
            "Extracts need pyarrow: install the 'data' extra (uv sync --extra data).",
        ) from exc
    return pyarrow
