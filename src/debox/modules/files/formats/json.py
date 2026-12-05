"""JSON and NDJSON readers. Numbers never pass through float.

Values are parsed with ``parse_float=Decimal`` and Python's exact integers. Records are
the top-level array, or the array at ``record_path`` (``"data.items"``); in NDJSON each
line is a record, streamed in bounded memory (a bad line fails with its line number,
never its content).

``flatten``: ``dotted`` (default; nested objects become ``a.b.c`` columns, arrays become
JSON text), ``struct`` (nested Arrow structs, types inferred by Arrow) or ``none`` (one
``json`` text column).

Types come from the ``schema`` option (``{column: arrow type}``) or from the first
``sample_rows`` records (default 10,000). Widening is reported as
``JSON_TYPE_WIDENED:<column>``: int and decimal mixed → decimal, an int beyond int64 →
decimal, other mixes → string. A key first seen after the sample (or outside the
schema) fails with ``SCHEMA_DRIFT`` rather than being dropped. A key repeated within an
object warns ``JSON_DUPLICATE_KEY`` (the last value wins).
"""

from __future__ import annotations

import itertools
import json
import re
from collections.abc import Iterator, Mapping
from decimal import Decimal
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory, Issue
from debox.runtime import HandlerError

FLATTEN = ("dotted", "struct", "none")
INT64 = (-(2**63), 2**63 - 1)


class JsonReader:
    name = "json"
    extensions = (".json",)
    options = frozenset({"record_path", "flatten", "schema", "sample_rows"})
    lines = False

    def sniff(self, path: Path) -> float:
        with open(path, "rb") as fh:
            head = fh.read(256).lstrip()
        return 0.4 if head[:1] in (b"[", b"{") else 0.0

    def describe(self, path, options, warn) -> dict[str, Any]:
        plan = _Plan(options, warn)
        sample = list(itertools.islice(self._records(path, options, warn), plan.sample_rows))
        schema = plan.infer(sample)
        return {
            "columns": [{"name": f.name, "type": str(f.type)} for f in schema],
            "records_sampled": len(sample),
            "flatten": plan.flatten,
            "record_path": options.get("record_path"),
        }

    def batches(self, path, options, size, warn) -> Iterator[Any]:
        import pyarrow as pa

        plan = _Plan(options, warn)
        records = self._records(path, options, warn)
        sample = list(itertools.islice(records, plan.sample_rows))
        schema = plan.infer(sample)
        rows = itertools.chain(sample, records)
        yielded = False
        while chunk := list(itertools.islice(rows, size)):
            yielded = True
            yield plan.batch(chunk, schema)
        if not yielded:
            yield pa.RecordBatch.from_pylist([], schema=schema)

    def _records(self, path: Path, options, warn) -> Iterator[Any]:
        hook = _pairs(warn)
        try:
            document = json.loads(
                path.read_text(encoding="utf-8"), parse_float=Decimal, object_pairs_hook=hook
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _bad(
                "JSON_UNREADABLE",
                f"{path.name}: not UTF-8 JSON (line {getattr(exc, 'lineno', '?')})",
            ) from exc
        for key in _record_path(options):
            if not isinstance(document, dict) or key not in document:
                raise _bad("RECORD_PATH_NOT_FOUND", f"{path.name}: no {key!r} on record_path")
            document = document[key]
        if not isinstance(document, list):
            raise _bad(
                "NOT_RECORDS",
                f"{path.name}: records must be an array (set record_path to the array)",
            )
        yield from document


class NdjsonReader(JsonReader):
    name = "ndjson"
    extensions = (".ndjson", ".jsonl")
    options = frozenset({"flatten", "schema", "sample_rows"})
    lines = True

    def sniff(self, path: Path) -> float:
        with open(path, "rb") as fh:
            first = fh.readline().strip()
        return 0.5 if first.startswith(b"{") and first.endswith(b"}") else 0.0

    def _records(self, path: Path, options, warn) -> Iterator[Any]:
        hook = _pairs(warn)
        with open(path, encoding="utf-8") as fh:
            for number, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                try:
                    yield json.loads(line, parse_float=Decimal, object_pairs_hook=hook)
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise _bad("JSON_BAD_LINE", f"{path.name}: line {number} is not JSON") from exc


class _Plan:
    def __init__(self, options: Mapping[str, Any], warn) -> None:
        self.flatten = options.get("flatten", "dotted")
        if self.flatten not in FLATTEN:
            raise _bad("INVALID_OPTIONS", f"flatten must be one of {', '.join(FLATTEN)}")
        self.sample_rows = options.get("sample_rows", 10_000)
        if (
            isinstance(self.sample_rows, bool)
            or not isinstance(self.sample_rows, int)
            or self.sample_rows < 1
        ):
            raise _bad("INVALID_OPTIONS", "sample_rows must be a positive integer")
        self.schema = options.get("schema")
        if self.schema is not None and not isinstance(self.schema, Mapping):
            raise _bad("INVALID_OPTIONS", "schema must map column names to Arrow types")
        self.warn = warn

    def row(self, record: Any) -> dict[str, Any]:
        if self.flatten == "none":
            return {"json": json.dumps(record, ensure_ascii=False, default=str)}
        if not isinstance(record, dict):
            raise _bad("NOT_RECORDS", "every record must be a JSON object")
        if self.flatten == "struct":
            return record
        out: dict[str, Any] = {}

        def walk(prefix: str, value: Any) -> None:
            if isinstance(value, dict) and value:
                for key, inner in value.items():
                    walk(f"{prefix}.{key}" if prefix else key, inner)
            else:
                out[prefix] = value

        walk("", record)
        return out

    def infer(self, sample: list[Any]):
        import pyarrow as pa

        if self.schema is not None:
            return pa.schema([(name, arrow_type(t)) for name, t in self.schema.items()])
        rows = [self.row(r) for r in sample]
        if self.flatten == "none":
            return pa.schema([("json", pa.string())])
        if self.flatten == "struct":
            try:
                return pa.Table.from_pylist(rows).schema if rows else pa.schema([])
            except (pa.ArrowInvalid, pa.ArrowTypeError) as exc:
                raise _bad(
                    "JSON_TYPE_CONFLICT",
                    "values do not share one type; use "
                    f"flatten=dotted or a schema ({str(exc)[:120]})",
                ) from exc
        names = list(dict.fromkeys(k for r in rows for k in r))
        return pa.schema([(n, self._column_type(n, [r.get(n) for r in rows])) for n in names])

    def _column_type(self, name: str, values: list[Any]):
        import pyarrow as pa

        kinds = {_kind(v) for v in values if v is not None}
        if not kinds:
            return pa.string()
        if kinds == {"bool"}:
            return pa.bool_()
        if kinds <= {"int", "decimal"}:
            ints = [v for v in values if _kind(v) == "int"]
            if kinds == {"int"} and all(INT64[0] <= v <= INT64[1] for v in ints):
                return pa.int64()
            decimals = [Decimal(v) for v in values if v is not None and _kind(v) != "bool"]
            scale = max((-d.as_tuple().exponent for d in decimals), default=0)
            scale = max(scale, 0)
            digits = max(
                (len(d.as_tuple().digits) + d.as_tuple().exponent for d in decimals), default=1
            )
            precision = max(digits, 1) + scale
            if precision > 38:
                self.warn(
                    Issue(f"JSON_TYPE_WIDENED:{name}", f"{name}: more than 38 digits; read as text")
                )
                return pa.string()
            if kinds != {"decimal"}:
                self.warn(
                    Issue(
                        f"JSON_TYPE_WIDENED:{name}",
                        f"{name}: integers and decimals (or very large integers); "
                        f"read as decimal({precision},{scale})",
                    )
                )
            return pa.decimal128(precision, scale)
        if kinds == {"str"}:
            return pa.string()
        self.warn(
            Issue(
                f"JSON_TYPE_WIDENED:{name}",
                f"{name}: mixed {', '.join(sorted(kinds))}; read as text",
            )
        )
        return pa.string()

    def batch(self, records: list[Any], schema):
        import pyarrow as pa

        rows = [self.row(r) for r in records]
        names = set(schema.names)
        extra = {k for r in rows for k in r} - names
        if extra:
            raise _bad(
                "SCHEMA_DRIFT",
                f"keys not in the sample or schema: "
                f"{', '.join(sorted(extra)[:10])}; raise sample_rows or give a schema",
            )
        if self.flatten == "struct":
            try:
                return pa.RecordBatch.from_pylist(rows, schema=schema)
            except (pa.ArrowInvalid, pa.ArrowTypeError) as exc:
                raise _bad(
                    "SCHEMA_DRIFT", f"values differ from the sample ({str(exc)[:120]})"
                ) from exc
        arrays = []
        for field in schema:
            values = [_convert(r.get(field.name), field.type) for r in rows]
            try:
                arrays.append(pa.array(values, type=field.type))
            except (pa.ArrowInvalid, pa.ArrowTypeError, OverflowError) as exc:
                raise _bad(
                    "SCHEMA_DRIFT",
                    f"{field.name}: a value does not fit "
                    f"{field.type}; raise sample_rows or give a schema",
                ) from exc
        return pa.RecordBatch.from_arrays(arrays, schema=schema)


def _convert(value: Any, arrow_type) -> Any:
    import pyarrow as pa

    if value is None:
        return None
    if pa.types.is_string(arrow_type):
        if isinstance(value, str):
            return value
        if isinstance(value, Decimal | int) and not isinstance(value, bool):
            return str(value)
        return json.dumps(value, ensure_ascii=False, default=str)
    if pa.types.is_decimal(arrow_type) and _kind(value) in ("int", "decimal"):
        quantum = Decimal(1).scaleb(-arrow_type.scale)
        exact = Decimal(value).quantize(quantum)
        if exact != Decimal(value):
            raise OverflowError("would round")
        return exact
    return value


def _kind(value: Any) -> str:
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, Decimal):
        return "decimal"
    if isinstance(value, str):
        return "str"
    return "nested"


TYPE = re.compile(r"^decimal128\((\d+),\s*(\d+)\)$")


def arrow_type(text: Any):
    """An Arrow type from its string form: aliases (``int64``, ``string``, ``date32``,
    ``bool``, ``double``), ``decimal128(p, s)`` and ``timestamp[us]`` / ``timestamp[us,
    tz=UTC]``."""
    import pyarrow as pa

    text = str(text).strip()
    if match := TYPE.match(text):
        return pa.decimal128(int(match[1]), int(match[2]))
    if match := re.match(r"^timestamp\[(s|ms|us|ns)(?:,\s*tz=([\w/+:-]+))?\]$", text):
        return pa.timestamp(match[1], tz=match[2])
    try:
        return pa.type_for_alias(text)
    except (ValueError, KeyError) as exc:
        raise _bad("INVALID_OPTIONS", f"not an Arrow type: {text!r}") from exc


def _record_path(options: Mapping[str, Any]) -> list[str]:
    path = options.get("record_path")
    if path is None:
        return []
    if not isinstance(path, str) or not path:
        raise _bad("INVALID_OPTIONS", "record_path must be a dotted key path like data.items")
    return path.split(".")


def _pairs(warn):
    def hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                warn(
                    Issue(
                        "JSON_DUPLICATE_KEY",
                        f"key {key!r} appears twice in an object; the last value is used",
                    )
                )
            out[key] = value
        return out

    return hook


def _bad(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
