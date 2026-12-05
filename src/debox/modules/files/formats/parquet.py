"""Parquet reader. ``describe`` reads only the footer. ``file.ingest`` publishes Parquet
inputs as they are (``zero_copy``): a hard link on the same volume, else a copy, checked
by sha256. Option ``expected_schema`` (``{column: arrow type}``, e.g. ``"int64"``,
``"decimal128(12, 2)"``) fails with ``SCHEMA_MISMATCH`` when a listed column is missing or
has another type."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory
from debox.datasets.publish import parquet_module
from debox.runtime import HandlerError


class ParquetReader:
    name = "parquet"
    extensions = (".parquet",)
    options = frozenset({"expected_schema"})
    zero_copy = True

    def sniff(self, path: Path) -> float:
        with open(path, "rb") as fh:
            return 1.0 if fh.read(4) == b"PAR1" else 0.0

    def describe(self, path, options, warn) -> dict[str, Any]:
        with self._open(path) as pf:
            meta = pf.metadata
            schema = pf.schema_arrow
            self.check(path, schema, options)
            return {
                "columns": [{"name": f.name, "type": str(f.type)} for f in schema],
                "rows": meta.num_rows,
                "created_by": meta.created_by,
                "row_groups": [
                    {"rows": meta.row_group(i).num_rows, "bytes": meta.row_group(i).total_byte_size}
                    for i in range(meta.num_row_groups)
                ],
            }

    def batches(self, path, options, size, warn) -> Iterator[Any]:
        import pyarrow as pa

        with self._open(path) as pf:
            self.check(path, pf.schema_arrow, options)
            yielded = False
            for batch in pf.iter_batches(batch_size=size):
                yielded = True
                yield batch
            if not yielded:
                yield pa.RecordBatch.from_pylist([], schema=pf.schema_arrow)

    def check(self, path: Path, schema, options: Mapping[str, Any]) -> None:
        expected = options.get("expected_schema") or {}
        if not isinstance(expected, Mapping):
            raise HandlerError(
                ErrorCategory.INVALID_INPUT,
                "INVALID_OPTIONS",
                "expected_schema must map column names to types",
            )
        actual = {f.name: str(f.type) for f in schema}
        wrong = [
            f"{c} ({actual.get(c, 'missing')}, expected {t})"
            for c, t in expected.items()
            if actual.get(c) != str(t)
        ]
        if wrong:
            raise HandlerError(
                ErrorCategory.INVALID_INPUT, "SCHEMA_MISMATCH", f"{path.name}: " + "; ".join(wrong)
            )

    def _open(self, path: Path):
        pq = parquet_module()
        try:
            return pq.ParquetFile(path)
        except Exception as exc:  # noqa: BLE001 - pyarrow raises several types here
            raise HandlerError(
                ErrorCategory.INVALID_INPUT,
                "PARQUET_UNREADABLE",
                f"{path.name}: {type(exc).__name__}",
            ) from exc
