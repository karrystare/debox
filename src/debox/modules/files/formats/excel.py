"""Excel reader (``.xlsx``, ``.xlsm``) with openpyxl in read-only, data-only mode.

Macros never run: ``.xlsm`` is read as data. ``.xls`` (BIFF) is refused with
``XLS_NOT_SUPPORTED``: save it as ``.xlsx``. Options: ``sheet`` (name or 0-based index,
default the first), ``header_row`` (1-based, default 1), ``range`` (``"B2:F100"``; the
header is its first row) and ``skip_rows`` (data rows to skip after the header).

Dates use the workbook's own epoch (1900 or 1904), as openpyxl reads them. Text cells
stay text, so ``001`` keeps its zeros. A merged area takes its top-left value
(``EXCEL_MERGED_CELLS`` warns). A formula with no cached value (the file was saved by a
tool that does not calculate) fails with ``FORMULA_NOT_CACHED`` instead of reading as
empty. Column types: all integers → int64, numbers → double, all dates at midnight →
date32, dates → timestamp, booleans → bool, otherwise string (mixes warn
``EXCEL_TYPE_WIDENED:<column>``).
"""

from __future__ import annotations

import zipfile
from collections.abc import Iterator, Mapping
from datetime import date, datetime, time
from pathlib import Path
from typing import Any
from xml.etree.ElementTree import iterparse

from debox.contracts import ErrorCategory, Issue
from debox.runtime import HandlerError

NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
SAMPLE = 10_000


class ExcelReader:
    name = "excel"
    extensions = (".xlsx", ".xlsm", ".xls")
    options = frozenset({"sheet", "header_row", "range", "skip_rows"})

    def sniff(self, path: Path) -> float:
        if not zipfile.is_zipfile(path):
            return 0.0
        with zipfile.ZipFile(path) as z:
            return 0.9 if "xl/workbook.xml" in z.namelist() else 0.0

    def describe(self, path, options, warn) -> dict[str, Any]:
        with _Book(path) as book:
            ws = book.sheet(options)
            columns, _ = _columns(book, ws, options, warn)
            sheets = [
                {"name": s.title, "rows": s.max_row, "columns": s.max_column}
                for s in book.wb.worksheets
            ]
            return {
                "columns": [{"name": n, "type": str(t)} for n, t in columns],
                "sheet": ws.title,
                "sheets": sheets,
                "epoch": book.wb.epoch.year,
            }

    def batches(self, path, options, size, warn) -> Iterator[Any]:
        import pyarrow as pa

        with _Book(path) as book:
            ws = book.sheet(options)
            columns, rows = _columns(book, ws, options, warn)
            schema = pa.schema(columns)
            yielded = False
            chunk: list[tuple] = []
            for row in rows():
                chunk.append(row)
                if len(chunk) == size:
                    yielded = True
                    yield _batch(chunk, schema)
                    chunk = []
            if chunk or not yielded:
                yield _batch(chunk, schema)


class _Book:
    def __init__(self, path: Path) -> None:
        if path.suffix.lower() == ".xls":
            raise HandlerError(
                ErrorCategory.UNSUPPORTED,
                "XLS_NOT_SUPPORTED",
                f"{path.name}: .xls (Excel 97-2003) is not read; "
                "open it in Excel or LibreOffice and save as .xlsx.",
            )
        self.path = path

    def __enter__(self) -> _Book:
        from debox.mapping.review import openpyxl_module

        try:
            self.wb = openpyxl_module().load_workbook(
                self.path, read_only=True, data_only=True, keep_vba=False
            )
        except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
            raise _bad("EXCEL_UNREADABLE", f"{self.path.name}: {type(exc).__name__}") from exc
        return self

    def __exit__(self, *exc) -> None:
        self.wb.close()

    def sheet(self, options: Mapping[str, Any]):
        wanted = options.get("sheet", 0)
        if isinstance(wanted, int) and not isinstance(wanted, bool):
            if not 0 <= wanted < len(self.wb.worksheets):
                raise _bad("SHEET_NOT_FOUND", f"no sheet number {wanted}")
            return self.wb.worksheets[wanted]
        if wanted not in self.wb.sheetnames:
            raise _bad(
                "SHEET_NOT_FOUND", f"no sheet {wanted!r}; sheets: {', '.join(self.wb.sheetnames)}"
            )
        return self.wb[wanted]

    def scan(self, ws) -> tuple[list[str], list[str]]:
        """Uncached formula cells and merged ranges, streamed from the sheet's XML."""
        uncached, merged = [], []
        with zipfile.ZipFile(self.path) as z, z.open(ws._worksheet_path) as fh:
            for _, el in iterparse(fh):
                if el.tag == NS + "c":
                    if el.find(NS + "f") is not None:
                        value = el.find(NS + "v")
                        if value is None or not (value.text or "").strip():
                            uncached.append(el.get("r"))
                    el.clear()
                elif el.tag == NS + "mergeCell":
                    merged.append(el.get("ref"))
        return uncached, merged


def _columns(book: _Book, ws, options: Mapping[str, Any], warn):
    """The Arrow columns and a function iterating the data rows (tuples)."""
    from openpyxl.utils.cell import coordinate_to_tuple, range_boundaries

    bounds = {}
    if "range" in options:
        try:
            min_col, min_row, max_col, max_row = range_boundaries(str(options["range"]))
        except ValueError as exc:
            raise _bad("INVALID_OPTIONS", f"not a cell range: {options['range']!r}") from exc
        bounds = {"min_col": min_col, "max_col": max_col, "max_row": max_row}
        header_row = min_row
    else:
        header_row = _positive(options, "header_row", 1)
    skip = _positive(options, "skip_rows", 0, allow_zero=True)
    uncached, merged = book.scan(ws)
    first_col = bounds.get("min_col", 1)
    last_row = bounds.get("max_row")

    def inside(ref: str) -> bool:
        r, c = coordinate_to_tuple(ref)
        return (
            r >= header_row
            and (last_row is None or r <= last_row)
            and c >= first_col
            and ("max_col" not in bounds or c <= bounds["max_col"])
        )

    bad = [ref for ref in uncached if inside(ref)]
    if bad:
        raise _bad(
            "FORMULA_NOT_CACHED",
            f"{len(bad)} formula cell(s) have no saved value (e.g. {', '.join(bad[:3])}); "
            "open and save the file in Excel or LibreOffice so values are calculated",
        )
    fill: dict[tuple[int, int], tuple[int, int]] = {}
    for ref in merged:
        c1, r1, c2, r2 = range_boundaries(ref)
        if any(inside(f"{_col(c)}{r}") for c in (c1, c2) for r in (r1, r2)):
            for r in range(r1, r2 + 1):
                for c in range(c1, c2 + 1):
                    fill[(r, c)] = (r1, c1)
    if fill:
        warn(Issue("EXCEL_MERGED_CELLS", f"{ws.title}: merged cells take their top-left value"))

    def raw_rows(start: int):
        seen: dict[tuple[int, int], Any] = {}
        for r, values in enumerate(ws.iter_rows(min_row=start, values_only=True, **bounds), start):
            values = list(values)
            for i, value in enumerate(values):
                key = (r, first_col + i)
                if key in fill:
                    if fill[key] == key:
                        seen[key] = value
                    else:
                        values[i] = seen.get(fill[key])
            yield values

    header = next(raw_rows(header_row), None)
    if header is None:
        raise _bad("EMPTY_SHEET", f"{ws.title}: no header row {header_row}")
    names = _names(header)

    def data():
        for n, values in enumerate(raw_rows(header_row + 1)):
            if n < skip or all(v is None for v in values):
                continue
            yield tuple(values[: len(names)]) + (None,) * (len(names) - len(values))

    sample = [row for _, row in zip(range(SAMPLE), data(), strict=False)]
    columns = [
        (name, _type(name, [row[i] for row in sample], warn)) for i, name in enumerate(names)
    ]
    return columns, data


def _type(name: str, values: list[Any], warn):
    import pyarrow as pa

    kinds = {_kind(v) for v in values if v is not None}
    if not kinds:
        return pa.string()
    if kinds == {"int"}:
        return pa.int64()
    if kinds <= {"int", "float"}:
        return pa.float64()
    if kinds == {"bool"}:
        return pa.bool_()
    if kinds <= {"date", "datetime"}:
        if all(v.time() == time(0) for v in values if isinstance(v, datetime)):
            return pa.date32()
        return pa.timestamp("us")
    if kinds != {"str"}:
        warn(
            Issue(
                f"EXCEL_TYPE_WIDENED:{name}",
                f"{name}: mixed {', '.join(sorted(kinds))}; read as text",
            )
        )
    return pa.string()


def _batch(rows: list[tuple], schema):
    import pyarrow as pa

    arrays = []
    for i, field in enumerate(schema):
        values = [_convert(row[i], field.type) for row in rows]
        try:
            arrays.append(pa.array(values, type=field.type))
        except (pa.ArrowInvalid, pa.ArrowTypeError) as exc:
            raise _bad(
                "SCHEMA_DRIFT",
                f"{field.name}: a value after the first {SAMPLE} rows "
                f"is not {field.type}; set a range or fix the column",
            ) from exc
    return pa.RecordBatch.from_arrays(arrays, schema=schema)


def _convert(value: Any, arrow_type) -> Any:
    import pyarrow as pa

    if value is None:
        return None
    if pa.types.is_string(arrow_type):
        if isinstance(value, datetime | date):
            return value.isoformat()
        if isinstance(value, bool):
            return "TRUE" if value else "FALSE"
        if isinstance(value, float) and value.is_integer():
            return str(int(value))
        return str(value)
    if pa.types.is_date32(arrow_type) and isinstance(value, datetime):
        return value.date()
    if pa.types.is_floating(arrow_type) and isinstance(value, int):
        return float(value)
    return value


def _kind(value: Any) -> str:
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, datetime):
        return "datetime"
    if isinstance(value, date):
        return "date"
    if isinstance(value, time):
        return "time"
    return "str"


def _names(header: list[Any]) -> list[str]:
    names: list[str] = []
    for i, value in enumerate(header, 1):
        base = str(value).strip() if value is not None and str(value).strip() else f"column_{i}"
        name, n = base, 2
        while name in names:
            name, n = f"{base}_{n}", n + 1
        names.append(name)
    while names and names[-1].startswith("column_") and header[len(names) - 1] is None:
        names.pop()  # trailing empty header cells
    return names


def _col(index: int) -> str:
    from openpyxl.utils.cell import get_column_letter

    return get_column_letter(index)


def _positive(options, key, default, *, allow_zero=False) -> int:
    value = options.get(key, default)
    low = 0 if allow_zero else 1
    if isinstance(value, bool) or not isinstance(value, int) or value < low:
        raise _bad("INVALID_OPTIONS", f"{key} must be an integer of at least {low}")
    return value


def _bad(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
