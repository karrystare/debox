"""Excel reader: types, epochs, uncached formulas, merged cells, sheets and ranges."""

from __future__ import annotations

from datetime import date, datetime
from pathlib import Path

import pytest

from debox.contracts import ErrorCategory, Status
from debox.handlers import build_dispatcher
from debox.modules.database import AdapterRegistry
from debox.storage import StorageProvider, open_scope

openpyxl = pytest.importorskip("openpyxl")
pq = pytest.importorskip("pyarrow.parquet")


@pytest.fixture
def run(tmp_path):
    home = tmp_path / "home"
    scope = open_scope(home, "inbox", create=True)

    def run(operation, **params):
        with build_dispatcher(
            {"home": str(home)}, adapters=AdapterRegistry([]), storage=StorageProvider(home)
        ) as d:
            return d.dispatch(operation, {"scope": "inbox", **params})

    run.path = scope.path
    return run


def book(path, rows, *, title="Data", epoch_1904=False, extra=None):
    wb = openpyxl.Workbook()
    if epoch_1904:
        from openpyxl.utils.datetime import CALENDAR_MAC_1904

        wb.epoch = CALENDAR_MAC_1904
    ws = wb.active
    ws.title = title
    for row in rows:
        ws.append(row)
    if extra:
        extra(wb, ws)
    wb.save(path)


def ingest(run, name, **options):
    out = run("file.ingest", path=name, dataset="sheet", options=options)
    assert out.result.status is Status.SUCCESS, out.result.errors
    return pq.read_table(Path(out.report["path"]) / "part-0000.parquet"), out


def test_types_and_leading_zeros(run):
    book(
        run.path("a.xlsx"),
        [
            ["code", "qty", "price", "day", "at", "ok", "mixed"],
            ["001", 1, 1.5, datetime(2026, 1, 2), datetime(2026, 1, 2, 9, 30), True, "x"],
            ["002", 2, 2, datetime(2026, 1, 3), datetime(2026, 1, 3, 10, 0), False, 5],
        ],
    )
    table, out = ingest(run, "a.xlsx")
    types = {f.name: str(f.type) for f in table.schema}
    assert types == {
        "code": "string",
        "qty": "int64",
        "price": "double",
        "day": "date32[day]",
        "at": "timestamp[us]",
        "ok": "bool",
        "mixed": "string",
    }
    assert table.column("code").to_pylist() == ["001", "002"]
    assert table.column("day").to_pylist() == [date(2026, 1, 2), date(2026, 1, 3)]
    assert table.column("mixed").to_pylist() == ["x", "5"]
    assert [w.code for w in out.result.warnings] == ["EXCEL_TYPE_WIDENED:mixed"]


def test_1904_epoch(run):
    book(run.path("mac.xlsx"), [["day"], [datetime(2026, 12, 5)]], epoch_1904=True)
    table, _ = ingest(run, "mac.xlsx")
    assert table.column("day").to_pylist() == [date(2026, 12, 5)]
    assert run("file.inspect", path="mac.xlsx").report["epoch"] == 1904


def test_uncached_formula_is_an_error_not_an_empty_cell(run):
    book(run.path("f.xlsx"), [["a", "b"], [1, "=A2*2"]])
    out = run("file.ingest", path="f.xlsx", dataset="sheet")
    (error,) = out.result.errors
    assert (error.code, error.category) == ("FORMULA_NOT_CACHED", ErrorCategory.INVALID_INPUT)
    assert "B2" in error.message


def test_merged_cells_take_the_top_left_value(run):
    book(
        run.path("m.xlsx"),
        [["region", "n"], ["North", 1], [None, 2]],
        extra=lambda wb, ws: ws.merge_cells("A2:A3"),
    )
    table, out = ingest(run, "m.xlsx")
    assert table.column("region").to_pylist() == ["North", "North"]
    assert [w.code for w in out.result.warnings] == ["EXCEL_MERGED_CELLS"]


def test_sheets_ranges_and_skips(run):
    def second(wb, ws):
        other = wb.create_sheet("Report")
        other.append(["title row"])
        other.append([None, "id", "name"])
        other.append([None, 1, "a"])
        other.append([None, 2, "b"])
        other.append([None, 3, "c"])

    book(run.path("s.xlsm"), [["x"], [1]], extra=second)
    out = run("file.inspect", path="s.xlsm")
    assert [s["name"] for s in out.report["sheets"]] == ["Data", "Report"]
    table, _ = ingest(run, "s.xlsm", sheet="Report", range="B2:C5", skip_rows=1)
    assert table.to_pylist() == [{"id": 2, "name": "b"}, {"id": 3, "name": "c"}]
    table, _ = ingest(run, "s.xlsm", sheet=1, header_row=2)
    assert table.column_names == ["column_1", "id", "name"]
    assert (
        run("file.inspect", path="s.xlsm", options={"sheet": "Nope"}).result.errors[0].code
        == "SHEET_NOT_FOUND"
    )


def test_xls_is_refused_with_a_hint(run):
    run.path("old.xls").write_bytes(b"\xd0\xcf\x11\xe0 not really")
    (error,) = run("file.inspect", path="old.xls").result.errors
    assert (error.code, error.category) == ("XLS_NOT_SUPPORTED", ErrorCategory.UNSUPPORTED)
    assert "save as .xlsx" in error.message
