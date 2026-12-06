from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

openpyxl = pytest.importorskip("openpyxl")
em = load_util("excelmerge")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(em, "DEFAULT_ENV", tmp_path / "none")


def book(path, sheets):
    wb = openpyxl.Workbook()
    wb.remove(wb.active)
    for name, rows in sheets.items():
        page = wb.create_sheet(name)
        for row in rows:
            page.append(row)
    wb.save(path)
    return path


def rows(path, sheet=None):
    wb = openpyxl.load_workbook(path)
    page = wb[sheet] if sheet else wb.worksheets[0]
    return [list(r) for r in page.iter_rows(values_only=True)]


def go(args, capsys, env=None):
    return run_util(em, args, env or {}, capsys)


def test_merge_keeps_sheets(tmp_path, capsys):
    a = book(tmp_path / "jan.xlsx", {"Data": [["id"], [1]], "Notes": [["n"]]})
    b = book(tmp_path / "feb.xlsx", {"Data": [["id"], [2], [3]]})
    out = tmp_path / "q1.xlsx"
    code, data, _ = go(["merge", str(a), str(b), "-o", str(out)], capsys)
    assert code == 0
    assert openpyxl.load_workbook(out).sheetnames == ["jan-Data", "jan-Notes", "feb-Data"]
    assert rows(out, "feb-Data") == [["id"], [2], [3]]


def test_stack_matches_headers_and_records_source(tmp_path, capsys):
    a = book(tmp_path / "a.xlsx", {"S": [["id", "name"], [1, "An"]]})
    b = tmp_path / "b.csv"
    b.write_text("name,id,city\nBình,2,Huế\n", encoding="utf-8")
    out = tmp_path / "all.xlsx"
    code, data, _ = go(["merge", str(a), str(b), "--stack", "--source-column", "-o", str(out)],
                       capsys, {"EXCELMERGE_SOURCE_COLUMN": "from"})  # fmt: skip
    assert code == 0 and data["warnings"]
    assert rows(out) == [["from", "id", "name", "city"], ["a-S", 1, "An", None],
                         ["b", "2", "Bình", "Huế"]]  # fmt: skip


def test_split_by_column_into_sheets(tmp_path, capsys):
    src = book(tmp_path / "all.xlsx", {"S": [["region", "v"], ["North", 1], ["South", 2],
                                              ["North", 3], [None, 4], ["a/b", 5]]})  # fmt: skip
    out = tmp_path / "by.xlsx"
    code, data, _ = go(["split", str(src), "--column", "region", "-o", str(out)], capsys)
    assert code == 0
    assert openpyxl.load_workbook(out).sheetnames == ["North", "South", "blank", "a_b"]
    assert rows(out, "North") == [["region", "v"], ["North", 1], ["North", 3]]


def test_split_into_files_and_by_sheet(tmp_path, capsys):
    src = book(tmp_path / "all.xlsx", {"S": [["region", "v"], ["North", 1], ["South", 2]],
                                       "T": [["x"], [9]]})  # fmt: skip
    folder = tmp_path / "parts"
    code, data, _ = go(["split", str(src), "--column", "region", "--files", "-o", str(folder)],
                       capsys)  # fmt: skip
    assert code == 0 and sorted(p.name for p in folder.iterdir()) == ["North.xlsx", "South.xlsx"]
    assert data["warnings"]
    code, _, _ = go(["split", str(src), "--sheets", "-o", str(tmp_path / "sh")], capsys)
    assert code == 0 and rows(tmp_path / "sh" / "T.xlsx") == [["x"], [9]]


def test_long_and_duplicate_sheet_names():
    taken = set()
    long = "x" * 40
    assert em.sheet_title(long, taken) == "x" * 31
    assert em.sheet_title(long, taken) == "x" * 27 + " (2)"


def test_bad_input(tmp_path, capsys):
    a = book(tmp_path / "a.xlsx", {"S": [["id"], [1]]})
    taken = tmp_path / "taken.xlsx"
    taken.write_text("x", encoding="utf-8")
    cases = [
        ["merge", str(a)],
        ["glue", str(a), "-o", "x.xlsx"],
        ["merge", "-o", str(tmp_path / "o.xlsx")],
        ["merge", str(a), "-o", str(a)],
        ["merge", str(tmp_path / "none.xlsx"), "-o", str(tmp_path / "o.xlsx")],
        ["merge", str(a), "--sheet", "Nope", "-o", str(tmp_path / "o.xlsx")],
        ["merge", str(a), "-o", str(taken)],
        ["split", str(a), "-o", str(tmp_path / "o.xlsx")],
        ["split", str(a), "--column", "nope", "-o", str(tmp_path / "o.xlsx")],
        ["split", str(a), str(a), "--column", "id", "-o", str(tmp_path / "o.xlsx")],
    ]
    for args in cases:
        code, data, _ = go(args, capsys)
        assert code == 2 and data["error"]["code"] == "BAD_INPUT", args
    assert taken.read_text(encoding="utf-8") == "x"
