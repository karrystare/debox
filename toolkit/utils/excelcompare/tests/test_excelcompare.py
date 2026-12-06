from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

openpyxl = pytest.importorskip("openpyxl")
ec = load_util("excelcompare")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(ec, "DEFAULT_ENV", tmp_path / "none")


def book(path, sheets):
    wb = openpyxl.Workbook()
    wb.remove(wb.active)
    for name, rows in sheets.items():
        page = wb.create_sheet(name)
        for row in rows:
            page.append(row)
    wb.save(path)
    return path


def go(args, capsys, env=None):
    return run_util(ec, args, env or {}, capsys)


def test_same_workbooks_match(tmp_path, capsys):
    a = book(tmp_path / "a.xlsx", {"S": [["x", 1], ["y", 2]]})
    b = book(tmp_path / "b.xlsx", {"S": [["x ", 1.0], ["y", 2]]})
    code, data, _ = go([str(a), str(b)], capsys)
    assert code == 0 and data["result"]["differences"] == 0


def test_changed_added_removed_and_copy(tmp_path, capsys):
    a = book(tmp_path / "a.xlsx", {"S": [["x", 1, "gone"], ["y", 2]], "Old": [[1]]})
    b = book(tmp_path / "b.xlsx", {"S": [["x", 5], ["y", 2, "new"]], "New": [[1]]})
    out = tmp_path / "diff.xlsx"
    code, data, _ = go([str(a), str(b), "-o", str(out)], capsys)
    assert code == 1 and data["error"]["code"] == "DIFFERENT"
    cells = {c["cell"]: c for c in data["result"]["cells"]["S"]}
    assert cells["B1"]["kind"] == "changed" and cells["B1"]["old"] == "1"
    assert cells["C1"]["kind"] == "removed" and cells["C2"]["kind"] == "added"
    assert data["result"]["only_old"] == ["Old"] and data["result"]["only_new"] == ["New"]
    marked = openpyxl.load_workbook(out)
    assert marked["S"]["B1"].fill.start_color.rgb.endswith("FFF2CC")
    assert marked["S"]["B1"].comment.text == "Was: 1"
    assert marked["S"]["C2"].comment is None and "removed Old" in marked.sheetnames


def test_tolerance_and_case(tmp_path, capsys):
    a = book(tmp_path / "a.xlsx", {"S": [[1.001, "Hà Nội"]]})
    b = book(tmp_path / "b.xlsx", {"S": [[1.004, "hà nội"]]})
    code, _, _ = go([str(a), str(b), "--ignore-case"], capsys, {"EXCELCOMPARE_TOLERANCE": "0.01"})
    assert code == 0
    code, data, _ = go([str(a), str(b)], capsys)
    assert code == 1 and data["result"]["differences"] == 2


def test_formulas_versus_values(tmp_path, capsys):
    a = book(tmp_path / "a.xlsx", {"S": [[1, 2, "=A1+B1"]]})
    b = book(tmp_path / "b.xlsx", {"S": [[1, 2, "=SUM(A1:B1)"]]})
    code, data, _ = go([str(a), str(b)], capsys)
    assert code == 1 and data["result"]["cells"]["S"][0]["cell"] == "C1"
    # Files saved by openpyxl hold no cached results, so both read as empty with --values.
    code, _, _ = go([str(a), str(b), "--values"], capsys)
    assert code == 0


def test_one_sheet(tmp_path, capsys):
    a = book(tmp_path / "a.xlsx", {"S": [[1]], "T": [[1]]})
    b = book(tmp_path / "b.xlsx", {"S": [[1]], "T": [[2]]})
    code, data, _ = go([str(a), str(b), "--sheet", "S"], capsys)
    assert code == 0 and data["result"]["sheets_compared"] == ["S"]


def test_bad_input(tmp_path, capsys):
    a = book(tmp_path / "a.xlsx", {"S": [[1]]})
    junk = tmp_path / "junk.xlsx"
    junk.write_text("not a workbook", encoding="utf-8")
    out = tmp_path / "taken.xlsx"
    out.write_text("x", encoding="utf-8")
    for args in (
        [str(a)],
        [str(a), str(tmp_path / "none.xlsx")],
        [str(a), str(junk)],
        [str(a), str(a), "--sheet", "Nope"],
        [str(a), str(a), "-o", str(out)],
    ):
        code, data, _ = go(args, capsys)
        assert code == 2 and data["error"]["code"] == "BAD_INPUT", args
    assert out.read_text(encoding="utf-8") == "x"
