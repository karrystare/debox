from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

dp = load_util("dataprofile")

CSV = (
    "id,plate,city,amount,joined\n"
    "1,29A-123.45,Hà Nội,10.5,2024-01-05\n"
    "2,51F-678.90,Đà Nẵng,20,2024-02-10\n"
    "3,29A-111.22,Hà Nội,,2024-03-15\n"
    "4,bad,Hà Nội,30.5,\n"
)


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(dp, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def sample(tmp_path):
    path = tmp_path / "cars.csv"
    path.write_text(CSV, encoding="utf-8")
    return path


def by_name(data):
    return {c["name"]: c for c in data["result"]["columns"]}


def test_every_column_is_profiled(sample, capsys):
    code, data, _ = run_util(dp, [str(sample)], {}, capsys)
    assert code == 0
    cols = by_name(data)
    assert data["result"]["rows"] == 4
    assert cols["id"]["unique"] is True and cols["id"]["min"] == "1" and cols["id"]["max"] == "4"
    assert cols["amount"]["nulls"] == 1 and cols["amount"]["mean"] == pytest.approx(20.333, 0.01)
    assert cols["city"]["top"][0] == {"value": "Hà Nội", "count": 3}
    shapes = {s["shape"]: s["count"] for s in cols["plate"]["shapes"]}
    assert shapes == {"99A-999.99": 3, "aaa": 1}
    assert {s["shape"] for s in cols["city"]["shapes"]} == {"Aa Aaa", "Aa Aaaa"}  # Vietnamese too


def test_columns_subset_and_top(sample, capsys):
    code, data, _ = run_util(dp, [str(sample), "--columns", "city", "--top", "1"], {}, capsys)
    assert code == 0
    (col,) = data["result"]["columns"]
    assert col["name"] == "city" and len(col["top"]) == 1


def test_unknown_column_exits_2(sample, capsys):
    code, data, _ = run_util(dp, [str(sample), "--columns", "nope"], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_SETTING"


def test_cp1258_export(tmp_path, capsys):
    path = tmp_path / "core.csv"
    # cp1258 stores tones as combining marks; the reader gives back composed (NFC) text
    path.write_bytes("name\nĐa\u0300 N\u0103\u0303ng\n".encode("cp1258"))
    code, data, _ = run_util(dp, [str(path), "--encoding", "cp1258"], {}, capsys)
    assert code == 0
    assert by_name(data)["name"]["top"][0]["value"] == "Đà Nẵng"


def test_excel_sheet(tmp_path, capsys):
    openpyxl = pytest.importorskip("openpyxl")
    book = openpyxl.Workbook()
    sheet = book.active
    sheet.title = "Sales"
    sheet.append(["region", "total"])
    sheet.append(["North", 5])
    sheet.append(["South", 7])
    path = tmp_path / "book.xlsx"
    book.save(path)
    code, data, _ = run_util(dp, [str(path), "--sheet", "Sales"], {}, capsys)
    assert code == 0 and by_name(data)["total"]["max"] == "7"


def test_missing_file_exits_2(tmp_path, capsys):
    code, data, _ = run_util(dp, [str(tmp_path / "none.csv")], {}, capsys)
    assert code == 2 and data["error"]["code"] == "FILE_NOT_FOUND"


def test_excel_with_empty_last_cells(tmp_path, capsys):
    openpyxl = pytest.importorskip("openpyxl")
    book = openpyxl.Workbook()
    book.active.append(["a", "b", "c"])
    book.active.append([1, "x"])  # the last cell is empty
    path = tmp_path / "short.xlsx"
    book.save(path)
    code, data, _ = run_util(dp, [str(path)], {}, capsys)
    assert code == 0 and [c["name"] for c in data["result"]["columns"]] == ["a", "b", "c"]
