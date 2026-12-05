from __future__ import annotations

import gzip
import json

import pytest

from tool_harness import load_util

pk = load_util("peek")


def _run(argv, capsys, monkeypatch, tmp_path, env=None):
    monkeypatch.setattr(pk, "DEFAULT_ENV", tmp_path / "none")
    code = pk.main(["--json", *argv], dict(env or {}))
    return code, json.loads(capsys.readouterr().out)


def test_csv_with_semicolons_and_nulls(tmp_path, capsys, monkeypatch):
    path = tmp_path / "orders.csv"
    path.write_text("id;name;amount\n1;An;10.5\n2;;\n3;Bình;7\n", encoding="utf-8")
    code, data = _run([str(path)], capsys, monkeypatch, tmp_path)
    result = data["result"]
    assert code == 0 and result["rows"] == 3 and result["format"] == "csv"
    cols = {c["name"]: c for c in result["columns"]}
    assert cols["name"]["nulls"] == 1 and cols["amount"]["nulls"] == 1 and cols["id"]["nulls"] == 0
    assert result["csv_options"]["delimiter"] == ";" and result["csv_options"]["header"] is True
    assert result["sample"][2]["name"] == "Bình"


def test_parquet_and_glob(tmp_path, capsys, monkeypatch):
    import duckdb

    for i in range(2):
        duckdb.connect().execute(
            f"copy (select range as n from range(5)) to '{tmp_path / f'p{i}.parquet'}'"
        )
    code, data = _run([str(tmp_path / "*.parquet"), "--rows", "3"], capsys, monkeypatch, tmp_path)
    assert code == 0 and data["result"]["rows"] == 10 and len(data["result"]["sample"]) == 3


def test_jsonl_gz(tmp_path, capsys, monkeypatch):
    path = tmp_path / "events.jsonl.gz"
    with gzip.open(path, "wt") as f:
        f.write('{"a": 1, "b": "x"}\n{"a": 2, "b": null}\n')
    code, data = _run([str(path)], capsys, monkeypatch, tmp_path)
    assert code == 0 and data["result"]["format"] == "json" and data["result"]["rows"] == 2


def test_excel_sheet(tmp_path, capsys, monkeypatch):
    import openpyxl

    book = openpyxl.Workbook()
    book.active.title = "Intro"
    sheet = book.create_sheet("Sales")
    sheet.append(["region", "total"])
    sheet.append(["Hà Nội", 12])
    sheet.append(["HCM", None])
    path = tmp_path / "book.xlsx"
    book.save(path)
    code, data = _run([str(path), "--sheet", "Sales"], capsys, monkeypatch, tmp_path)
    result = data["result"]
    assert code == 0 and result["rows"] == 2 and result["sheets"] == ["Intro", "Sales"]
    assert result["columns"][1]["nulls"] == 1
    code, data = _run([str(path), "--sheet", "Nope"], capsys, monkeypatch, tmp_path)
    assert code == 2 and data["error"]["code"] == "NO_SHEET"


def test_latin1_csv_with_encoding(tmp_path, capsys, monkeypatch):
    path = tmp_path / "old.csv"
    path.write_bytes("name,city\nJosé,Málaga\n".encode("latin-1"))
    code, data = _run([str(path), "--encoding", "latin-1"], capsys, monkeypatch, tmp_path)
    assert code == 0 and data["result"]["sample"][0]["name"] == "José"


def test_binary_junk_is_unreadable(tmp_path, capsys, monkeypatch):
    path = tmp_path / "junk.parquet"
    path.write_bytes(bytes(range(256)) * 4)
    code, data = _run([str(path)], capsys, monkeypatch, tmp_path)
    assert code == 2 and data["error"]["code"] == "UNREADABLE"


@pytest.mark.parametrize(
    "name,codeword", [("missing.csv", "FILE_NOT_FOUND"), ("x.avro", "UNSUPPORTED_FORMAT")]
)
def test_input_errors(name, codeword, tmp_path, capsys, monkeypatch):
    if name.endswith(".avro"):
        (tmp_path / name).write_bytes(b"Obj")
    code, data = _run([str(tmp_path / name)], capsys, monkeypatch, tmp_path)
    assert code == 2 and data["error"]["code"] == codeword


def test_no_file_exits_2(tmp_path, capsys, monkeypatch):
    code, data = _run([], capsys, monkeypatch, tmp_path)
    assert code == 2 and data["error"]["code"] == "MISSING_INPUT"


def test_human_output_has_table(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(pk, "DEFAULT_ENV", tmp_path / "none")
    path = tmp_path / "t.csv"
    path.write_text("a,b\n1,2\n")
    assert pk.main([str(path)], {}) == 0
    out = capsys.readouterr().out
    assert "1 rows, 2 columns" in out and "-  -" in out


def test_self_test(capsys):
    assert pk.main(["--self-test"], {}) == 0


def test_excel_row_with_empty_last_cell(tmp_path, capsys, monkeypatch):
    import openpyxl

    book = openpyxl.Workbook(write_only=True)
    sheet = book.create_sheet("data")
    for row in (["id", "name", "amount"], [1, "An", 10.5], [2, "Bình", 20], [3, "Chi", None]):
        sheet.append(row)
    path = tmp_path / "short.xlsx"
    book.save(path)
    code, data = _run([str(path)], capsys, monkeypatch, tmp_path)
    assert code == 0
    assert [c["name"] for c in data["result"]["columns"]] == ["id", "name", "amount"]
