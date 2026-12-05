from __future__ import annotations

import json

import pytest

from tool_harness import load_util, run_util

cv = load_util("convert")

CSV = "id;name;amount\n1;An;10.5\n2;Bình;20\n3;Chi;\n"


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(cv, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "orders.csv"
    path.write_text(CSV, encoding="utf-8")
    return path


@pytest.mark.parametrize("suffix", [".parquet", ".json", ".jsonl", ".xlsx", ".arrow", ".tsv"])
def test_round_trip_keeps_rows(source, tmp_path, suffix, capsys):
    middle = tmp_path / f"orders{suffix}"
    code, data, err = run_util(cv, [str(source), str(middle)], {}, capsys)
    assert code == 0, err
    assert data["result"]["rows"] == 3 and data["result"]["columns"] == 3
    back = tmp_path / "back.csv"
    code, data, err = run_util(cv, [str(middle), str(back)], {}, capsys)
    assert code == 0, err
    text = back.read_text(encoding="utf-8")
    assert text.splitlines()[0] == "id,name,amount" and "Bình" in text
    assert not list(tmp_path.glob(".convert-*"))


def test_json_output_is_an_array(source, tmp_path, capsys):
    out = tmp_path / "o.json"
    assert run_util(cv, [str(source), str(out)], {}, capsys)[0] == 0
    rows = json.loads(out.read_text(encoding="utf-8"))
    assert rows[1] == {"id": 2, "name": "Bình", "amount": 20.0}


def test_delimiter_and_encoding_for_old_exports(tmp_path, capsys):
    path = tmp_path / "core.txt"
    path.write_bytes("ma|ten\n1|Đà Nẵng\n".encode("cp1258"))
    out = tmp_path / "core.jsonl"
    argv = [str(path), str(out), "--encoding", "cp1258", "--delimiter", "|"]
    assert run_util(cv, argv, {}, capsys)[0] == 0
    assert json.loads(out.read_text(encoding="utf-8").splitlines()[0])["ten"] == "Đà Nẵng"


def test_no_overwrite_without_force(source, tmp_path, capsys):
    out = tmp_path / "o.parquet"
    out.write_bytes(b"keep")
    code, data, _ = run_util(cv, [str(source), str(out)], {}, capsys)
    assert code == 2 and data["error"]["code"] == "OUTPUT_EXISTS" and out.read_bytes() == b"keep"
    assert run_util(cv, [str(source), str(out), "--force"], {}, capsys)[0] == 0


def test_excel_row_limit(source, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cv, "EXCEL_ROWS", 3)
    out = tmp_path / "o.xlsx"
    code, data, _ = run_util(cv, [str(source), str(out)], {}, capsys)
    assert code == 2 and data["error"]["code"] == "TOO_MANY_ROWS" and not out.exists()


@pytest.mark.parametrize(
    ("argv", "error"),
    [
        (["orders.csv", "orders.dbf"], "UNSUPPORTED_FORMAT"),
        (["orders.csv"], "MISSING_INPUT"),
        (["orders.csv", "orders.csv", "--force"], "BAD_SETTING"),
        (["orders.csv", "o.csv", "--compression", "zstd"], "BAD_SETTING"),
    ],
)
def test_bad_requests_exit_2(source, monkeypatch, argv, error, capsys):
    monkeypatch.chdir(source.parent)
    code, data, _ = run_util(cv, argv, {}, capsys)
    assert code == 2 and data["error"]["code"] == error
