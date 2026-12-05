from __future__ import annotations

import json

import pytest

from tool_harness import load_util, run_util

pi = load_util("piiscan")

# Test values are made up; the card is the standard Visa test number.
CSV = (
    "id,contact,mobile,giay_to,mst,card,city,ghi_chu\n"
    "1,an.nguyen@corp.vn,0912 345 678,001099012345,0100109106,4111 1111 1111 1111,Hà Nội,ok\n"
    "2,binh@example.com,+84 387654321,079088001234,0100109106-001,5555555555554444,Huế,ok\n"
    "3,chi@example.org,0701234567,036199004321,,,Đà Nẵng,\n"
)


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(pi, "DEFAULT_ENV", tmp_path / "none")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("an@corp.vn", ["email"]),
        ("0912 345 678", ["phone"]),
        ("+84387654321", ["phone"]),
        ("001099012345", ["cccd"]),
        ("123456789", ["cmnd"]),
        ("0100109106", ["tax code"]),
        ("4111-1111-1111-1111", ["card"]),
        ("4111111111111112", []),
        ("0212345678", []),
        ("hello", []),
    ],
)
def test_value_kinds(value, expected):
    assert pi.kinds(value) == expected


def test_file_scan_flags_and_masks(tmp_path, capsys):
    path = tmp_path / "kh.csv"
    path.write_text(CSV, encoding="utf-8")
    code, data, _ = run_util(pi, [str(path)], {}, capsys)
    assert code == 1 and data["error"]["code"] == "FOUND"
    cols = {c["column"]: c for c in data["result"]["columns"]}
    assert set(cols) == {"contact", "mobile", "giay_to", "mst", "card"}
    assert cols["contact"]["kinds"]["email"]["example"] == "a***@corp.vn"
    assert cols["card"]["kinds"]["card"]["ratio"] == 1.0 and cols["card"]["name_hint"] == "card"
    out = json.dumps(data)
    for secret in ("an.nguyen@corp.vn", "0912 345 678", "001099012345", "4111 1111 1111 1111"):
        assert secret not in out


def test_name_hint_alone_is_reported(tmp_path, capsys):
    path = tmp_path / "kh.csv"
    path.write_text("ho_ten,qty\nAn,1\nBình,2\n", encoding="utf-8")
    code, data, _ = run_util(pi, [str(path)], {}, capsys)
    assert code == 1
    (col,) = data["result"]["columns"]
    assert col == {"column": "ho_ten", "kinds": {}, "name_hint": "person name"}


def test_clean_file_exits_0(tmp_path, capsys):
    path = tmp_path / "sales.csv"
    path.write_text("region,qty\nNorth,1\nSouth,2\n", encoding="utf-8")
    code, data, _ = run_util(pi, [str(path)], {}, capsys)
    assert code == 0 and data["result"]["columns"] == []


def test_threshold(tmp_path, capsys):
    path = tmp_path / "mixed.csv"
    path.write_text("contact\nan@corp.vn\nnone\nnone\nnone\n", encoding="utf-8")
    assert run_util(pi, [str(path)], {}, capsys)[0] == 0
    assert run_util(pi, [str(path), "--threshold", "0.25"], {}, capsys)[0] == 1
    code, data, _ = run_util(pi, [str(path), "--threshold", "2"], {}, capsys)
    assert code == 2
