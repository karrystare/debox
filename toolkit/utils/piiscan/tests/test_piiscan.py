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


VN = pi.load_dictionary(pi.DICT_FILE, ["VN"])


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("024 3825 1234", ["phone"]),
        ("84 912 345 678", ["phone"]),
        ("0112345678", []),
        ("079188001234", ["cccd"]),
        ("079588001234", []),
        ("003099012345", []),
        ("DN4797915123456", ["social insurance"]),
        ("30A-123.45", ["license plate"]),
        ("29H1-123.45", ["license plate"]),
        ("51F-1234", ["license plate"]),
        ("Nguyễn Văn An", ["person name"]),
        ("TRẦN THỊ BÌNH", ["person name"]),
        ("Đặng Minh", ["person name"]),
        ("do not call", []),
        ("123 Nguyễn Huệ, P. Bến Nghé, Q.1, TP.HCM", ["address"]),
        ("Số 5 ngõ 12 Láng Hạ, Đống Đa, Hà Nội", ["address"]),
        ("Hà Nội", []),
        ("C1234567", []),
        ("15/08/1990", []),
    ],
)
def test_vn_value_rules(value, expected):
    assert pi.kinds(value, VN) == expected


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        ("C1234567", "passport"),
        ("7912345678", "social insurance"),
        ("1903 6789 0123", "bank account"),
        ("15/08/1990", "date of birth"),
        ("1990-08-15", "date of birth"),
        ("012345678912", "driving licence"),
    ],
)
def test_needs_name_rules_count_only_with_the_column_kind(value, kind):
    assert kind not in pi.kinds(value, VN)
    assert kind in pi.kinds(value, VN, {kind})


@pytest.mark.parametrize(
    ("name", "kind"),
    [
        ("Họ và tên", "person name"),
        ("HO_TEN", "person name"),
        ("HoTen", "person name"),
        ("CustName", "person name"),
        ("KH_SDT_LH", "phone"),
        ("sdt1", "phone"),
        ("Số điện thoại", "phone"),
        ("Địa chỉ thường trú", "address"),
        ("IDNo", "national id"),
        ("so_the_bhyt", "social insurance"),
        ("Ngày sinh", "date of birth"),
        ("Giới tính", "gender"),
        ("Tôn giáo", "religion"),
        ("tien_luong", "income"),
    ],
)
def test_column_names_are_folded(name, kind):
    assert pi.hints(name, VN)[0] == kind


@pytest.mark.parametrize("name", ["so_luong", "thong_tin", "so_tien", "ten_san_pham", "sdtx"])
def test_ordinary_columns_have_no_hint(name):
    assert pi.hints(name, VN) == []


def test_fold_name():
    assert pi.fold_name("Họ và Tên KH") == "ho_va_ten_kh"
    assert pi.fold_name("SoDT2") == "so_dt_2"
    assert pi.fold_name("Đường") == "duong"


def test_amount_column_is_not_flagged(tmp_path, capsys):
    path = tmp_path / "gd.csv"
    path.write_text("so_tien,ngay\n1500000,2026-01-05\n250000,2026-01-06\n", "utf-8")
    code, data, _ = run_util(pi, [str(path)], {}, capsys)
    assert code == 0 and data["result"]["columns"] == []
    assert data["result"]["dictionary"] == ["VN"]


def test_bank_account_column_needs_its_name(tmp_path, capsys):
    path = tmp_path / "tk.csv"
    path.write_text("so_tai_khoan\n19036789012345\n0071000123456\n", "utf-8")
    code, data, _ = run_util(pi, [str(path)], {}, capsys)
    (col,) = data["result"]["columns"]
    assert code == 1 and col["name_hint"] == "bank account"
    assert col["kinds"]["bank account"]["ratio"] == 1.0


ACME = """
[ACME]
description = "test key"

[[ACME.columns]]
kind = "customer number"
names = ["cif"]

[[ACME.values]]
kind = "customer number"
pattern = '^CIF\\d{8}$'
"""


@pytest.fixture
def acme(tmp_path, monkeypatch):
    path = tmp_path / "piiscan.toml"
    path.write_text(pi.DICT_FILE.read_text("utf-8") + ACME, "utf-8")
    monkeypatch.setattr(pi, "DICT_FILE", path)
    data = tmp_path / "kh.csv"
    data.write_text("cif,ho_ten\nCIF00000001,Nguyễn Văn An\nCIF00000002,Lê Thị Hoa\n", "utf-8")
    return data


def test_custom_key_alone(acme, capsys):
    code, data, _ = run_util(pi, [str(acme), "--dict", "acme"], {}, capsys)
    cols = {c["column"]: c for c in data["result"]["columns"]}
    assert code == 1 and data["result"]["dictionary"] == ["ACME"]
    assert set(cols) == {"cif"} and cols["cif"]["kinds"]["customer number"]["ratio"] == 1.0


def test_keys_combine(acme, capsys):
    code, data, _ = run_util(pi, [str(acme)], {"PIISCAN_DICT": "VN, ACME"}, capsys)
    cols = {c["column"]: c for c in data["result"]["columns"]}
    assert code == 1 and data["result"]["dictionary"] == ["VN", "ACME"]
    assert set(cols) == {"cif", "ho_ten"} and "person name" in cols["ho_ten"]["kinds"]


def test_unknown_key_lists_the_keys(acme, capsys):
    code, data, _ = run_util(pi, [str(acme), "--dict", "XX"], {}, capsys)
    assert code == 2 and data["error"]["code"] == "UNKNOWN_DICT"
    assert "VN" in data["error"]["message"] and "ACME" in data["error"]["message"]


def test_missing_dictionary(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(pi, "DICT_FILE", tmp_path / "nope.toml")
    path = tmp_path / "a.csv"
    path.write_text("a\n1\n", "utf-8")
    code, data, _ = run_util(pi, [str(path)], {}, capsys)
    assert code == 2 and data["error"]["code"] == "DICT_NOT_FOUND"


@pytest.mark.parametrize(
    ("body", "words"),
    [
        ("[X]\n[[X.values]]\nkind = 'a'\npattern = '(['\n", ["X", "values rule 1", "a"]),
        ("[X]\n[[X.values]]\nkind = 'a'\npattern = 'a'\ncheck = 'nope'\n", ["check"]),
        ("[X]\n[[X.values]]\nkind = 'a'\npattern = 'a'\nneds_name = true\n", ["neds_name"]),
        ("[X]\n[[X.columns]]\nnames = ['a']\n", ["kind"]),
        ("[X]\n[[X.columns]]\nkind = 'a'\nnames = 'a'\n", ["names"]),
        ("[X]\n[[X.values]]\nkind = 'a'\npattern = 'a'\nweaker_than = 'b'\n", ["weaker_than"]),
        ("[X\n", ["TOML"]),
    ],
)
def test_bad_dictionary_is_refused(tmp_path, monkeypatch, capsys, body, words):
    dictionary = tmp_path / "d.toml"
    dictionary.write_text("schema_version = 1\n" + body, "utf-8")
    monkeypatch.setattr(pi, "DICT_FILE", dictionary)
    path = tmp_path / "a.csv"
    path.write_text("a\n1\n", "utf-8")
    code, data, _ = run_util(pi, [str(path), "--dict", "X"], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_DICTIONARY"
    for word in words:
        assert word in data["error"]["message"]


def test_other_schema_version_is_refused(tmp_path, monkeypatch, capsys):
    dictionary = tmp_path / "d.toml"
    dictionary.write_text("schema_version = 2\n[VN]\n", "utf-8")
    monkeypatch.setattr(pi, "DICT_FILE", dictionary)
    path = tmp_path / "a.csv"
    path.write_text("a\n1\n", "utf-8")
    code, data, _ = run_util(pi, [str(path)], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_DICTIONARY"
