from __future__ import annotations

import csv

import pytest

from tool_harness import load_util, run_util

vi = load_util("vnid")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(vi, "DEFAULT_ENV", tmp_path / "none")


def one(value, capsys, kind="auto"):
    code, data, _ = run_util(vi, ["--kind", kind, "--", value], {}, capsys)
    return code, data["result"]["values"][0]


def test_cccd_decoded(capsys):
    code, v = one("079090001234", capsys)
    assert code == 0 and v["kind"] == "cccd"
    assert v["detail"] == {"province": "TP. Hồ Chí Minh", "province_code": "079",
                           "gender": "Nam", "birth_year": 1990}  # fmt: skip
    code, v = one("001305123456", capsys)
    assert v["detail"]["gender"] == "Nữ" and v["detail"]["birth_year"] == 2005


@pytest.mark.parametrize(("value", "reason"), [
    ("003090001234", "not a province code"), ("001299123456", "in the future"),
    ("07909000123", "12 digits"),
])  # fmt: skip
def test_bad_cccd(value, reason, capsys):
    code, v = one(value, capsys, "cccd")
    assert code == 1 and not v["valid"] and reason in v["reason"]


def test_mst_check_digit_and_branch(capsys):
    assert one("0101245486", capsys)[1]["valid"]
    code, v = one("0101245487", capsys, "mst")
    assert code == 1 and "check digit" in v["reason"]
    assert one("0101245486-001", capsys)[1]["detail"] == {"branch": "001"}
    assert not one("0101245486-000", capsys, "mst")[1]["valid"]


@pytest.mark.parametrize(("value", "carrier"), [
    ("0912345678", "VinaPhone"), ("+84 98 765 4321", "Viettel"), ("84 90 123 4567", "MobiFone"),
    ("0921234567", "Vietnamobile"),
])  # fmt: skip
def test_phone_carriers(value, carrier, capsys):
    code, data, _ = run_util(vi, ["--join", *value.split()], {}, capsys)
    v = data["result"]["values"][0]
    assert code == 0 and v["kind"] == "phone" and v["detail"]["carrier"] == carrier
    assert v["detail"]["normalised"].startswith("0") and len(v["detail"]["normalised"]) == 10


def test_landline_and_ambiguous_numbers(capsys):
    assert one("0283822 1234".replace(" ", ""), capsys)[1]["detail"]["type"] == "landline"
    code, v = one("0312345673", capsys)  # 031 is no mobile prefix; it is a valid HCMC tax code
    assert v["kind"] == "mst" and v["valid"]
    code, v = one("0323456784", capsys)  # both a Viettel number and a valid tax code
    assert v["kind"] == "phone" and v["detail"]["also_valid_mst"] is True


def test_bank_and_card_numbers(capsys):
    assert one("4111111111111111", capsys)[1]["detail"]["looks_like"].startswith("card")
    assert one("00109000123", capsys, "bank")[1]["valid"]
    assert not one("12ab", capsys, "bank")[1]["valid"]


def test_csv_column_with_output(tmp_path, capsys):
    source = tmp_path / "c.csv"
    source.write_text("ten,CCCD\nAn,079090001234\nBình,999\nChi,\n", encoding="utf-8")
    out = tmp_path / "out.csv"
    code, data, _ = run_util(vi, ["--file", str(source), "--column", "cccd", "--kind", "cccd",
                                  "-o", str(out)], {}, capsys)  # fmt: skip
    assert code == 1 and data["error"]["code"] == "INVALID" and data["result"]["invalid"] == 1
    rows = list(csv.DictReader(out.read_text(encoding="utf-8-sig").splitlines()))
    assert [r["vnid_valid"] for r in rows] == ["yes", "no", "yes"]
    assert rows[0]["ten"] == "An" and "Hồ Chí Minh" in rows[0]["vnid_detail"]


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--file", "missing.csv", "--column", "x"],
        ["--file", "SELF"],
        ["--file", "SELF", "--column", "nope"],
    ],
)
def test_bad_input(tmp_path, argv, capsys):
    source = tmp_path / "c.csv"
    source.write_text("a\n1\n", encoding="utf-8")
    argv = [str(source) if a == "SELF" else a for a in argv]
    code, data, _ = run_util(vi, argv, {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"
