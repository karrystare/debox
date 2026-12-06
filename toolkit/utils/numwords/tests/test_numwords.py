from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

nw = load_util("numwords")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(nw, "DEFAULT_ENV", tmp_path / "none")


@pytest.mark.parametrize(
    ("raw", "words"),
    [
        ("0", "Không đồng"),
        ("10", "Mười đồng"),
        ("15", "Mười lăm đồng"),
        ("21", "Hai mươi mốt đồng"),
        ("25", "Hai mươi lăm đồng"),
        ("24", "Hai mươi bốn đồng"),
        ("105", "Một trăm lẻ năm đồng"),
        ("110", "Một trăm mười đồng"),
        ("1000", "Một nghìn đồng"),
        ("1005000", "Một triệu không trăm lẻ năm nghìn đồng"),
        ("1200000", "Một triệu hai trăm nghìn đồng"),
        ("1.200.000", "Một triệu hai trăm nghìn đồng"),
        ("1,200,000", "Một triệu hai trăm nghìn đồng"),
        ("1000000000", "Một tỷ đồng"),
        ("1000000000000", "Một nghìn tỷ đồng"),
        ("2000500000001", "Hai nghìn tỷ năm trăm triệu không trăm lẻ một đồng"),
        ("1000000000000000", "Một triệu tỷ đồng"),
        ("12,5", "Mười hai phẩy năm đồng"),
        ("1200000.75", "Một triệu hai trăm nghìn phẩy bảy mươi lăm đồng"),
        (
            "1.234.567,05",
            "Một triệu hai trăm ba mươi bốn nghìn năm trăm sáu mươi bảy phẩy không năm đồng",
        ),
        ("-7", "Âm bảy đồng"),
        ("-0", "Không đồng"),
    ],
)
def test_readings(raw, words, capsys):
    code, data, _ = run_util(nw, ["--", raw], {}, capsys)
    assert code == 0 and data["result"]["numbers"][0]["words"] == words


def test_southern_reading_unit_and_even(capsys):
    code, data, _ = run_util(nw, ["1005000", "--zero-tens", "linh", "--thousand", "ngàn",
                                  "--even"], {}, capsys)  # fmt: skip
    assert data["result"]["numbers"][0]["words"] == \
        "Một triệu không trăm linh năm ngàn đồng chẵn"  # fmt: skip
    code, data, _ = run_util(nw, ["3"], {"NUMWORDS_UNIT": "none"}, capsys)
    assert data["result"]["numbers"][0]["words"] == "Ba"
    code, data, _ = run_util(nw, ["3", "--unit", "mét"], {"NUMWORDS_ZERO_TENS": "linh"}, capsys)
    assert data["result"]["numbers"][0]["words"] == "Ba mét"


def test_ambiguous_separator_warns(capsys):
    code, data, _ = run_util(nw, ["1.200"], {}, capsys)
    assert data["result"]["numbers"][0]["words"] == "Một nghìn hai trăm đồng"
    assert any("1200" in w for w in data["warnings"])


@pytest.mark.parametrize("raw", ["abc", "1.2.3,4,5x", "1" * 31, ""])
def test_bad_input(raw, capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    code, data, _ = run_util(nw, [raw] if raw else [], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"


def test_bad_setting(capsys):
    code, data, _ = run_util(nw, ["1"], {"NUMWORDS_THOUSAND": "k"}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_SETTING"
