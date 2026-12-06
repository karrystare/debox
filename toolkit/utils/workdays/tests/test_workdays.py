from __future__ import annotations

import datetime as dt

import pytest

from tool_harness import load_util, run_util

wd = load_util("workdays")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(wd, "DEFAULT_ENV", tmp_path / "none")


def test_february_2026_with_tet(capsys):
    code, data, _ = run_util(wd, ["2026-02-01", "2026-02-28"], {}, capsys)
    result = data["result"]
    assert code == 0 and result["working_days"] == 15  # 20 weekdays minus 5 Tết days
    assert [h["date"] for h in result["holidays"]] == [f"2026-02-{d}" for d in (16, 17, 18, 19, 20)]
    assert any("WORKDAYS_EXTRA_OFF" in w for w in data["warnings"])


def test_compensatory_day_for_a_weekend_holiday(capsys):
    code, data, _ = run_util(wd, ["--is", "2026-04-27"], {}, capsys)
    assert data["result"]["working"] is False and "Giỗ Tổ" in data["result"]["reason"]
    code, data, _ = run_util(wd, ["--list", "2026"], {}, capsys)
    days = {d["date"]: d["reason"] for d in data["result"]["days_off"]}
    assert days["2026-11-24"] == "Ngày Văn hóa Việt Nam" and days["2026-09-01"].startswith(
        "Quốc khánh"
    )


def test_culture_day_only_from_2026(capsys):
    code, data, _ = run_util(wd, ["--list", "2025"], {}, capsys)
    assert "2025-11-24" not in {d["date"] for d in data["result"]["days_off"]}


def test_add_skips_tet_and_goes_back(capsys):
    code, data, _ = run_util(wd, ["--from", "2026-02-13", "--add", "1"], {}, capsys)
    assert data["result"]["date"] == "2026-02-23"
    code, data, _ = run_util(wd, ["--from", "2026-02-23", "--add", "-1"], {}, capsys)
    assert data["result"]["date"] == "2026-02-13"
    code, data, _ = run_util(wd, ["--from", "2026-02-13", "--add", "0"], {}, capsys)
    assert data["result"]["date"] == "2026-02-13"


def test_government_swaps_and_make_up_days(capsys):
    env = {"WORKDAYS_EXTRA_OFF": "2026-02-13,2026-02-23", "WORKDAYS_EXTRA_WORK": "2026-02-07"}
    code, data, _ = run_util(wd, ["2026-02-01", "2026-02-28"], env, capsys)
    assert data["result"]["working_days"] == 15 - 2 + 1
    assert data["warnings"] == []


def test_six_day_week_and_no_holidays(capsys):
    code, data, _ = run_util(
        wd,
        ["2026-02-01", "2026-02-28"],
        {"WORKDAYS_WEEKEND": "sun", "WORKDAYS_NO_HOLIDAYS": "yes"},
        capsys,
    )
    assert data["result"]["working_days"] == 24


def test_national_day_partner():
    assert wd.national_day_partner(2027) == dt.date(2027, 9, 3)  # 2/9/2027 is a Thursday
    assert wd.national_day_partner(2026) == dt.date(2026, 9, 1)


@pytest.mark.parametrize(("argv", "env", "error"), [
    ([], {}, "BAD_INPUT"), (["2026-02-10", "2026-02-01"], {}, "BAD_INPUT"),
    (["--is", "someday"], {}, "BAD_INPUT"), (["--list", "1800"], {}, "BAD_INPUT"),
    (["--is", "2026-01-01"], {"WORKDAYS_WEEKEND": "funday"}, "BAD_SETTING"),
    (["--is", "2026-01-01"], {"WORKDAYS_EXTRA_OFF": "13/2"}, "BAD_SETTING"),
])  # fmt: skip
def test_bad_input(argv, env, error, capsys):
    code, data, _ = run_util(wd, argv, env, capsys)
    assert code == 2 and data["error"]["code"] == error
