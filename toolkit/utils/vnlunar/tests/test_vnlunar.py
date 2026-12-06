from __future__ import annotations

import datetime as dt

import pytest

from tool_harness import load_util, run_util

vl = load_util("vnlunar")
TET = {2019: "2019-02-05", 2020: "2020-01-25", 2021: "2021-02-12", 2022: "2022-02-01",
       2023: "2023-01-22", 2024: "2024-02-10", 2025: "2025-01-29", 2026: "2026-02-17",
       2027: "2027-02-06", 2028: "2028-01-26", 2029: "2029-02-13", 2030: "2030-02-02"}  # fmt: skip


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(vl, "DEFAULT_ENV", tmp_path / "none")


@pytest.mark.parametrize(("year", "date"), TET.items())
def test_tet_dates(year, date):
    assert vl.lunar_to_solar(1, 1, year) == dt.date.fromisoformat(date)
    assert vl.solar_to_lunar(dt.date.fromisoformat(date)) == vl.LunarDate(1, 1, year, False)


@pytest.mark.parametrize(("solar", "lunar"), [
    ("2023-03-22", (1, 2, 2023, True)),   # leap month 2 of Quý Mão
    ("2025-07-25", (1, 6, 2025, True)),   # leap month 6 of Ất Tỵ
    ("2020-05-23", (1, 4, 2020, True)),   # leap month 4 of Canh Tý
    ("2026-04-26", (10, 3, 2026, False)),  # Giỗ Tổ 2026
    ("2026-02-16", (29, 12, 2025, False)),  # the last day of Ất Tỵ
])  # fmt: skip
def test_leap_months_and_known_days(solar, lunar):
    date = dt.date.fromisoformat(solar)
    assert vl.solar_to_lunar(date) == vl.LunarDate(*lunar)
    assert vl.lunar_to_solar(*lunar) == date


def test_round_trip_every_day_of_a_decade():
    day = dt.date(2020, 1, 1)
    while day < dt.date(2031, 1, 1):
        lunar = vl.solar_to_lunar(day)
        assert vl.lunar_to_solar(lunar.day, lunar.month, lunar.year, lunar.leap) == day
        day += dt.timedelta(days=1)


def test_solar_to_lunar_report(capsys):
    code, data, _ = run_util(vl, ["2026-02-17"], {}, capsys)
    result = data["result"]
    assert code == 0 and result["lunar"] == "1/1/2026" and result["year_name"] == "Bính Ngọ"
    assert result["month_name"] == "Canh Dần" and result["weekday"] == "Thứ Ba"


def test_lunar_to_solar_with_leap(capsys):
    code, data, _ = run_util(vl, ["--lunar", "1/2/2023", "--leap"], {}, capsys)
    assert data["result"]["solar"] == "2023-03-22" and data["result"]["lunar"] == "1/2 nhuận/2023"


def test_year_names():
    assert [vl.can_chi_year(y) for y in (2024, 2025, 2026)] == ["Giáp Thìn", "Ất Tỵ", "Bính Ngọ"]


def test_holidays_2026(capsys):
    code, data, _ = run_util(vl, ["--holidays", "2026"], {}, capsys)
    days = {d["date"]: d for d in data["result"]["days"]}
    assert days["2026-02-17"]["public"] and days["2026-02-16"]["public"]
    assert days["2026-04-26"]["name"] == "Giỗ Tổ Hùng Vương" and days["2026-11-24"]["public"]
    assert days["2026-02-10"]["name"] == "Ông Công Ông Táo" and not days["2026-09-25"]["public"]
    assert "2025-11-24" not in days
    code, data, _ = run_util(vl, ["--holidays", "2025"], {}, capsys)
    assert all(d["date"] != "2025-11-24" for d in data["result"]["days"])


@pytest.mark.parametrize("argv", [
    ["2026-13-01"], ["--lunar", "1/3/2023", "--leap"], ["--lunar", "30/12/2025"],
    ["--lunar", "31/1/2026"], ["--lunar", "1-2"], ["--holidays", "1500"],
])  # fmt: skip
def test_bad_input(argv, capsys):
    code, data, _ = run_util(vl, argv, {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"
