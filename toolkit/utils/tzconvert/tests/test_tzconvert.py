from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

tz = load_util("tzconvert")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(tz, "DEFAULT_ENV", tmp_path / "none")


def go(args, capsys, env=None):
    return run_util(tz, args, env or {}, capsys)


def test_meeting_time_in_zones(capsys):
    code, data, _ = go(["2026-12-08 15:00", "--from", "hanoi", "--to", "london", "new york",
                        "Asia/Tokyo"], capsys)  # fmt: skip
    assert code == 0
    times = {t["zone"]: t for t in data["result"]["times"]}
    assert times["Europe/London"]["time"] == "08:00" and not times["Europe/London"]["working"]
    assert times["America/New_York"]["time"] == "03:00"
    assert times["Asia/Tokyo"]["time"] == "17:00" and times["Asia/Tokyo"]["working"]
    assert times["Asia/Ho_Chi_Minh"]["working"]


def test_day_shift_and_daylight_saving(capsys):
    code, data, _ = go(["2026-07-01 08:00", "--from", "Asia/Ho_Chi_Minh", "--to", "la"], capsys)
    la = data["result"]["times"][1]
    assert la["time"] == "18:00" and la["day_shift"] == -1 and la["offset"] == "-0700"


def test_offset_input_and_settings(capsys):
    env = {"TZCONVERT_ZONES": "utc, tokyo", "TZCONVERT_HOURS": "8-17"}
    code, data, _ = go(["2026-12-08T10:00:00+00:00", "--from", "utc"], capsys, env)
    zones = [t["zone"] for t in data["result"]["times"]]
    assert (
        code == 0 and zones == ["UTC", "Asia/Tokyo"] and data["result"]["working_hours"] == [8, 17]
    )


def test_weekend_is_outside_working_hours(capsys):
    code, data, _ = go(["2026-12-12 10:00", "--from", "hanoi", "--to", "tokyo"], capsys)
    assert not any(t["working"] for t in data["result"]["times"])


def test_find_slots(capsys):
    code, data, _ = go(["--find", "2026-12-08", "--to", "hanoi", "london"], capsys)
    starts = [s["local"]["Asia/Ho_Chi_Minh"] for s in data["result"]["slots"]]
    assert code == 0 and starts == ["16:00", "17:00"]


def test_find_none_warns(capsys):
    code, data, _ = go(["--find", "2026-12-08", "--to", "hanoi", "los angeles"], capsys)
    assert code == 0 and data["result"]["slots"] == [] and data["warnings"]


@pytest.mark.parametrize("args", [
    ["15:00"], ["25:00", "--to", "tokyo"], ["soon", "--to", "tokyo"],
    ["15:00", "--to", "tokyo", "--hours", "18-9"], ["--find", "tomorrow", "--to", "tokyo"],
])  # fmt: skip
def test_bad_input(args, capsys):
    code, data, _ = go(args, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"


def test_bad_zone(capsys):
    code, data, _ = go(["15:00", "--to", "Atlantis"], capsys)
    assert code == 2 and data["error"]["code"] == "BAD_ZONE"


def test_zone_search(capsys):
    code, data, _ = go(["--zones", "york"], capsys)
    assert "America/New_York" in data["result"]["zones"]
