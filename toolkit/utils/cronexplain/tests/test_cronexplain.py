from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

ce = load_util("cronexplain")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(ce, "DEFAULT_ENV", tmp_path / "none")


def explain(capsys, *argv, env=None):
    return run_util(ce, list(argv), env or {}, capsys)


@pytest.mark.parametrize(
    ("cron", "text"),
    [
        ("0 9 * * 1-5", "At 09:00, on Monday through Friday."),
        ("*/15 0-6 * * *", "Every 15 minutes, during hours 0 through 6."),
        ("5 */2 * * *", "At minute 5 past every 2 hours."),
        ("* * * * *", "Every minute."),
        ("30 8,17 * * *", "At 08:30 and 17:30."),
        ("0 0 1 jan,jul *", "At 00:00, on day 1 of the month, in January and July."),
        ("0 12 1,15 * MON", "At 12:00, on day 1 and 15 of the month or on Monday."),
        ("@daily", "At 00:00."),
        ("0 0 * * 7", "At 00:00, on Sunday."),
    ],
)
def test_words(capsys, cron, text):
    code, data, _ = explain(capsys, cron, "--tz", "UTC", "--count", "1")
    assert code == 0, data
    assert data["result"]["words"] == text


def test_next_runs_in_a_time_zone(capsys):
    code, data, _ = explain(capsys, "0 9 * * 1-5", "--tz", "Asia/Saigon",
                            "--from", "2027-01-01T09:00", "--count", "3")  # fmt: skip
    assert code == 0
    assert data["result"]["next"] == ["2027-01-01T09:00:00+07:00", "2027-01-04T09:00:00+07:00",
                                      "2027-01-05T09:00:00+07:00"]  # fmt: skip
    assert data["result"]["timezone"] == "Asia/Saigon"


def test_day_of_month_or_day_of_week():
    cron = ce.parse("0 0 13 * 5")  # the 13th, or any Friday
    start = ce.dt.datetime(2027, 8, 1, tzinfo=ce.dt.UTC)
    runs, _ = ce.next_runs(cron, start, 3)
    assert [r.day for r in runs] == [6, 13, 20]  # Fri 6th, Fri 13th once, Fri 20th
    star = ce.parse("0 0 13 * *")
    runs, _ = ce.next_runs(star, start, 1)
    assert runs[0].day == 13


def test_daylight_saving_gap_is_named(capsys):
    code, data, _ = explain(capsys, "30 2 * * *", "--tz", "Europe/Berlin",
                            "--from", "2027-03-27", "--count", "2")  # fmt: skip
    assert code == 0
    assert data["result"]["next"] == ["2027-03-27T02:30:00+01:00", "2027-03-29T02:30:00+02:00"]
    assert data["result"]["skipped"] == ["2027-03-28T02:30:00"]


def test_zone_inline_and_from_settings(capsys):
    _, data, _ = explain(capsys, "CRON_TZ=Asia/Tokyo 0 9 * * *", "--count", "1")
    assert data["result"]["timezone"] == "Asia/Tokyo"
    _, data, _ = explain(
        capsys, "0 9 * * *", env={"CRONEXPLAIN_TZ": "UTC", "CRONEXPLAIN_COUNT": "2"}
    )
    assert data["result"]["timezone"] == "UTC" and len(data["result"]["next"]) == 2


def test_never_runs_exits_1(capsys):
    code, data, _ = explain(capsys, "0 0 31 2 *", "--tz", "UTC")
    assert code == 1 and data["error"]["code"] == "NEVER_RUNS"
    assert data["result"]["next"] == []


@pytest.mark.parametrize(
    ("cron", "fragment"),
    [
        ("0 9 * *", "five fields"),
        ("0 0 9 * * *", "Quartz"),
        ("60 * * * *", "outside 0-59"),
        ("0 9 * * xyz", "not a number"),
        ("*/0 * * * *", "not a value"),
        ("0 23-2 * * *", "backwards"),
        ("@reboot", "start-up"),
    ],
)
def test_bad_cron_exits_2(capsys, cron, fragment):
    code, data, _ = explain(capsys, cron, "--tz", "UTC")
    assert code == 2 and data["error"]["code"] == "BAD_CRON"
    assert fragment in data["error"]["message"]


def test_bad_zone_and_time(capsys):
    code, data, _ = explain(capsys, "0 9 * * *", "--tz", "Mars/Olympus")
    assert code == 2 and data["error"]["code"] == "UNKNOWN_ZONE"
    code, data, _ = explain(capsys, "0 9 * * *", "--tz", "UTC", "--from", "yesterday")
    assert code == 2 and data["error"]["code"] == "BAD_TIME"


def test_self_test(capsys):
    assert ce.main(["--self-test", "--quiet"], {}) == 0
