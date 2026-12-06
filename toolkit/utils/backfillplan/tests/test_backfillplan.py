from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

bp = load_util("backfillplan")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(bp, "DEFAULT_ENV", tmp_path / "none")


def plan(capsys, *argv, env=None):
    code, data, _ = run_util(bp, list(argv), env or {}, capsys)
    return code, data


def spans(data):
    return [(w["start"], w["end"]) for w in data["result"]["windows"]]


def test_days_with_an_inclusive_end(capsys):
    code, data = plan(capsys, "2024-01-30", "2024-02-01")
    assert code == 0, data
    assert spans(data) == [("2024-01-30", "2024-01-31"), ("2024-01-31", "2024-02-01"),
                           ("2024-02-01", "2024-02-02")]  # fmt: skip
    assert [w["last"] for w in data["result"]["windows"]] == ["2024-01-30", "2024-01-31",
                                                             "2024-02-01"]  # fmt: skip


def test_months_line_up_and_clip(capsys):
    _, data = plan(capsys, "2024-01-10", "2024-03-15", "--by", "month")
    windows = data["result"]["windows"]
    assert spans(data) == [("2024-01-10", "2024-02-01"), ("2024-02-01", "2024-03-01"),
                           ("2024-03-01", "2024-03-16")]  # fmt: skip
    assert [w["partial"] for w in windows] == [True, False, True]
    assert [w["partition"] for w in windows] == ["2024-01", "2024-02", "2024-03"]
    assert windows[1]["last"] == "2024-02-29"  # leap year


def test_month_only_dates_and_quarters(capsys):
    _, data = plan(capsys, "2024-02", "2024-06", "--by", "quarter")
    assert spans(data) == [("2024-02-01", "2024-04-01"), ("2024-04-01", "2024-07-01")]
    assert [w["partition"] for w in data["result"]["windows"]] == ["2024-Q1", "2024-Q2"]


def test_weeks_start_on_monday(capsys):
    _, data = plan(capsys, "2024-01-03", "2024-01-14", "--by", "week")
    assert spans(data) == [("2024-01-03", "2024-01-08"), ("2024-01-08", "2024-01-15")]
    assert data["result"]["windows"][1]["partition"] == "2024-W02"


def test_hours_every_six_with_exclusive_end_and_reverse(capsys):
    _, data = plan(capsys, "2024-05-01T00:00", "2024-05-02T00:00", "--by", "hour",
                   "--every", "6", "--reverse")  # fmt: skip
    assert data["result"]["count"] == 4
    assert spans(data)[0] == ("2024-05-01T18:00:00", "2024-05-02T00:00:00")
    assert data["result"]["windows"][0]["last"] == "2024-05-01T23:59:59"


def test_no_align_starts_at_the_start(capsys):
    _, data = plan(capsys, "2024-01-03", "2024-01-16", "--by", "week", "--no-align")
    assert spans(data) == [("2024-01-03", "2024-01-10"), ("2024-01-10", "2024-01-17")]


def test_template_with_formats(capsys):
    _, data = plan(capsys, "2024-01-01", "2024-01-02", "--template",
                   "load --day {start:%Y%m%d} --part {partition} {index}/{count}")  # fmt: skip
    assert [w["command"] for w in data["result"]["windows"]] == [
        "load --day 20240101 --part 2024-01-01 1/2",
        "load --day 20240102 --part 2024-01-02 2/2",
    ]


@pytest.mark.parametrize(
    ("shell", "first", "runs"),
    [
        ("bash", "#!/usr/bin/env bash", "job 2024-01-01 2024-01-02"),
        ("powershell", "$ErrorActionPreference = 'Stop'", "job 2024-01-01 2024-01-02"),
        ("cmd", "@echo off", "job 2024-01-01 2024-01-02 || exit /b 1"),
    ],
)
def test_scripts(capsys, shell, first, runs):
    code = bp.main(
        ["2024-01-01", "2024-01-02", "--template", "job {start} {end}", "--as", shell], {}
    )
    lines = capsys.readouterr().out.splitlines()
    assert code == 0 and lines[0] == first and runs in lines
    if shell == "powershell":
        assert "if ($LASTEXITCODE) { exit $LASTEXITCODE }" in lines


def test_csv(capsys):
    code = bp.main(["2024-01-01", "2024-01-02", "--as", "csv"], {})
    assert code == 0
    assert capsys.readouterr().out.splitlines() == [
        "index,start,end,last,partition,partial",
        "1,2024-01-01,2024-01-02,2024-01-01,2024-01-01,0",
        "2,2024-01-02,2024-01-03,2024-01-02,2024-01-02,0",
    ]


def test_settings_give_the_unit_and_the_limit(capsys):
    _, data = plan(capsys, "2024-01-01", "2024-12-31", env={"BACKFILLPLAN_BY": "month"})
    assert data["result"]["count"] == 12
    code, data = plan(capsys, "2024-01-01", "2024-12-31", env={"BACKFILLPLAN_MAX_WINDOWS": "100"})
    assert code == 2 and data["error"]["code"] == "TOO_MANY_WINDOWS"


@pytest.mark.parametrize(
    ("argv", "error"),
    [
        (["2024-13-01", "2024-12-31"], "BAD_DATE"),
        (["2024-02-01", "2024-01-01"], "BAD_RANGE"),
        (["2024-01-01T05:00", "2024-01-01T05:00"], "BAD_RANGE"),
        (["2024-01-01", "2024-01-03", "--template", "x {nope}"], "BAD_TEMPLATE"),
        (["2024-01-01", "2024-01-03", "--as", "bash"], "MISSING_TEMPLATE"),
        (["2024-01-01", "2034-01-01", "--by", "hour"], "TOO_MANY_WINDOWS"),
        (["2024-01-01"], "BAD_DATE"),
    ],
)
def test_bad_input_exits_2(capsys, argv, error):
    code, data = plan(capsys, *argv)
    assert code == 2 and data["error"]["code"] == error


def test_self_test(capsys):
    assert bp.main(["--self-test", "--quiet"], {}) == 0
