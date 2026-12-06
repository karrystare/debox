from __future__ import annotations

import datetime as dt
import io
import json
import os

import pytest

from tool_harness import load_util, run_util

fw = load_util("filewatch")
ENV = {"FILEWATCH_WEBHOOK_URL": "https://hook.local/x"}
TODAY = dt.datetime(2026, 12, 6, tzinfo=dt.UTC)


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(fw, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def alerts(monkeypatch):
    sent = []

    def fake(request, timeout):
        sent.append(json.loads(request.data))
        return io.BytesIO(b"ok")

    monkeypatch.setattr(fw, "open_url", fake)
    return sent


def at(hour, minute=0):
    return TODAY.replace(hour=hour, minute=minute)


def land(path, when):
    path.write_text("x")
    os.utime(path, (when.timestamp(), when.timestamp()))


def test_late_then_arrived(tmp_path):
    report = fw.Report(json_mode=True)
    watch = fw.Watch(str(tmp_path / "sales_*.csv"), False, dt.time(6, 30), None, 30)
    land(tmp_path / "sales_old.csv", at(1) - dt.timedelta(days=1))  # yesterday's does not count
    assert watch.look(at(6, 0), report) == []
    late = watch.look(at(6, 31), report)
    assert len(late) == 1 and late[0].level == "fail" and "06:30" in late[0].subject
    assert watch.look(at(6, 45), report) == []  # one alert, not one per check
    land(tmp_path / "sales_today.csv", at(7, 0))
    assert (
        watch.look(
            at(
                7,
                0,
            ),
            report,
        )
        == []
    )  # still being written (settle)
    arrived = watch.look(at(7, 1), report)
    assert arrived[0].subject == "sales_today.csv arrived" and arrived[0].level == "ok"


def test_on_time_file_never_alerts(tmp_path):
    report = fw.Report(json_mode=True)
    watch = fw.Watch(str(tmp_path / "*.xml"), False, dt.time(6, 30), None, 0)
    land(tmp_path / "a.xml", at(5, 0))
    assert watch.look(at(9, 0), report) == []


def test_new_day_resets(tmp_path):
    report = fw.Report(json_mode=True)
    watch = fw.Watch(str(tmp_path / "*.xml"), False, dt.time(6, 30), None, 0)
    assert len(watch.look(at(7), report)) == 1
    assert len(watch.look(at(7) + dt.timedelta(days=1), report)) == 1


def test_stale_and_moving_again(tmp_path):
    report = fw.Report(json_mode=True)
    watch = fw.Watch(str(tmp_path / "*"), False, None, 900, 0)
    land(tmp_path / "app.log", at(10, 0))
    assert watch.look(at(10, 10), report) == []
    stale = watch.look(at(10, 20), report)
    assert stale[0].subject.startswith("Nothing new") and "20m00s old" in stale[0].text
    assert watch.look(at(10, 30), report) == []
    land(tmp_path / "app.log", at(10, 40))
    assert watch.look(at(10, 41), report)[0].level == "ok"


def test_once_cli_late_exit_1(capsys, tmp_path, alerts, monkeypatch):
    monkeypatch.setattr(fw, "now", lambda: at(8))
    code, data, _ = run_util(fw, [str(tmp_path / "*.csv"), "--by", "06:30", "--once"], ENV, capsys)
    assert code == 1 and data["error"]["code"] == "LATE" and alerts[0]["level"] == "fail"


def test_once_cli_folder_ok(capsys, tmp_path, alerts, monkeypatch):
    land(tmp_path / "a.csv", at(7, 59))
    monkeypatch.setattr(fw, "now", lambda: at(8))
    code, data, _ = run_util(fw, [str(tmp_path), "--stale", "10m", "--once"], ENV, capsys)
    assert code == 0, data
    assert data["result"]["pattern"].endswith("*") and alerts == []


def test_recursive_glob(tmp_path):
    (tmp_path / "a" / "b").mkdir(parents=True)
    land(tmp_path / "a" / "b" / "x.csv", at(1))
    assert len(fw.matching(str(tmp_path / "**" / "*.csv"), True)) == 1
    assert fw.matching(str(tmp_path / "*.csv"), False) == []


@pytest.mark.parametrize(("argv", "env", "error"), [
    (["--by", "06:30"], ENV, "BAD_INPUT"), (["x"], ENV, "NO_RULE"),
    (["x", "--by", "6.30h"], ENV, "BAD_INPUT"), (["x", "--stale", "soon"], ENV, "BAD_INPUT"),
    (["x", "--by", "06:30"], {}, "NO_CHANNEL")])  # fmt: skip
def test_bad_input(capsys, argv, env, error):
    code, data, _ = run_util(fw, argv, env, capsys)
    assert code == 2 and data["error"]["code"] == error


def test_self_test(capsys):
    code, data, _ = run_util(fw, ["--self-test"], {}, capsys)
    assert code == 0, data
