from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

tl = load_util("timeline")
ENV = {"TIMELINE_TZ": "+01:00"}


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(tl, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def logs(tmp_path):
    app = tmp_path / "app.log"
    app.write_text(
        "2026-12-06 01:00:00,100 INFO start\n2026-12-06 01:05:00 ERROR boom\n"
        "java.lang.X: bad\n2026-12-06 01:10:00 WARN slow\n",
        encoding="utf-8",
    )
    web = tmp_path / "web.log"
    web.write_text(
        "leading banner without time\n2026-12-06T00:04:30Z GET /order/42 500\n"
        '{"time": "2026-12-06T00:05:30Z", "msg": "retry"}\n',
        encoding="utf-8",
    )
    return app, web


def test_merged_in_time_order(capsys, logs, tmp_path):
    app, web = logs
    out = tmp_path / "timeline.txt"
    code, data, _ = run_util(tl, [str(app), str(web), "--utc", "--out", str(out)], ENV, capsys)
    assert code == 0, data
    lines = [
        line for line in out.read_text(encoding="utf-8").splitlines() if not line.startswith(" ")
    ]
    assert [line.split(" [")[1].split("]")[0].strip() for line in lines] == [
        "app.log",
        "web.log",
        "app.log",
        "web.log",
        "app.log",
    ]
    assert lines[0].startswith("2026-12-06T00:00:00.100+00:00")
    assert "java.lang.X: bad" in out.read_text(encoding="utf-8")
    assert data["result"]["per_file"] == {"app.log": 3, "web.log": 2}
    assert "no timestamp" in data["warnings"][0]


def test_zone_suffix_shifts_one_file(capsys, logs):
    app, web = logs
    _, data, _ = run_util(tl, [f"{app}@Z", str(web), "--utc"], ENV, capsys)
    assert data["result"]["first"] == "2026-12-06T00:04:30+00:00"
    assert data["result"]["last"] == "2026-12-06T01:10:00+00:00"


def test_around_window_and_regex(capsys, logs):
    app, web = logs
    _, data, _ = run_util(
        tl, [str(app), str(web), "--around", "2026-12-06T00:05:00Z", "--window", "45s"], ENV, capsys
    )
    assert data["result"]["records"] == 3
    _, data, _ = run_util(tl, [str(app), str(web), "-e", "order"], ENV, capsys)
    assert data["result"]["per_file"] == {"app.log": 0, "web.log": 1}


def test_nothing_in_window(capsys, logs):
    app, web = logs
    code, data, _ = run_util(tl, [str(app), str(web), "--since", "2030-01-01"], ENV, capsys)
    assert code == 1 and data["error"]["code"] == "NO_MATCH"


@pytest.mark.parametrize(("argv", "error"), [
    ([], "NO_FILE"), (["missing.log"], "NO_FILE"), (["{app}", "--around", "x"], "BAD_TIME"),
    (["{app}", "--around", "2026-12-06 01:00", "--window", "5 minutes"], "BAD_TIME")])  # fmt: skip
def test_bad_input(capsys, logs, argv, error):
    code, data, _ = run_util(tl, [a.format(app=logs[0]) for a in argv], ENV, capsys)
    assert code == 2 and data["error"]["code"] == error


def test_self_test(capsys):
    code, data, _ = run_util(tl, ["--self-test"], {}, capsys)
    assert code == 0, data
