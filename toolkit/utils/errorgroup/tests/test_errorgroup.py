from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

eg = load_util("errorgroup")
ENV = {"ERRORGROUP_TZ": "Z"}
LOG = """2026-12-06 01:05:00 ERROR order 4711 failed for 10.0.0.7
2026-12-06 01:06:00 ERROR order 4712 failed for 10.0.0.9
java.sql.SQLException: timeout after 30000 ms
\tat x.y(Z.java:1)
2026-12-06 01:07:00 ERROR user "bob" not found (id 5f0c3e9a-1b2c-4d5e-8f90-123456789abc)
2026-12-06 01:08:00 WARN timeout calling bob@example.com
2026-12-06 01:09:00 INFO fine
2026-12-06 02:05:00 ERROR order 9 failed for 10.0.0.8
"""


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(eg, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "app.log"
    path.write_text(LOG, encoding="utf-8")
    return path


def test_errors_grouped_by_pattern(capsys, log):
    code, data, _ = run_util(eg, [str(log)], ENV, capsys)
    assert code == 0, data
    patterns = data["result"]["patterns"]
    assert [(p["pattern"], p["count"]) for p in patterns] == [
        ("order <n> failed for <ip>", 3), ("user <str> not found (id <uuid>)", 1)]  # fmt: skip
    top = patterns[0]
    assert (top["first"], top["last"]) == ("2026-12-06T01:05:00+00:00", "2026-12-06T02:05:00+00:00")
    assert top["files"] == ["app.log"]


def test_level_warn_adds_warnings_and_keeps_words(capsys, log):
    _, data, _ = run_util(eg, [str(log), "--level", "warn"], ENV, capsys)
    assert ("timeout calling <email>", 1) in [
        (p["pattern"], p["count"]) for p in data["result"]["patterns"]
    ]


def test_by_cause_groups_on_exception(capsys, log):
    _, data, _ = run_util(eg, [str(log), "--by-cause"], ENV, capsys)
    patterns = [p["pattern"] for p in data["result"]["patterns"]]
    assert "java.sql.SQLException: timeout after <n> ms" in patterns


def test_example_keeps_the_stack_trace(capsys, log):
    _, data, _ = run_util(eg, [str(log), "-e", "SQLException"], ENV, capsys)
    group = data["result"]["patterns"][0]
    assert "at x.y(Z.java:1)" in group["example"] and group["cause"].startswith(
        "java.sql.SQLException"
    )


def test_all_and_window(capsys, log):
    _, data, _ = run_util(eg, [str(log), "--all", "--until", "2026-12-06T01:30:00Z"], ENV, capsys)
    assert data["result"]["matched"] == 5
    code, data, _ = run_util(eg, [str(log), "--since", "2030-01-01"], ENV, capsys)
    assert code == 1 and data["error"]["code"] == "NO_MATCH"


@pytest.mark.parametrize(("line", "pattern"), [
    ("2026-12-06T01:00:00Z ERROR [main] timeout on job 7", "[main] timeout on job <n>"),
    ('{"level":"error","msg":"disk 93% full on 10.1.2.3"}', "disk <n>% full on <ip>"),
    ("ERROR deadbeefcafe1234 rejected 0x1f", "<hex> rejected <hex>")])  # fmt: skip
def test_pattern_of(line, pattern):
    assert eg.pattern_of(line) == pattern


def test_self_test(capsys):
    code, data, _ = run_util(eg, ["--self-test"], {}, capsys)
    assert code == 0, data
