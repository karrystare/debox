from __future__ import annotations

import sys

import pytest

from tool_harness import load_util, run_util

rt = load_util("retry")
PY = sys.executable


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(rt, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def waits(monkeypatch):
    seen = []
    monkeypatch.setattr(rt, "sleep", seen.append)
    return seen


def flaky(tmp_path, fail_times, code=3):
    """A command that fails ``fail_times`` times, then succeeds (counts in a file)."""
    counter = tmp_path / "count"
    script = (f"import pathlib, sys; p = pathlib.Path({str(counter)!r}); "
              f"n = int(p.read_text()) if p.exists() else 0; p.write_text(str(n + 1)); "
              f"sys.exit({code} if n < {fail_times} else 0)")  # fmt: skip
    return ["--", PY, "-c", script]


def test_succeeds_after_failures_with_doubling_waits(capsys, tmp_path, waits):
    code, data, _ = run_util(rt, ["--no-jitter", "--delay", "1s", *flaky(tmp_path, 3)], {}, capsys)
    assert code == 0, data
    assert data["result"]["attempts"] == 4 and data["result"]["exit_codes"] == [3, 3, 3, 0]
    assert waits == [1.0, 2.0, 4.0]


def test_waits_are_capped_and_jittered(capsys, tmp_path, waits):
    argv = ["--attempts", "6", "--delay", "10s", "--max-delay", "25s", *flaky(tmp_path, 99)]
    code, data, _ = run_util(rt, argv, {}, capsys)
    assert code == 1 and data["error"]["code"] == "GAVE_UP"
    assert len(waits) == 5 and all(5 <= w <= 25 for w in waits)
    assert waits[0] <= 10 and max(waits) <= 25


def test_retry_on_stops_on_other_codes(capsys, tmp_path, waits):
    code, data, _ = run_util(rt, ["--retry-on", "75", *flaky(tmp_path, 5, code=2)], {}, capsys)
    assert code == 1 and data["error"]["code"] == "NOT_RETRIED"
    assert data["result"]["attempts"] == 1 and waits == []


def test_timeout_kills_a_hung_attempt(capsys, waits):
    argv = ["--attempts", "2", "--timeout", "300ms", "--", PY, "-c", "import time; time.sleep(5)"]
    code, data, _ = run_util(rt, argv, {}, capsys)
    assert code == 1 and data["result"]["exit_codes"] == [-1, -1]
    assert "timed out" in data["error"]["message"]


def test_deadline_stops_early(capsys, tmp_path, waits):
    argv = ["--no-jitter", "--delay", "10s", "--deadline", "5s", *flaky(tmp_path, 9)]
    code, data, _ = run_util(rt, argv, {}, capsys)
    assert code == 1 and data["result"]["attempts"] == 1 and waits == []


def test_settings_give_defaults(capsys, tmp_path, waits):
    env = {"RETRY_ATTEMPTS": "2", "RETRY_DELAY": "500ms"}
    code, data, _ = run_util(rt, ["--no-jitter", *flaky(tmp_path, 9)], env, capsys)
    assert code == 1 and data["result"]["attempts"] == 2 and waits == [0.5]


def test_json_mode_keeps_stdout_json(capsys):
    code, data, _ = run_util(rt, ["--", PY, "-c", "print('hello')"], {}, capsys)
    assert code == 0 and data["result"]["exit_code"] == 0


@pytest.mark.parametrize(("argv", "error"), [
    ([], "NO_COMMAND"), (["--", "no-such-command-kit"], "NO_COMMAND"),
    (["--delay", "soon", "--", PY], "BAD_INPUT"), (["--retry-on", "x", "--", PY], "BAD_INPUT"),
    (["--backoff", "0.5", "--", PY], "BAD_INPUT")])  # fmt: skip
def test_bad_input(capsys, argv, error):
    code, data, _ = run_util(rt, argv, {}, capsys)
    assert code == 2 and data["error"]["code"] == error


def test_self_test(capsys):
    code, data, _ = run_util(rt, ["--self-test"], {}, capsys)
    assert code == 0, data
