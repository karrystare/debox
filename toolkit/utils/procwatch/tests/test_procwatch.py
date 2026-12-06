from __future__ import annotations

import csv
import os
import subprocess
import sys

import pytest

from tool_harness import load_util, run_util

pw = load_util("procwatch")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(pw, "DEFAULT_ENV", tmp_path / "none")
    monkeypatch.setattr(pw, "stop_wait", lambda seconds: False)


@pytest.fixture
def child():
    marker = f"procwatch-marker-{os.getpid()}"
    process = subprocess.Popen([sys.executable, "-c", f"import time; time.sleep(30)  # {marker}"])
    yield process, marker
    process.kill()
    process.wait()


def test_samples_into_a_csv_and_appends(tmp_path, capsys):
    out = tmp_path / "samples.csv"
    argv = ["--pid", str(os.getpid()), "--samples", "2", "--csv", str(out)]
    code, data, _ = run_util(pw, argv, {}, capsys)
    assert code == 0, data["error"]
    assert data["result"]["rounds"] == 2 and data["result"]["stopped"] == "samples"
    peak = data["result"]["peaks"][str(os.getpid())]
    assert peak["samples"] == 2 and peak["rss_mb"] > 0 and peak["threads"] >= 1
    assert run_util(pw, argv, {}, capsys)[0] == 0
    with out.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 4 and set(rows[0]) == set(pw.COLUMNS)


def test_stops_when_the_process_exits(capsys, monkeypatch):
    # The child lives until its stdin closes, so the first sample always sees it alive,
    # however slowly the machine starts it; the second wait ends it.
    process = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"],
                               stdin=subprocess.PIPE)  # fmt: skip
    waits = []

    def fake_wait(seconds):
        waits.append(seconds)
        if len(waits) == 2:
            process.stdin.close()
            process.wait(30)
        return False

    monkeypatch.setattr(pw, "stop_wait", fake_wait)
    try:
        code, data, _ = run_util(pw, ["--pid", str(process.pid), "--samples", "100"], {}, capsys)
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()
    assert code == 0 and data["result"]["stopped"] == "exited"


def test_name_pattern_finds_the_child(child, capsys):
    process, marker = child
    code, data, _ = run_util(pw, ["--name", marker, "--samples", "1"], {}, capsys)
    assert code == 0, data["error"]
    # On Windows a venv's python.exe is a launcher that starts the real interpreter with the
    # same command line, so the pattern can match two processes.
    assert str(process.pid) in data["result"]["peaks"]
    assert str(os.getpid()) not in data["result"]["peaks"]


def test_pattern_matching_nothing_fails(capsys):
    code, data, _ = run_util(pw, ["--name", "no-such-process-xyz", "--samples", "1"], {}, capsys)
    assert code == 1 and data["error"]["code"] == "NO_PROCESS"


def test_unknown_pid_fails(capsys):
    psutil = pw.need("psutil")
    pid = max(psutil.pids()) + 100000
    code, data, _ = run_util(pw, ["--pid", str(pid)], {}, capsys)
    assert code == 1 and data["error"]["code"] == "NO_PROCESS"


@pytest.mark.parametrize("argv", [[], ["--name", "("], ["--pid", "1", "--every", "0.01"]])
def test_bad_input(argv, capsys):
    code, data, _ = run_util(pw, argv, {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"


def test_duration_stops_the_loop(capsys):
    argv = ["--pid", str(os.getpid()), "--every", "1", "--duration", "0.5"]
    code, data, _ = run_util(pw, argv, {}, capsys)
    assert code == 0 and data["result"]["stopped"] == "duration"
