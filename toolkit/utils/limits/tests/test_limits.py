from __future__ import annotations

import os

import pytest

from tool_harness import load_util, run_util

lm = load_util("limits")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(lm, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def proc(tmp_path, monkeypatch):
    root = tmp_path / "proc"
    files = {
        "sys/fs/file-max": "1000\n",
        "sys/fs/file-nr": "900\t0\t1000\n",
        "sys/fs/inotify/max_user_watches": "8192\n",
        "sys/net/ipv4/ip_local_port_range": "40000\t40009\n",
    }
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="ascii")
    monkeypatch.setattr(lm, "PROC", root)
    monkeypatch.setattr(lm, "ports_in_use", lambda low, high: 3)
    return root


def test_reads_system_limits_and_warns_near_the_limit(proc, capsys):
    code, data, _ = run_util(lm, ["--top", "2"], {}, capsys)
    assert code == 0, data["error"]
    result = data["result"]
    assert result["sysctl"]["fs.inotify.max_user_watches"] == "8192"
    assert result["file_handles"] == {"used": 900, "max": 1000}
    assert result["ports"] == {"low": 40000, "high": 40009, "in_use": 3}
    assert "system file handles" in result["over"]
    assert len(result["openers"]) <= 2


def test_strict_exits_one_when_over(proc, capsys):
    code, data, _ = run_util(lm, ["--strict"], {}, capsys)
    assert code == 1 and data["error"]["code"] == "OVER_LIMIT"


def test_threshold_from_env(proc, capsys):
    code, data, _ = run_util(lm, ["--strict"], {"LIMITS_WARN": "95"}, capsys)
    assert code == 0 and data["result"]["over"] == []


def test_this_process_is_counted(proc, capsys, monkeypatch):
    monkeypatch.setattr(lm.need("psutil"), "process_iter",
                        lambda attrs: [lm.need("psutil").Process()])  # fmt: skip
    code, data, _ = run_util(lm, [], {}, capsys)
    assert code == 0
    assert data["result"]["openers"][0]["pid"] == os.getpid()
    assert data["result"]["openers"][0]["open"] > 0


@pytest.mark.skipif(os.name == "nt", reason="ulimits exist on POSIX only")
def test_ulimits_on_posix():
    found = lm.ulimits()
    assert "nofile" in found and set(found["nofile"]) == {"soft", "hard"}


def test_port_range_parsing():
    assert lm.port_range("32768\t60999") == (32768, 60999)
    if os.name != "nt":
        assert lm.port_range(None) is None


def test_bad_setting(proc, capsys):
    code, data, _ = run_util(lm, [], {"LIMITS_WARN": "200"}, capsys)
    assert code == 2
