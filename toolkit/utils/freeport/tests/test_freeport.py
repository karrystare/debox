from __future__ import annotations

import socket

import pytest

from tool_harness import load_util, run_util

fp = load_util("freeport")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(fp, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def held():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen()
    yield sock.getsockname()[1]
    sock.close()


def test_picks_a_free_port(capsys):
    code, data, _ = run_util(fp, [], {}, capsys)
    port = data["result"]["port"]
    assert code == 0 and 0 < port < 65536
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", port))


def test_check_reports_taken(held, capsys):
    code, data, _ = run_util(fp, ["--check", str(held)], {}, capsys)
    assert code == 1 and data["error"]["code"] == "IN_USE" and data["result"]["taken"] == [held]


def test_range_skips_taken_and_honours_count(held, capsys):
    code, data, _ = run_util(fp, ["--range", f"{held}-{held + 20}", "--count", "2"], {}, capsys)
    assert code == 0 and held not in data["result"]["free"] and len(data["result"]["free"]) <= 2


def test_udp(capsys):
    code, data, _ = run_util(fp, ["--udp"], {}, capsys)
    assert code == 0 and data["result"]["protocol"] == "udp"


@pytest.mark.parametrize(("argv", "error"), [
    (["--range", "9-x"], "BAD_SETTING"), (["--range", "1-5000"], "BAD_SETTING"),
    (["--host", "203.0.113.9"], "BAD_INPUT"),
])  # fmt: skip
def test_bad_input(argv, error, capsys):
    code, data, _ = run_util(fp, argv, {}, capsys)
    assert code == 2 and data["error"]["code"] == error
