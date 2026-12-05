from __future__ import annotations

import socket

import pytest

from tool_harness import load_util, run_util

ps = load_util("portscan")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(ps, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def open_port():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    yield server.getsockname()[1]
    server.close()


@pytest.fixture
def closed_port():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def test_open_port_is_ok(open_port, capsys):
    code, data, _ = run_util(ps, [f"127.0.0.1:{open_port}"], capsys=capsys)
    assert code == 0
    (row,) = data["result"]["results"]
    assert row["status"] == "open" and row["port"] == open_port and row["ms"] >= 0


def test_mixed_results_exit_1(open_port, closed_port, capsys):
    argv = [f"127.0.0.1:{open_port}", f"127.0.0.1:{closed_port}", "nothing.invalid:80"]
    code, data, _ = run_util(ps, argv, capsys=capsys)
    assert code == 1 and data["error"]["code"] == "NOT_ALL_OPEN"
    status = {(r["host"], r["port"]): r["status"] for r in data["result"]["results"]}
    assert status[("127.0.0.1", closed_port)] == "refused"
    assert status[("nothing.invalid", 80)] == "unresolved"
    assert data["result"]["counts"] == {"open": 1, "refused": 1, "filtered": 0, "unresolved": 1}


def test_bare_host_uses_ports_and_ipv6_brackets(open_port, capsys):
    env = {"PORTSCAN_PORTS": f"{open_port}"}
    code, data, _ = run_util(ps, ["127.0.0.1"], env, capsys=capsys)
    assert code == 0 and data["result"]["results"][0]["port"] == open_port
    targets = ps.parse_targets(["[::1]:22", "db.example:1521", "h"], [80, 443])
    assert targets == [("::1", 22), ("db.example", 1521), ("h", 80), ("h", 443)]


def test_targets_file_skips_comments(open_port, tmp_path, capsys):
    listed = tmp_path / "targets.txt"
    listed.write_text(f"# firewall request 42\n\n127.0.0.1:{open_port}  # app\n", "utf-8")
    code, data, _ = run_util(ps, ["--file", str(listed)], capsys=capsys)
    assert code == 0 and len(data["result"]["results"]) == 1


@pytest.mark.parametrize(
    ("argv", "env", "error"),
    [
        ([], {}, "MISSING_INPUT"),
        (["host"], {}, "MISSING_PORTS"),
        (["host:99999"], {}, "BAD_TARGET"),
        (["--file", "missing.txt"], {}, "FILE_NOT_FOUND"),
    ],
)
def test_input_errors_exit_2(argv, env, error, capsys):
    code, data, _ = run_util(ps, argv, env, capsys=capsys)
    assert code == 2 and data["error"]["code"] == error


def test_filtered_when_connect_times_out(monkeypatch, capsys):
    def slow(address, timeout):
        raise TimeoutError

    monkeypatch.setattr(ps.socket, "create_connection", slow)
    code, data, _ = run_util(ps, ["10.0.0.1:1521"], capsys=capsys)
    assert code == 1 and data["result"]["results"][0]["status"] == "filtered"
