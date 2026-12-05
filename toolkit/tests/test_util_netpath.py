from __future__ import annotations

import socket

import pytest

from tool_harness import load_util, run_util

np = load_util("netpath")

LINUX_PING = """PING admin.corp (10.0.0.1) 56(84) bytes of data.
64 bytes from admin.corp (10.0.0.1): icmp_seq=1 ttl=63 time=1.00 ms
64 bytes from admin.corp (10.0.0.1): icmp_seq=2 ttl=63 time=3.00 ms
64 bytes from admin.corp (10.0.0.1): icmp_seq=4 ttl=63 time=2.00 ms

--- admin.corp ping statistics ---
4 packets transmitted, 3 received, 25% packet loss, time 3004ms
rtt min/avg/max/mdev = 1.000/2.000/3.000/0.816 ms
"""

WINDOWS_PING = """Pinging 10.0.0.1 with 32 bytes of data:
Reply from 10.0.0.1: bytes=32 time<1ms TTL=128
Reply from 10.0.0.1: bytes=32 time=12ms TTL=128

Ping statistics for 10.0.0.1:
    Packets: Sent = 2, Received = 2, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 0ms, Maximum = 12ms, Average = 6ms
"""

TRACEPATH = """ 1?: [LOCALHOST]                      pmtu 1500
 1:  10.0.0.1                                              0.512ms
 1:  10.0.0.1                                              0.400ms
 2:  no reply
 3:  172.16.4.9                                            4.100ms pmtu 1400
 4:  10.9.9.9                                              5.000ms reached
     Resume: pmtu 1400 hops 4 back 4
"""

TRACERT = """Tracing route to 10.9.9.9 over a maximum of 20 hops

  1    <1 ms    <1 ms    <1 ms  10.0.0.1
  2     *        *        *     Request timed out.
  3     4 ms     4 ms     5 ms  10.9.9.9

Trace complete.
"""


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(np, "DEFAULT_ENV", tmp_path / "none")


def test_linux_ping_is_parsed_even_for_a_host_named_admin():
    times = np.parse_ping(LINUX_PING)
    assert times == [1.0, 3.0, 2.0]
    row = np.summarize(times, 4)
    assert row["loss_pct"] == 25.0 and row["avg_ms"] == 2.0 and row["jitter_ms"] == 1.5


def test_windows_ping_is_parsed():
    assert np.parse_ping(WINDOWS_PING) == [1.0, 12.0]


def test_tracepath_hops_and_mtu():
    hops, mtu = np.parse_trace(TRACEPATH)
    assert [h["hop"] for h in hops] == [1, 2, 3, 4]
    assert hops[0] == {"hop": 1, "address": "10.0.0.1", "ms": 0.512}
    assert hops[1]["address"] is None
    assert mtu == 1400


def test_tracert_hops():
    hops, mtu = np.parse_trace(TRACERT)
    assert [(h["hop"], h["address"]) for h in hops] == [
        (1, "10.0.0.1"),
        (2, None),
        (3, "10.9.9.9"),
    ]
    assert mtu is None


@pytest.fixture
def listening():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    yield server.getsockname()[1]
    server.close()


def fake_commands(monkeypatch, outputs):
    calls = []

    def fake(argv, timeout):
        calls.append(argv)
        return outputs.get(argv[0])

    monkeypatch.setattr(np, "run_command", fake)
    return calls


def test_full_run_with_ping_trace_and_tcp(monkeypatch, listening, capsys):
    monkeypatch.setattr(np, "SYSTEM", "posix")
    fake_commands(monkeypatch, {"ping": LINUX_PING, "tracepath": TRACEPATH})
    code, data, _ = run_util(
        np, ["127.0.0.1", "--port", str(listening), "--count", "4"], {}, capsys
    )
    assert code == 0
    result = data["result"]
    assert result["ping"]["received"] == 3
    assert result["tcp"]["received"] == 4 and result["tcp"]["port"] == listening
    assert result["trace"]["command"] == "tracepath" and len(result["trace"]["hops"]) == 4
    assert result["path_mtu"] == 1400
    assert any("25.0%" in w for w in data["warnings"])


def test_icmp_blocked_but_tcp_answers_is_a_warning(monkeypatch, listening, capsys):
    fake_commands(monkeypatch, {"ping": "Request timeout for icmp_seq 0\n"})
    code, data, _ = run_util(np, ["127.0.0.1", "--port", str(listening), "--no-trace"], {}, capsys)
    assert code == 0
    assert any("ICMP is blocked" in w for w in data["warnings"])


def test_nothing_answers_exits_1(monkeypatch, listening, capsys):
    fake_commands(monkeypatch, {"ping": ""})
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    closed = probe.getsockname()[1]
    probe.close()
    code, data, _ = run_util(np, ["127.0.0.1", "--port", str(closed), "--no-trace"], {}, capsys)
    assert code == 1
    assert data["error"]["code"] == "UNREACHABLE"


def test_missing_commands_are_warnings(monkeypatch, listening, capsys):
    fake_commands(monkeypatch, {})
    code, data, _ = run_util(np, ["127.0.0.1", "--port", str(listening)], {}, capsys)
    assert code == 0
    text = " ".join(data["warnings"])
    assert "ping command is not installed" in text and "No trace command" in text


def test_path_mtu_binary_search(monkeypatch):
    def fake(argv, timeout):
        size = int(argv[argv.index("-s") + 1])
        return LINUX_PING if size <= 1372 else ""

    monkeypatch.setattr(np, "run_command", fake)
    assert np.path_mtu("10.0.0.1", 1.0, "posix") == 1400


def test_missing_target_exits_2(capsys):
    code, data, _ = run_util(np, [], {}, capsys)
    assert code == 2 and data["error"]["code"] == "MISSING_INPUT"


def test_windows_run_uses_tracert(monkeypatch, listening, capsys):
    monkeypatch.setattr(np, "SYSTEM", "nt")
    calls = fake_commands(monkeypatch, {"ping": WINDOWS_PING, "tracert": TRACERT})
    code, data, _ = run_util(np, ["127.0.0.1", "--count", "2", "--no-mtu"], {}, capsys)
    assert code == 0
    assert calls[0][:3] == ["ping", "-n", "2"]
    assert data["result"]["trace"]["command"] == "tracert"
