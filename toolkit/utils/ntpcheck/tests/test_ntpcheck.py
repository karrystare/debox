from __future__ import annotations

import socket
import struct
import threading
import time

import pytest

from tool_harness import load_util, run_util

nc = load_util("ntpcheck")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(nc, "DEFAULT_ENV", tmp_path / "none")


def fake_server(skew: float, stratum: int = 2, leap: int = 0, refid: bytes = b"\x0a\x00\x00\x01"):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    stop = threading.Event()

    def loop():
        sock.settimeout(0.2)
        while not stop.is_set():
            try:
                data, peer = sock.recvfrom(512)
            except TimeoutError:
                continue
            except OSError:  # closed by the fixture
                return
            stamp = nc.to_ntp(time.time() + skew)
            reply = bytes([leap << 6 | 0x24, stratum, 0, 0]) + bytes(8) + refid
            reply += bytes(8) + data[40:48] + stamp + stamp
            sock.sendto(reply, peer)

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    return sock, stop


@pytest.fixture
def server(request):
    sock, stop = fake_server(*request.param)
    yield f"127.0.0.1:{sock.getsockname()[1]}"
    stop.set()
    sock.close()


def test_timestamps_round_trip():
    assert abs(nc.from_ntp(nc.to_ntp(1_700_000_000.5)) - 1_700_000_000.5) < 1e-6


def test_offset_and_delay_from_the_four_timestamps():
    sent = nc.request(100.0)
    reply = bytes([0x24, 2, 0, 0]) + bytes(8) + b"\x0a\x00\x00\x01" + bytes(8)
    reply += sent[40:48] + nc.to_ntp(110.0) + nc.to_ntp(110.5)
    row = nc.parse_reply(reply, sent, 100.0, 101.0)
    assert row["offset_s"] == pytest.approx(9.75)
    assert row["delay_ms"] == pytest.approx(500.0)
    assert row["reference"] == "10.0.0.1" and row["synced"]


def test_reply_to_another_request_is_rejected():
    sent = nc.request(100.0)
    with pytest.raises(ValueError):
        nc.parse_reply(bytes(48), sent, 100.0, 101.0)


@pytest.mark.parametrize("server", [(0.0,)], indirect=True)
def test_small_skew_is_ok(server, capsys):
    code, data, _ = run_util(nc, [server], {}, capsys)
    assert code == 0
    assert abs(data["result"]["offset_s"]) < 0.5
    assert data["warnings"] == []


@pytest.mark.parametrize("server", [(30.0,)], indirect=True)
def test_skew_over_warn_is_a_warning(server, capsys):
    code, data, _ = run_util(nc, [server], {}, capsys)
    assert code == 0
    assert data["result"]["offset_s"] == pytest.approx(30.0, abs=0.5)
    assert any("behind" in w for w in data["warnings"])


@pytest.mark.parametrize("server", [(-400.0,)], indirect=True)
def test_skew_over_max_exits_1(server, capsys):
    code, data, _ = run_util(nc, [server], {}, capsys)
    assert code == 1
    assert data["error"]["code"] == "CLOCK_SKEW"
    assert "ahead" in data["error"]["message"]


@pytest.mark.parametrize("server", [(0.0, 0, 3, b"DENY")], indirect=True)
def test_kiss_of_death_is_not_synced(server, capsys):
    code, data, _ = run_util(nc, [server], {}, capsys)
    assert code == 1
    assert data["error"]["code"] == "NOT_SYNCED"
    assert data["result"]["servers"][0]["reference"] == "DENY"


def test_no_answer_exits_1(capsys):
    silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    silent.bind(("127.0.0.1", 0))
    try:
        target = f"127.0.0.1:{silent.getsockname()[1]}"
        code, data, _ = run_util(nc, [target], {"NTPCHECK_TIMEOUT": "0.3"}, capsys)
    finally:
        silent.close()
    assert code == 1
    assert data["error"]["code"] == "NO_ANSWER"


def test_bad_server_exits_2(capsys):
    code, data, _ = run_util(nc, ["host:99999"], {}, capsys)
    assert code == 2


def test_packet_layout():
    packet = nc.request(0.0)
    assert len(packet) == 48 and packet[0] == 0x23
    assert struct.unpack("!I", packet[40:44])[0] == nc.NTP_EPOCH
