from __future__ import annotations

import json
import socket
import threading
import time

import pytest

from tool_harness import load_util

tr = load_util("tcprelay")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def echo():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    stop = threading.Event()

    def serve_one(conn):
        with conn:
            while data := conn.recv(4096):
                conn.sendall(data.upper())

    def loop():
        server.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            threading.Thread(target=serve_one, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    yield server.getsockname()[1]
    stop.set()
    server.close()


@pytest.fixture
def start(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(tr, "DEFAULT_ENV", tmp_path / "none")
    holder = {}

    def go(argv, environ=None, duration=1.5):
        def target():
            holder["code"] = tr.main(["--json", "--duration", str(duration), *argv], environ or {})

        holder["thread"] = threading.Thread(target=target)
        holder["thread"].start()

    def finish():
        holder["thread"].join(10)
        out = capsys.readouterr().out
        lines = [json.loads(line) for line in out.splitlines() if line.strip()]
        return holder["code"], lines[:-1], lines[-1]

    go.finish = finish
    yield go
    if "thread" in holder:
        holder["thread"].join(15)


def connect(port, tries=200):
    for _ in range(tries):
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=2)
        except OSError:
            time.sleep(0.05)
    raise AssertionError("relay did not start")


def test_bytes_flow_both_ways_and_are_logged(start, echo):
    port = free_port()
    start([f"127.0.0.1:{port}", f"127.0.0.1:{echo}"])
    with connect(port) as conn:
        conn.sendall(b"hello relay")
        assert conn.recv(100) == b"HELLO RELAY"
    code, events, summary = start.finish()
    assert code == 0
    kinds = [e["event"] for e in events]
    assert "open" in kinds and "closed" in kinds
    closed = next(e for e in events if e["event"] == "closed")
    assert closed["bytes_up"] == 11 and closed["bytes_down"] == 11
    assert summary["result"]["connections"] == 1 and summary["result"]["bytes_up"] == 11


def test_target_down_is_logged_and_relay_keeps_serving(start, echo):
    port, dead = free_port(), free_port()
    # Windows retries a refused connect for about 2 s, so leave room for two of them.
    start([str(port), f"127.0.0.1:{dead}"], {"TCPRELAY_TIMEOUT": "3"}, duration=8)
    for _ in range(2):
        with connect(port) as conn:
            conn.settimeout(3)
            assert conn.recv(10) == b""  # closed by the relay
    code, events, summary = start.finish()
    assert code == 0
    assert [e["event"] for e in events].count("failed") == 2
    assert summary["result"]["failed"] == 2


def test_allow_list_refuses_other_peers(start, echo):
    port = free_port()
    start([str(port), f"127.0.0.1:{echo}"], {"TCPRELAY_ALLOW": "10.0.0.0/8"})
    with connect(port) as conn:
        conn.settimeout(3)
        assert conn.recv(10) == b""
    code, events, summary = start.finish()
    assert code == 0
    assert events[0]["event"] == "denied"
    assert summary["result"]["denied"] == 1


def test_bad_target_exits_2(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(tr, "DEFAULT_ENV", tmp_path / "none")
    code = tr.main(["--json", "15210", "nohostport"], {})
    data = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert code == 2 and data["error"]["code"] == "BAD_TARGET"


def test_missing_input_exits_2(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(tr, "DEFAULT_ENV", tmp_path / "none")
    assert tr.main(["--json"], {}) == 2


def test_port_in_use_exits_1(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(tr, "DEFAULT_ENV", tmp_path / "none")
    holder = socket.socket()
    holder.bind(("127.0.0.1", 0))
    holder.listen(1)
    try:
        code = tr.main(["--json", f"127.0.0.1:{holder.getsockname()[1]}", "x:1"], {})
    finally:
        holder.close()
    data = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert code == 1 and data["error"]["code"] == "PORT_IN_USE"


def test_endpoints():
    assert tr.parse_endpoint("8443", need_host=False) == ("", 8443)
    assert tr.parse_endpoint("db1:1521", need_host=True) == ("db1", 1521)
    assert tr.parse_endpoint("[fe80::1]:22", need_host=True) == ("fe80::1", 22)


def test_no_event_after_the_summary_when_stopped_mid_connect(start, monkeypatch):
    real = socket.create_connection

    def slow_to_target(address, timeout=None, *args, **kwargs):
        if address[1] == 9:  # only the relay's connection to the target is slow
            time.sleep(2.5)  # longer than the stop takes (duration plus the accept poll)
            raise ConnectionRefusedError("refused")
        return real(address, timeout, *args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", slow_to_target)
    port = free_port()
    start([str(port), "127.0.0.1:9"], duration=0.6)
    with connect(port):
        code, events, summary = start.finish()
    assert code == 0
    assert "result" in summary
    assert [e["event"] for e in events] == ["failed"]
