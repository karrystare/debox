from __future__ import annotations

import json
import socket
import threading
import time
import urllib.request

import pytest

from tool_harness import load_util

li = load_util("listener")


def free_port(kind=socket.SOCK_STREAM) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def start(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(li, "DEFAULT_ENV", tmp_path / "none")
    holder = {}

    def go(argv, environ=None, duration=1.5):
        def target():
            holder["code"] = li.main(
                ["--json", "--host", "127.0.0.1", "--duration", str(duration), *argv],
                dict(environ or {}),
            )

        thread = threading.Thread(target=target)
        thread.start()
        holder["thread"] = thread
        return holder

    def finish():
        holder["thread"].join(10)
        out = capsys.readouterr().out
        lines = [json.loads(line) for line in out.splitlines() if line.strip()]
        return holder["code"], lines[:-1], lines[-1]

    go.finish = finish
    yield go
    if "thread" in holder:  # never leave a listener printing into the next test
        holder["thread"].join(15)


def connect(port, tries=200):
    for _ in range(tries):
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=2)
        except OSError:
            time.sleep(0.05)
    raise AssertionError("listener did not start")


def test_tcp_client_gets_banner_and_replies(start):
    port = free_port()
    start(["--tcp", str(port)])
    with connect(port) as conn:
        banner = conn.recv(200).decode()
        assert f":{port} OK" in banner
        conn.sendall(b"hello\r\n")
        assert conn.recv(200) == b"ok 7 bytes\r\n"
    code, events, summary = start.finish()
    assert code == 0 and summary["ok"] and summary["result"]["connections"] == 1
    kinds = [e["event"] for e in events]
    assert "connect" in kinds and "data" in kinds and "close" in kinds
    assert summary["result"]["stopped"] == "duration"


def test_http_client_gets_json(start):
    port = free_port()
    start(["--tcp", str(port)])
    connect(port).close()
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/x", timeout=5) as response:
        body = json.loads(response.read())
    assert response.status == 200 and body["listener"] == "ok" and body["port"] == port
    code, events, _ = start.finish()
    assert any(e["event"] == "http" and "GET /x" in e["note"] for e in events)


def test_udp_datagram_gets_banner(start):
    port = free_port(socket.SOCK_DGRAM)
    start(["--udp", str(port)])
    time.sleep(0.3)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.sendto(b"ping", ("127.0.0.1", port))
        data, _ = s.recvfrom(200)
    assert b"OK" in data
    code, events, summary = start.finish()
    assert any(e["event"] == "datagram" and e["proto"] == "udp" for e in events)


def test_caller_outside_allow_list_is_denied(start):
    port = free_port()
    start(["--tcp", str(port)], {"LISTEN_ALLOW": "10.0.0.0/8"})
    with connect(port) as conn:
        assert conn.recv(200) == b""
    code, events, summary = start.finish()
    assert summary["result"]["denied"] == 1
    assert [e["event"] for e in events] == ["denied"]


def test_long_input_is_truncated_in_the_log(start):
    port = free_port()
    start(["--tcp", str(port)], {"LISTEN_MAX_BYTES": "5000"})
    with connect(port) as conn:
        conn.recv(200)
        conn.sendall(b"A" * 3000 + b"\x00\x01")
        time.sleep(0.3)
    code, events, _ = start.finish()
    notes = [e["note"] for e in events if e["event"] == "data"]
    assert notes and all(len(n) < 260 for n in notes)


def test_tls_listener(start):
    import ssl

    port = free_port()
    start(["--tcp", str(port), "--tls"])
    raw = connect(port)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with context.wrap_socket(raw) as conn:
        assert b"OK" in conn.recv(200)
    code, events, summary = start.finish()
    assert summary["result"]["tls"] is True and code == 0


def test_port_in_use_exits_1(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(li, "DEFAULT_ENV", tmp_path / "none")
    with socket.socket() as holder:
        holder.bind(("127.0.0.1", 0))
        holder.listen()
        port = holder.getsockname()[1]
        code = li.main(["--json", "--host", "127.0.0.1", "--tcp", str(port), "--duration", "1"], {})
    data = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert code == 1 and data["error"]["code"] == "PORT_IN_USE"


def test_permission_error_maps_to_port_denied():
    err = li.bind_error(PermissionError(13, "Permission denied"), 80, "tcp")
    assert err.code == "PORT_DENIED" and err.exit_code == 3


@pytest.mark.parametrize("env", [{"LISTEN_TCP": "70000"}, {"LISTEN_ALLOW": "nope"}])
def test_bad_settings_exit_2(env, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(li, "DEFAULT_ENV", tmp_path / "none")
    assert li.main(["--duration", "1"], env) == 2


def test_self_test(capsys):
    assert li.main(["--self-test"], {}) == 0
    assert "self-signed TLS certificate: ok" in capsys.readouterr().out


@pytest.mark.parametrize(
    "host",
    ["a" * 70 + ".local", "Tuấn-MacBook", "runner_host.local", ""],
)
def test_self_signed_context_accepts_odd_host_names(tmp_path, host):
    # macOS runners report long host names; CN is capped at 64 characters.
    context = li.self_signed_context(tmp_path, [host, "127.0.0.1"])
    assert context is not None
    assert (tmp_path / "listener.crt").exists()
