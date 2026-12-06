from __future__ import annotations

import os
import socket

import pytest

from tool_harness import load_util, run_util

pw = load_util("portwho")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(pw, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def listener():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen()
    yield sock.getsockname()[1]
    sock.close()


def test_finds_this_process_holding_a_port(listener, capsys):
    code, data, _ = run_util(pw, [str(listener)], capsys=capsys)
    assert code == 0, data["error"]
    holders = data["result"]["holders"]
    assert any(h["pid"] == os.getpid() and h["state"] == "LISTEN" for h in holders)
    assert data["result"]["free"] == []


def test_listening_mode_includes_the_port(listener, capsys):
    code, data, _ = run_util(pw, ["--listening", "--short"], capsys=capsys)
    assert code == 0
    assert listener in {h["port"] for h in data["result"]["holders"]}


def test_free_port_is_reported(capsys):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    code, data, _ = run_util(pw, [str(port)], capsys=capsys)
    assert code == 0 and data["result"]["free"] == [port]


@pytest.mark.parametrize("argv", [[], ["70000"], ["abc"]])
def test_bad_input(argv, capsys):
    code, data, _ = run_util(pw, argv, capsys=capsys)
    assert code == 2 and data["error"]["code"] in ("BAD_INPUT", "BAD_SETTING")


def test_command_line_passwords_are_found():
    secret = "pw-" + "cmd1"
    found = pw.flag_secrets(f"java -jar app.jar --password={secret} -p {secret}x --port 80")
    assert secret in found and secret + "x" in found and "80" not in found


def test_denied_listing_is_refused(monkeypatch, capsys):
    psutil = pw.need("psutil")

    def deny(kind):
        raise psutil.AccessDenied()

    monkeypatch.setattr(psutil, "net_connections", deny)
    code, data, _ = run_util(pw, ["80"], capsys=capsys)
    assert code == 3 and data["error"]["code"] == "DENIED"
