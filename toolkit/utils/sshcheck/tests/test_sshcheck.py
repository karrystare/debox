from __future__ import annotations

import socket
import struct
import threading

import paramiko
import pytest

from tool_harness import load_util, run_util

sc = load_util("sshcheck")

PASSWORD = "Ssh-Secret-71"
HOST_KEY = paramiko.RSAKey.generate(2048)


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(sc, "DEFAULT_ENV", tmp_path / "none")


class Server(paramiko.ServerInterface):
    def __init__(self, methods):
        self.methods = methods

    def get_allowed_auths(self, username):
        return ",".join(self.methods)

    def check_auth_password(self, username, password):
        if "password" in self.methods and username == "kit" and password == PASSWORD:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED


def ssh_server(methods=("password", "publickey")):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    stop = threading.Event()

    def accept_loop():
        listener.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    def handle(conn):
        transport = paramiko.Transport(conn)
        transport.add_server_key(HOST_KEY)
        try:
            transport.start_server(server=Server(list(methods)))
            transport.join(5)
        except (paramiko.SSHException, EOFError, OSError):
            pass
        finally:
            transport.close()

    threading.Thread(target=accept_loop, daemon=True).start()
    return listener, stop


@pytest.fixture
def server(request):
    methods = getattr(request, "param", ("password", "publickey"))
    listener, stop = ssh_server(methods)
    yield f"127.0.0.1:{listener.getsockname()[1]}"
    stop.set()
    listener.close()


def expected_fingerprint():
    return sc.fingerprint(HOST_KEY.asbytes())


def test_kexinit_name_lists_are_parsed():
    names = [b"curve25519-sha256,diffie-hellman-group1-sha1", b"ssh-ed25519"] + [b"aes128-ctr"] * 6
    payload = bytes([20]) + bytes(16) + b"".join(struct.pack("!I", len(n)) + n for n in names)
    lists = sc.parse_kexinit(payload)
    assert lists["kex"] == ["curve25519-sha256", "diffie-hellman-group1-sha1"]
    assert lists["host_key"] == ["ssh-ed25519"]


def test_weak_algorithms_are_named():
    lists = {
        "kex": ["curve25519-sha256", "diffie-hellman-group1-sha1"],
        "host_key": ["ssh-rsa"],
        "ciphers_s2c": ["aes128-ctr", "aes256-cbc"],
        "macs_s2c": ["hmac-sha2-256", "hmac-md5"],
    }
    found = sc.weak(lists)
    assert "diffie-hellman-group1-sha1" in found and "aes256-cbc" in found
    assert "hmac-md5" in found and "ssh-rsa (SHA-1 signatures only)" in found
    assert "aes128-ctr" not in found


def test_banner_host_key_and_methods(server, capsys):
    code, data, err = run_util(sc, [server], {}, capsys)
    assert code == 0, err
    result = data["result"]
    assert result["banner"].startswith("SSH-2.0-paramiko")
    assert result["host_key"]["sha256"] == expected_fingerprint()
    assert result["host_key"]["type"] == "ssh-rsa"
    assert set(result["auth_methods"]) == {"password", "publickey"}
    assert result["algorithms"]["kex"]


def test_login_ok_and_password_never_printed(server, capsys):
    env = {"SSHCHECK_USER": "kit", "SSHCHECK_PASSWORD": PASSWORD}
    code, data, err = run_util(sc, [server], env, capsys)
    assert code == 0, err
    assert data["result"]["login"] == {"user": "kit", "method": "password", "ok": True}
    assert PASSWORD not in str(data) + err


def test_wrong_password_is_refused(server, capsys):
    env = {"SSHCHECK_USER": "kit", "SSHCHECK_PASSWORD": "nope-" + PASSWORD}
    code, data, err = run_util(sc, [server], env, capsys)
    assert code == 3
    assert data["error"]["code"] == "LOGIN_REFUSED"
    assert PASSWORD not in str(data) + err


@pytest.mark.parametrize("server", [("publickey",)], indirect=True)
def test_password_against_publickey_only_server(server, capsys):
    env = {"SSHCHECK_USER": "kit", "SSHCHECK_PASSWORD": PASSWORD}
    code, data, _ = run_util(sc, [server], env, capsys)
    assert code == 3
    assert "only offers" in data["error"]["message"]
    assert data["result"]["auth_methods"] == ["publickey"]


def test_fingerprint_mismatch_exits_1(server, capsys):
    code, data, _ = run_util(sc, [server, "--fingerprint", "SHA256:AAAA"], {}, capsys)
    assert code == 1
    assert data["error"]["code"] == "HOST_KEY_MISMATCH"


def test_matching_fingerprint_passes(server, capsys):
    code, _, _ = run_util(sc, [server, "--fingerprint", expected_fingerprint()], {}, capsys)
    assert code == 0


def test_not_ssh_exits_1(capsys):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def answer():
        conn, _ = listener.accept()
        conn.sendall(b"220 smtp ready\r\n")
        conn.close()

    threading.Thread(target=answer, daemon=True).start()
    try:
        code, data, _ = run_util(sc, [f"127.0.0.1:{listener.getsockname()[1]}"], {}, capsys)
    finally:
        listener.close()
    assert code == 1
    assert data["error"]["code"] == "NOT_SSH"


def test_closed_port_exits_1(capsys):
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    code, data, _ = run_util(sc, [f"127.0.0.1:{port}"], {}, capsys)
    assert code == 1
    assert data["error"]["code"] == "CONNECT_FAILED"


def test_missing_host_exits_2(capsys):
    code, data, _ = run_util(sc, [], {}, capsys)
    assert code == 2
