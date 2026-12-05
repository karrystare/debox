from __future__ import annotations

import json
import socket

import pytest

from certs_helper import TlsServer, make_cert, pem
from tool_harness import load_util

ti = load_util("tlsinspect")


@pytest.fixture
def pki(tmp_path):
    root = make_cert("Test Root", ca=True, days=3650)
    inter = make_cert("Test Intermediate", root, ca=True, days=1000)
    leaf = make_cert("localhost", inter, sans=("localhost", "127.0.0.1"), days=200)
    ca_file = tmp_path / "root.pem"
    ca_file.write_bytes(pem(root[0]))
    servers = []

    def serve(chain, key):
        server = TlsServer(tmp_path, chain, key)
        servers.append(server)
        return server

    yield {"root": root, "inter": inter, "leaf": leaf, "ca": ca_file, "serve": serve}
    for server in servers:
        server.close()


def _run(args, capsys, monkeypatch, tmp_path, env=None):
    monkeypatch.setattr(ti, "DEFAULT_ENV", tmp_path / "none")
    code = ti.main(["--json", *args], {"TLSINSPECT_DIRECT": "1", **(env or {})})
    return code, json.loads(capsys.readouterr().out)


def test_full_chain_is_trusted(pki, capsys, monkeypatch, tmp_path):
    server = pki["serve"]([pki["leaf"][0], pki["inter"][0]], pki["leaf"][1])
    code, data = _run(
        [f"localhost:{server.port}", "--ca", str(pki["ca"])], capsys, monkeypatch, tmp_path
    )
    row = data["result"]["targets"][0]
    assert code == 0, row
    assert row["verified"] and row["hostname_match"] and not row["missing_intermediate"]
    assert [c["subject"] for c in row["chain"]] == ["CN=localhost", "CN=Test Intermediate"]
    assert row["protocols"]["TLSv1.3"] == "accepted"
    assert row["negotiated"]["version"] in ("TLSv1.2", "TLSv1.3")


def test_missing_intermediate_is_spotted(pki, capsys, monkeypatch, tmp_path):
    server = pki["serve"]([pki["leaf"][0]], pki["leaf"][1])
    code, data = _run(
        [f"localhost:{server.port}", "--ca", str(pki["ca"])], capsys, monkeypatch, tmp_path
    )
    row = data["result"]["targets"][0]
    assert code == 1 and data["error"]["code"] == "TLS_PROBLEMS"
    assert row["missing_intermediate"] is True


def test_wrong_name_and_untrusted(pki, capsys, monkeypatch, tmp_path):
    other = make_cert("other.example", sans=("other.example",))
    server = pki["serve"]([other[0]], other[1])
    code, data = _run([f"127.0.0.1:{server.port}"], capsys, monkeypatch, tmp_path)
    row = data["result"]["targets"][0]
    assert code == 1 and row["verified"] is False and row["hostname_match"] is False
    assert row["chain"][0]["self_signed"] is True


def test_expiring_soon_is_a_warning(pki, capsys, monkeypatch, tmp_path):
    soon = make_cert("localhost", pki["inter"], sans=("localhost",), days=5)
    server = pki["serve"]([soon[0], pki["inter"][0]], soon[1])
    code, data = _run(
        [f"localhost:{server.port}", "--ca", str(pki["ca"])], capsys, monkeypatch, tmp_path
    )
    assert code == 0 and any("expires in" in w for w in data["warnings"])


def test_plain_port_is_not_tls(capsys, monkeypatch, tmp_path):
    with socket.socket() as plain:
        plain.bind(("127.0.0.1", 0))
        plain.listen()
        port = plain.getsockname()[1]
        import threading

        def answer():
            conn, _ = plain.accept()
            conn.sendall(b"220 hello there, not tls\r\n" * 4)
            conn.close()

        for _ in range(2):
            threading.Thread(target=answer, daemon=True).start()
        code, data = _run([f"127.0.0.1:{port}"], capsys, monkeypatch, tmp_path)
    assert code == 1 and data["result"]["targets"][0]["error"] == "NO_TLS"


def test_unreachable(capsys, monkeypatch, tmp_path):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    code, data = _run([f"127.0.0.1:{port}"], capsys, monkeypatch, tmp_path)
    assert code == 1 and data["error"]["code"] == "UNREACHABLE"


@pytest.mark.parametrize(
    "raw,parsed",
    [
        ("example.com", ("example.com", 443)),
        ("https://h:8443/x", ("h", 8443)),
        ("[::1]:636", ("::1", 636)),
    ],
)
def test_parse_target(raw, parsed):
    assert ti.parse_target(raw) == parsed


def test_wildcard_matching():
    assert ti.name_matches("a.b.com", ["*.b.com"]) and not ti.name_matches("x.a.b.com", ["*.b.com"])
    assert ti.name_matches("10.0.0.1", ["10.0.0.1"]) and not ti.name_matches("10.0.0.2", ["x"])


def test_no_target_exits_2(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(ti, "DEFAULT_ENV", tmp_path / "none")
    assert ti.main([], {}) == 2


def test_self_test(capsys):
    assert ti.main(["--self-test"], {}) == 0
