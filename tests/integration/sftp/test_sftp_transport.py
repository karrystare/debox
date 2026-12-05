"""``sftp`` transport against the disposable server (``connections/sftp``).

Set ``DEBOX_TEST_SFTP=localhost:2222``; without it these tests are skipped. The tests
upload their own files and pin the server key they read; ``known_hosts`` is a temp file.
"""

from __future__ import annotations

import os
import socket
import uuid

import pytest

import debox
from debox.contracts import Status
from debox.modules.transfer.types import sftp as sftp_module

paramiko = pytest.importorskip("paramiko")
pytestmark = [pytest.mark.sftp, pytest.mark.integration]
USER, PASSWORD = "debox", "debox_sftp_pw"


@pytest.fixture(scope="module")
def server():
    address = os.environ.get("DEBOX_TEST_SFTP")
    if not address:
        pytest.skip("DEBOX_TEST_SFTP is not set; start connections/sftp to run SFTP tests.")
    host, _, port = address.partition(":")
    transport = paramiko.Transport(socket.create_connection((host, int(port or 22)), timeout=10))
    transport.start_client(timeout=10)
    key = transport.get_remote_server_key()
    transport.auth_password(USER, PASSWORD)
    client = paramiko.SFTPClient.from_transport(transport)
    folder = f"/upload/{uuid.uuid4().hex[:8]}"
    client.mkdir(folder)
    client.mkdir(f"{folder}/sub")
    for name, data in {
        "a.csv": b"id\n1\n",
        "sub/b.csv": b"id\n2\n" * 1000,
        "notes.txt": b"x",
    }.items():
        with client.open(f"{folder}/{name}", "wb") as fh:
            fh.write(data)
    yield {
        "host": host,
        "port": int(port or 22),
        "key": key,
        "folder": folder,
        "fingerprint": sftp_module.fingerprint(key.asbytes()),
        "client": client,
    }
    client.close()
    transport.close()


@pytest.fixture
def run(server, tmp_path, monkeypatch):
    monkeypatch.setattr(sftp_module, "KNOWN_HOSTS", tmp_path / "known_hosts")
    monkeypatch.setenv("DEBOX_SFTP_TEST_PW", PASSWORD)

    def run(operation, **params):
        base = {
            "platform": "sftp",
            "host": server["host"],
            "port": server["port"],
            "user": USER,
            "password_env": "DEBOX_SFTP_TEST_PW",
            "base_dir": server["folder"],
            "host_key_sha256": server["fingerprint"],
        }
        merged = {k: v for k, v in {**base, **params}.items() if v is not None}
        return debox.run(operation, merged, settings={"home": str(tmp_path / "home")})

    run.home = tmp_path / "home"
    return run


def test_unknown_and_changed_host_keys_are_refused(run, server, tmp_path):
    out = run("transfer.test", host_key_sha256=None)
    stage = out.report["stages"][-1]
    assert (stage["name"], stage["error"]["code"]) == ("host_key", "HOST_KEY_UNKNOWN")
    assert server["fingerprint"] in stage["error"]["message"]
    out = run("transfer.list", host_key_sha256="SHA256:" + "A" * 43)
    assert out.result.errors[0].code == "HOST_KEY_CHANGED"
    name = f"[{server['host']}]:{server['port']}" if server["port"] != 22 else server["host"]
    (tmp_path / "known_hosts").write_text(
        f"{name} {server['key'].get_name()} {server['key'].get_base64()}\n"
    )
    out = run("transfer.test", host_key_sha256=None)
    assert out.result.status is Status.SUCCESS, out.result.errors


def test_list_fetch_resume_and_errors(run, server):
    out = run("transfer.list", pattern="*.csv")
    assert [e["name"] for e in out.report["entries"]] == ["a.csv", "sub/b.csv"]
    assert run("transfer.list", since="2000-01-01").report["entries"]
    assert run("transfer.list", since="2999-01-01").report["entries"] == []
    out = run("transfer.fetch", pattern="sub/*", scope="inbox")
    assert out.result.status is Status.SUCCESS, out.result.errors
    fetched = run.home / "files/inbox/sub/b.csv"
    assert fetched.read_bytes() == b"id\n2\n" * 1000
    part = fetched.with_name("b.csv.part")
    part.write_bytes(fetched.read_bytes()[:100])
    fetched.unlink()
    out = run("transfer.fetch", pattern="sub/*", scope="inbox", resume=True)
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert fetched.read_bytes() == b"id\n2\n" * 1000
    assert run("transfer.list", location="/nope").result.errors[0].code == "NOT_FOUND"
    os.environ["DEBOX_SFTP_TEST_PW"] = "wrong"
    assert run("transfer.list").result.errors[0].code == "AUTH_FAILED"
