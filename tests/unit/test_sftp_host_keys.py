"""SFTP host key policy without a server: pinned, known_hosts, unknown and changed keys."""

from __future__ import annotations

import pytest

from debox.modules.transfer.types.sftp import SftpSettings, check_host_key, fingerprint

paramiko = pytest.importorskip("paramiko")


def key():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    raw = (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        .decode()
        .split()[1]
    )
    return paramiko.PKey.from_type_string("ssh-ed25519", __import__("base64").b64decode(raw))


def test_pinned_known_unknown_and_changed(tmp_path):
    server, other = key(), key()
    settings = SftpSettings("files.example", 2222, "u")
    with pytest.raises(Exception) as caught:
        check_host_key(settings, server, tmp_path / "none")
    assert caught.value.code == "HOST_KEY_UNKNOWN"
    assert fingerprint(server.asbytes()) in caught.value.message
    assert "host_key_sha256=" in caught.value.message
    pinned = SftpSettings("files.example", 2222, "u", host_key_sha256=fingerprint(server.asbytes()))
    assert check_host_key(pinned, server) == fingerprint(server.asbytes())
    with pytest.raises(Exception) as caught:
        check_host_key(pinned, other)
    assert caught.value.code == "HOST_KEY_CHANGED"
    known = tmp_path / "known_hosts"
    known.write_text(f"[files.example]:2222 ssh-ed25519 {server.get_base64()}\n")
    assert check_host_key(settings, server, known)
    with pytest.raises(Exception) as caught:
        check_host_key(settings, other, known)
    assert caught.value.code == "HOST_KEY_CHANGED"
    assert known.read_text().count("\n") == 1  # never written
