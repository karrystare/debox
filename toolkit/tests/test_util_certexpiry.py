from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, Encoding, pkcs12

from certs_helper import TlsServer, make_cert, pem
from tool_harness import load_util, run_util

ce = load_util("certexpiry")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(ce, "DEFAULT_ENV", tmp_path / "none")
    for name in ("HTTPS_PROXY", "https_proxy"):
        monkeypatch.delenv(name, raising=False)


def test_files_and_folders(tmp_path, capsys):
    ca, ca_key = make_cert("Team CA", ca=True, days=3650)
    soon, _ = make_cert("soon.corp", (ca, ca_key), days=10)
    later, _ = make_cert("later.corp", (ca, ca_key), days=200)
    folder = tmp_path / "certs"
    folder.mkdir()
    (folder / "bundle.pem").write_bytes(pem(soon) + pem(later))
    (folder / "ca.der").write_bytes(ca.public_bytes(Encoding.DER))
    (folder / "notes.txt").write_text("ignored", "utf-8")
    code, data, _ = run_util(ce, [str(folder)], capsys=capsys)
    assert code == 1 and data["error"]["code"] == "EXPIRING"
    rows = {r["subject"]: r for r in data["result"]["certificates"]}
    assert rows["soon.corp"]["status"] == "expiring" and 8 <= rows["soon.corp"]["days_left"] <= 10
    assert rows["later.corp"]["status"] == "ok" and rows["Team CA"]["status"] == "ok"
    code, data, _ = run_util(ce, [str(folder), "--days", "5"], capsys=capsys)
    assert code == 0


def test_expired_and_pfx(tmp_path, capsys):
    old, old_key = make_cert("old.corp", days=-1, start_days=-30)
    blob = pkcs12.serialize_key_and_certificates(
        b"app", old_key, old, None, BestAvailableEncryption(b"Pfx-pw1")
    )
    (tmp_path / "app.pfx").write_bytes(blob)
    env = {"CERTEXPIRY_PFX_PASSWORD": "Pfx-pw1"}
    code, data, _ = run_util(ce, [str(tmp_path / "app.pfx")], env, capsys=capsys)
    assert code == 1 and data["result"]["certificates"][0]["status"] == "expired"
    code, data, _ = run_util(ce, [str(tmp_path / "app.pfx")], capsys=capsys)
    assert code == 1 and data["result"]["certificates"][0]["status"] == "error"
    assert "password" in data["result"]["certificates"][0]["error"]


def test_endpoint(tmp_path, capsys):
    leaf, key = make_cert("localhost", days=90, sans=["localhost"])
    server = TlsServer(tmp_path, [leaf], key)
    try:
        code, data, _ = run_util(ce, [f"127.0.0.1:{server.port}"], capsys=capsys)
    finally:
        server.close()
    assert code == 0, data
    row = data["result"]["certificates"][0]
    assert row["subject"] == "localhost" and row["source"] == f"127.0.0.1:{server.port}"


def test_unreachable_endpoint_is_an_error_row(capsys):
    code, data, _ = run_util(ce, ["nothing.invalid:443"], capsys=capsys)
    assert code == 1 and data["result"]["certificates"][0]["status"] == "error"


def test_missing_input(capsys):
    code, data, _ = run_util(ce, [], capsys=capsys)
    assert code == 2 and data["error"]["code"] == "MISSING_INPUT"
