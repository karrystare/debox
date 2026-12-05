from __future__ import annotations

import json
import os
import stat

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12

from tool_harness import load_util

cg = load_util("certgen")


def _run(argv, capsys, monkeypatch, tmp_path, env=None):
    monkeypatch.setattr(cg, "DEFAULT_ENV", tmp_path / "none")
    code = cg.main(["--json", "--out", str(tmp_path), *argv], dict(env or {}))
    out, err = capsys.readouterr()
    return code, json.loads(out), out + err


def _sans(cert):
    ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    return ext.get_values_for_type(x509.DNSName), [
        str(i) for i in ext.get_values_for_type(x509.IPAddress)
    ]


def test_self_signed_with_dns_and_ip(capsys, monkeypatch, tmp_path):
    code, data, _ = _run(
        ["--cn", "app.local", "--san", "app.local,*.app.local,10.0.0.5"],
        capsys,
        monkeypatch,
        tmp_path,
    )
    assert code == 0
    cert = x509.load_pem_x509_certificate((tmp_path / "app.local.crt").read_bytes())
    dns, ips = _sans(cert)
    assert dns == ["app.local", "*.app.local"] and ips == ["10.0.0.5"]
    assert cert.issuer == cert.subject
    assert data["result"]["sha256"].count(":") == 31
    if os.name != "nt":
        assert stat.S_IMODE((tmp_path / "app.local.key").stat().st_mode) == 0o600


def test_csr(capsys, monkeypatch, tmp_path):
    code, _, _ = _run(
        ["--mode", "csr", "--cn", "api.corp.vn"],
        capsys,
        monkeypatch,
        tmp_path,
        {"CERTGEN_COUNTRY": "VN", "CERTGEN_ORG": "Corp"},
    )
    assert code == 0
    csr = x509.load_pem_x509_csr((tmp_path / "api.corp.vn.csr").read_bytes())
    assert csr.is_signature_valid and "C=VN" in csr.subject.rfc4514_string()
    assert not (tmp_path / "api.corp.vn.crt").exists()


def test_ca_then_signed_verifies(capsys, monkeypatch, tmp_path):
    code, _, _ = _run(
        ["--mode", "ca", "--cn", "Team Dev CA", "--key-type", "ec256"],
        capsys,
        monkeypatch,
        tmp_path,
    )
    assert code == 0
    ca = x509.load_pem_x509_certificate((tmp_path / "team-dev-ca.crt").read_bytes())
    assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    code, data, _ = _run(
        [
            "--mode",
            "signed",
            "--cn",
            "db.local",
            "--ca-cert",
            str(tmp_path / "team-dev-ca.crt"),
            "--ca-key",
            str(tmp_path / "team-dev-ca.key"),
            "--pfx",
        ],
        capsys,
        monkeypatch,
        tmp_path,
        {"CERTGEN_PFX_PASSWORD": "Pfx-Pass-123"},
    )
    assert code == 0
    leaf = x509.load_pem_x509_certificate((tmp_path / "db.local.crt").read_bytes())
    leaf.verify_directly_issued_by(ca)
    chain = (tmp_path / "db.local.fullchain.crt").read_bytes()
    assert chain.count(b"BEGIN CERTIFICATE") == 2
    key, cert, extra = pkcs12.load_key_and_certificates(
        (tmp_path / "db.local.pfx").read_bytes(), b"Pfx-Pass-123"
    )
    assert cert == leaf and len(extra) == 1


def test_signed_without_ca_exits_2(capsys, monkeypatch, tmp_path):
    code, data, _ = _run(["--mode", "signed", "--cn", "x.local"], capsys, monkeypatch, tmp_path)
    assert code == 2 and data["error"]["code"] == "MISSING_CA"


def test_signed_by_non_ca_is_refused(capsys, monkeypatch, tmp_path):
    _run(["--cn", "plain.local"], capsys, monkeypatch, tmp_path)
    code, data, _ = _run(
        [
            "--mode",
            "signed",
            "--cn",
            "x.local",
            "--ca-cert",
            str(tmp_path / "plain.local.crt"),
            "--ca-key",
            str(tmp_path / "plain.local.key"),
        ],
        capsys,
        monkeypatch,
        tmp_path,
    )
    assert code == 2 and data["error"]["code"] == "BAD_CA"


def test_existing_files_need_force(capsys, monkeypatch, tmp_path):
    assert _run(["--cn", "a.local"], capsys, monkeypatch, tmp_path)[0] == 0
    code, data, _ = _run(["--cn", "a.local"], capsys, monkeypatch, tmp_path)
    assert code == 2 and data["error"]["code"] == "EXISTS"
    assert _run(["--cn", "a.local", "--force"], capsys, monkeypatch, tmp_path)[0] == 0


def test_pfx_password_never_printed(capsys, monkeypatch, tmp_path):
    code, data, text = _run(
        ["--cn", "p.local", "--pfx"],
        capsys,
        monkeypatch,
        tmp_path,
        {"CERTGEN_PFX_PASSWORD": "Very$ecretPfx"},
    )
    assert code == 0 and "Very$ecretPfx" not in text


@pytest.mark.parametrize("san", ["bad name!", "a..b"])
def test_bad_names_exit_2(san, capsys, monkeypatch, tmp_path):
    code, data, _ = _run(["--cn", "x", "--san", san], capsys, monkeypatch, tmp_path)
    assert code == 2 and data["error"]["code"] == "BAD_NAME"


def test_self_test(capsys):
    assert cg.main(["--self-test"], {}) == 0
