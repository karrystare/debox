from __future__ import annotations

import json
import shutil
import subprocess

import pytest
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, pkcs12

from certs_helper import key_pem, make_cert, pem
from tool_harness import load_util, run_util

ks = load_util("keystore")
PW = {"KEYSTORE_PASSWORD": "Store-pw1"}


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(ks, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def chain(tmp_path):
    ca, ca_key = make_cert("Team CA", ca=True, days=3650)
    leaf, leaf_key = make_cert("app.corp", (ca, ca_key), days=20, sans=["app.corp"])
    (tmp_path / "app.pem").write_bytes(key_pem(leaf_key) + pem(leaf) + pem(ca))
    (tmp_path / "chain.pem").write_bytes(pem(leaf) + pem(ca))
    blob = pkcs12.serialize_key_and_certificates(
        b"app", leaf_key, leaf, [ca], BestAvailableEncryption(b"Store-pw1")
    )
    (tmp_path / "app.pfx").write_bytes(blob)
    return tmp_path


def test_show_pfx(chain, capsys):
    code, data, _ = run_util(ks, ["show", str(chain / "app.pfx")], PW, capsys=capsys)
    assert code == 0
    r = data["result"]
    assert r["format"] == "pfx"
    (entry,) = r["entries"]
    assert entry["alias"] == "app" and entry["kind"] == "key" and entry["chain"] == 2
    assert entry["subject"] == "app.corp" and entry["status"] == "expiring"


def test_wrong_password(chain, capsys):
    code, data, _ = run_util(
        ks, ["show", str(chain / "app.pfx")], {"KEYSTORE_PASSWORD": "x"}, capsys=capsys
    )
    assert code == 3 and data["error"]["code"] == "BAD_PASSWORD"


def test_pfx_to_jks_to_pem_round_trip(chain, capsys):
    jks = chain / "app.jks"
    code, data, _ = run_util(
        ks, ["convert", str(chain / "app.pfx"), "--to", "jks", "--out", str(jks)], PW, capsys=capsys
    )
    assert code == 0, data
    assert jks.read_bytes()[:4] == b"\xfe\xed\xfe\xed"
    code, data, _ = run_util(ks, ["show", str(jks)], PW, capsys=capsys)
    assert code == 0 and data["result"]["format"] == "jks"
    assert (
        data["result"]["entries"][0]["kind"] == "key" and data["result"]["entries"][0]["chain"] == 2
    )
    out = chain / "back.pem"
    code, data, _ = run_util(
        ks, ["convert", str(jks), "--to", "pem", "--out", str(out)], PW, capsys=capsys
    )
    assert code == 0
    text = out.read_text("ascii")
    assert text.count("BEGIN CERTIFICATE") == 2 and "BEGIN PRIVATE KEY" in text
    code, data, _ = run_util(ks, ["show", str(jks)], {"KEYSTORE_PASSWORD": "nope"}, capsys=capsys)
    assert code == 3 and data["error"]["code"] == "BAD_PASSWORD"


def test_pem_to_pfx(chain, capsys):
    out = chain / "new.pfx"
    env = {"KEYSTORE_OUT_PASSWORD": "Out-pw2"}
    code, data, _ = run_util(
        ks,
        ["convert", str(chain / "app.pem"), "--to", "pfx", "--out", str(out)],
        env,
        capsys=capsys,
    )
    assert code == 0, data
    loaded = pkcs12.load_pkcs12(out.read_bytes(), b"Out-pw2")
    assert loaded.key is not None and len(loaded.additional_certs) == 1


def test_truststore_from_chain(chain, capsys):
    out = chain / "trust.jks"
    code, data, _ = run_util(
        ks, ["truststore", str(chain / "chain.pem"), "--out", str(out)], {}, capsys=capsys
    )
    assert code == 0 and any("changeit" in w for w in data["warnings"])
    code, data, _ = run_util(
        ks, ["show", str(out)], {"KEYSTORE_PASSWORD": "changeit"}, capsys=capsys
    )
    assert [e["kind"] for e in data["result"]["entries"]] == ["trusted", "trusted"]
    assert sorted(e["alias"] for e in data["result"]["entries"]) == ["app.corp", "team ca"]
    code, data, _ = run_util(
        ks, ["truststore", str(chain / "chain.pem"), "--out", str(out)], {}, capsys=capsys
    )
    assert code == 2 and data["error"]["code"] == "EXISTS"


def test_secrets_never_printed(chain, capsys):
    jks = chain / "s.jks"
    code, data, err = run_util(
        ks, ["convert", str(chain / "app.pfx"), "--to", "jks", "--out", str(jks)], PW, capsys=capsys
    )
    assert "Store-pw1" not in json.dumps(data) + err


@pytest.mark.skipif(shutil.which("keytool") is None, reason="needs Java's keytool")
def test_java_reads_our_jks(chain, capsys):
    jks = chain / "java.jks"
    assert (
        run_util(
            ks,
            ["convert", str(chain / "app.pfx"), "--to", "jks", "--out", str(jks)],
            PW,
            capsys=capsys,
        )[0]
        == 0
    )
    listed = subprocess.run(
        [
            "keytool",
            "-list",
            "-v",
            "-keystore",
            str(jks),
            "-storepass",
            "Store-pw1",
            "-storetype",
            "JKS",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert listed.returncode == 0, listed.stdout + listed.stderr
    assert "PrivateKeyEntry" in listed.stdout and "app.corp" in listed.stdout
    pfx = chain / "java.p12"
    made = subprocess.run(
        [
            "keytool",
            "-importkeystore",
            "-srckeystore",
            str(jks),
            "-srcstorepass",
            "Store-pw1",
            "-srcstoretype",
            "JKS",
            "-destkeystore",
            str(pfx),
            "-deststoretype",
            "PKCS12",
            "-deststorepass",
            "Store-pw1",
            "-noprompt",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert made.returncode == 0, made.stdout + made.stderr
    java_jks = chain / "from-java.jks"
    made = subprocess.run(
        [
            "keytool",
            "-importkeystore",
            "-srckeystore",
            str(pfx),
            "-srcstorepass",
            "Store-pw1",
            "-srcstoretype",
            "PKCS12",
            "-destkeystore",
            str(java_jks),
            "-deststoretype",
            "JKS",
            "-deststorepass",
            "Store-pw1",
            "-noprompt",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert made.returncode == 0, made.stdout + made.stderr
    code, data, _ = run_util(ks, ["show", str(java_jks)], PW, capsys=capsys)
    assert code == 0 and data["result"]["entries"][0]["kind"] == "key"


@pytest.mark.parametrize(
    ("argv", "error"),
    [
        ([], "MISSING_INPUT"),
        (["show", "nope.jks"], "FILE_NOT_FOUND"),
        (["convert", "x", "--to", "pem"], "MISSING_OUT"),
    ],
)
def test_input_errors(argv, error, capsys):
    code, data, _ = run_util(ks, argv, capsys=capsys)
    assert code == 2 and data["error"]["code"] == error
