from __future__ import annotations

import io
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from tool_harness import load_util

jd = load_util("jwtdecode")
SECRET = "s3cret-for-tests-which-is-long-enough"


def _run(argv, capsys, monkeypatch, tmp_path, env=None):
    monkeypatch.setattr(jd, "DEFAULT_ENV", tmp_path / "none")
    code = jd.main(["--json", *argv], dict(env or {}))
    out, err = capsys.readouterr()
    return code, json.loads(out), out + err


def test_decode_without_key(capsys, monkeypatch, tmp_path):
    token = jwt.encode({"sub": "tuan", "exp": int(time.time()) + 3600}, SECRET, algorithm="HS256")
    code, data, text = _run([token], capsys, monkeypatch, tmp_path)
    r = data["result"]
    assert code == 0 and r["claims"]["sub"] == "tuan" and r["signature"] == "not checked"
    assert 3500 < r["expires_in_s"] <= 3600 and r["times"]["exp"]["utc"].endswith("Z")
    assert token not in text and token.split(".")[2] not in text


def test_hs256_valid_and_invalid(capsys, monkeypatch, tmp_path):
    token = jwt.encode({"sub": "x"}, SECRET, algorithm="HS256")
    code, data, text = _run([token], capsys, monkeypatch, tmp_path, {"JWT_SECRET": SECRET})
    assert code == 0 and data["result"]["signature"].startswith("valid")
    assert SECRET not in text
    code, data, _ = _run([token], capsys, monkeypatch, tmp_path, {"JWT_SECRET": "wrong" * 8})
    assert code == 3 and data["error"]["code"] == "BAD_SIGNATURE"


def test_rs256_with_pem_and_audience(capsys, monkeypatch, tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = tmp_path / "pub.pem"
    pub.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    token = jwt.encode({"sub": "x", "aud": "api://a"}, key, algorithm="RS256")
    code, data, _ = _run(
        [token, "--key", str(pub), "--aud", "api://a"], capsys, monkeypatch, tmp_path
    )
    assert code == 0 and "RS256" in data["result"]["signature"]
    code, data, _ = _run(
        [token, "--key", str(pub), "--aud", "api://b"], capsys, monkeypatch, tmp_path
    )
    assert code == 3 and "audience" in data["error"]["message"]


def test_expired_is_a_warning_not_a_failure(capsys, monkeypatch, tmp_path):
    token = jwt.encode({"exp": int(time.time()) - 7200}, SECRET, algorithm="HS256")
    code, data, _ = _run([token], capsys, monkeypatch, tmp_path, {"JWT_SECRET": SECRET})
    assert code == 0 and data["result"]["expired"] is True
    assert any("expired" in w for w in data["warnings"])


def test_bearer_prefix_from_stdin(capsys, monkeypatch, tmp_path):
    token = jwt.encode({"sub": "stdin"}, SECRET, algorithm="HS256")
    monkeypatch.setattr("sys.stdin", io.StringIO(f"Bearer {token}\n"))
    code, data, _ = _run(["-"], capsys, monkeypatch, tmp_path)
    assert code == 0 and data["result"]["claims"]["sub"] == "stdin"


def test_unsigned_token_warns(capsys, monkeypatch, tmp_path):
    token = jwt.encode({"sub": "x"}, None, algorithm="none")
    code, data, _ = _run([token], capsys, monkeypatch, tmp_path)
    assert code == 0 and data["result"]["signature"] == "unsigned" and data["warnings"]


@pytest.mark.parametrize(
    "raw,codeword",
    [
        ("not-a-token", "NOT_A_JWT"),
        ("a.b.c", "NOT_A_JWT"),
        ("eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ.x.y.z.w", "ENCRYPTED"),
    ],
)
def test_bad_tokens_exit_2(raw, codeword, capsys, monkeypatch, tmp_path):
    code, data, _ = _run([raw], capsys, monkeypatch, tmp_path)
    assert code == 2 and data["error"]["code"] == codeword


def test_no_token_exits_2(capsys, monkeypatch, tmp_path):
    code, data, _ = _run([], capsys, monkeypatch, tmp_path)
    assert code == 2 and data["error"]["code"] == "MISSING_INPUT"


def test_self_test(capsys):
    assert jd.main(["--self-test"], {}) == 0
