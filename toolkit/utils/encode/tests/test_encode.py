from __future__ import annotations

import base64
import gzip

import pytest

from tool_harness import load_util, run_util

en = load_util("encode")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(en, "DEFAULT_ENV", tmp_path / "none")


@pytest.mark.parametrize(("kind", "plain", "encoded"), [
    ("base64", "hello world", "aGVsbG8gd29ybGQ="),
    ("b64url", "\xff\xfe?", "w7_Dvj8"),
    ("hex", "AB", "4142"),
    ("url", "a b&c/é", "a%20b%26c%2F%C3%A9"),
    ("html", "<a href='x'>", "&lt;a href=&#x27;x&#x27;&gt;"),
])  # fmt: skip
def test_round_trips(kind, plain, encoded, capsys):
    code, data, _ = run_util(en, [kind, plain], {}, capsys)
    assert code == 0 and data["result"]["output"] == encoded
    code, data, _ = run_util(en, [kind, "-d", encoded], {}, capsys)
    assert code == 0 and data["result"]["output"] == plain


def test_base64_decode_tolerates_missing_padding_and_hints_urlsafe(capsys):
    assert run_util(en, ["base64", "-d", "aGVsbG8"], {}, capsys)[1]["result"]["output"] == "hello"
    code, data, _ = run_util(en, ["base64", "-d", "a-b_"], {}, capsys)
    assert code == 2 and "b64url" in data["error"]["message"]


def test_gzip_and_binary_output(tmp_path, capsys):
    blob = base64.b64encode(gzip.compress(b"\x00\x01binary")).decode()
    code, data, _ = run_util(en, ["gzip", "-d", blob], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BINARY_OUTPUT"
    out = tmp_path / "out.bin"
    code, data, _ = run_util(en, ["gzip", "-d", blob, "-o", str(out)], {}, capsys)
    assert code == 0 and out.read_bytes() == b"\x00\x01binary"
    code, data, _ = run_util(en, ["gzip", "text"], {}, capsys)
    assert gzip.decompress(base64.b64decode(data["result"]["output"])) == b"text"


def test_basic_header_and_decode_hide_password(capsys):
    secret = "pw-" + "basic1"
    code, data, err = run_util(en, ["basic", "svc"], {"ENCODE_PASSWORD": secret}, capsys)
    token = base64.b64encode(f"svc:{secret}".encode()).decode()
    assert code == 0 and data["result"]["header"] == f"Authorization: Basic {token}"
    code, data, err = run_util(en, ["basic", "-d", f"Basic {token}"], {}, capsys)
    assert data["result"] == {"user": "svc", "password_length": len(secret)}
    assert secret not in str(data) + err


def test_file_input(tmp_path, capsys):
    path = tmp_path / "in.txt"
    path.write_bytes(b"from file")
    code, data, _ = run_util(en, ["hex", "--file", str(path)], {}, capsys)
    assert data["result"]["output"] == b"from file".hex()


@pytest.mark.parametrize("argv", [[], ["hex", "-d", "zz"], ["basic"]])
def test_bad_input(argv, capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    code, data, _ = run_util(en, argv, {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"


@pytest.mark.parametrize(("kind", "plain", "encoded"), [
    ("base32", "hello", "NBSWY3DP"),
    ("base58", "hello world", "StV1DL6CwTryKyV"),
    ("base85", "hello", "Xk~0{Zv"),
    ("ascii85", "hello", "BOu!rDZ"),
])  # fmt: skip
def test_other_bases_round_trip(kind, plain, encoded, capsys):
    code, data, _ = run_util(en, [kind, plain], {}, capsys)
    assert code == 0 and data["result"]["output"].rstrip("=") == encoded
    code, data, _ = run_util(en, [kind, "-d", encoded], {}, capsys)
    assert code == 0 and data["result"]["output"] == plain


def test_base58_keeps_leading_zero_bytes(tmp_path, capsys):
    path = tmp_path / "z.bin"
    path.write_bytes(b"\x00\x00ab")
    code, data, _ = run_util(en, ["base58", "--file", str(path)], {}, capsys)
    assert data["result"]["output"].startswith("11")
    out = tmp_path / "back.bin"
    run_util(en, ["base58", "-d", data["result"]["output"], "-o", str(out)], {}, capsys)
    assert out.read_bytes() == b"\x00\x00ab"


def test_base32_decode_is_case_and_padding_tolerant(capsys):
    assert run_util(en, ["base32", "-d", "nbswy3dp"], {}, capsys)[1]["result"]["output"] == "hello"


@pytest.mark.parametrize("raw", ["255", "0xff", "0o377", "0b1111_1111"])
def test_numbers_between_bases(raw, capsys):
    code, data, _ = run_util(en, ["num", raw], {}, capsys)
    assert code == 0 and data["result"] == {"decimal": "255", "hex": "0xff", "octal": "0o377",
                                            "binary": "0b11111111"}  # fmt: skip


@pytest.mark.parametrize("argv", [["num", "12ab"], ["base58", "-d", "0OIl"],
                                  ["base32", "-d", "!!!"]])  # fmt: skip
def test_bad_values(argv, capsys):
    code, data, _ = run_util(en, argv, {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"
