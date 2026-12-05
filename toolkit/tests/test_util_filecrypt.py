from __future__ import annotations

import json
import os

import pytest

from tool_harness import load_util, run_util

fc = load_util("filecrypt")

PASS = "correct horse battery staple"


@pytest.fixture(autouse=True)
def _fast(monkeypatch, tmp_path):
    monkeypatch.setattr(fc, "DEFAULT_ENV", tmp_path / "none")
    monkeypatch.setattr(fc, "SCRYPT_LOG_N", 10)  # fast tests; real files use 2**17
    monkeypatch.setattr(fc, "SEGMENT", 64)  # several segments from a small file


ENV = {"FILECRYPT_PASSPHRASE": PASS}


@pytest.mark.parametrize("size", [0, 10, 64, 200])
def test_round_trip(tmp_path, size, capsys):
    data = os.urandom(size)
    plain = tmp_path / "report.xlsx"
    plain.write_bytes(data)
    code, enc, err = run_util(fc, ["encrypt", str(plain)], ENV, capsys)
    assert code == 0, err
    sealed = tmp_path / "report.xlsx.kfc"
    assert sealed.read_bytes()[:6] == fc.MAGIC
    assert size == 0 or data not in sealed.read_bytes()
    plain.unlink()
    code, dec, err = run_util(fc, ["decrypt", str(sealed)], ENV, capsys)
    assert code == 0, err
    assert plain.read_bytes() == data
    assert PASS not in json.dumps([enc, dec]) + err


def seal(tmp_path, capsys, size=200):
    plain = tmp_path / "data.bin"
    plain.write_bytes(os.urandom(size))
    assert run_util(fc, ["encrypt", str(plain)], ENV, capsys)[0] == 0
    return tmp_path / "data.bin.kfc"


def test_wrong_passphrase_exits_3_and_leaves_nothing(tmp_path, capsys):
    sealed = seal(tmp_path, capsys)
    out = tmp_path / "out.bin"
    code, data, _ = run_util(
        fc,
        ["decrypt", str(sealed), "--out", str(out)],
        {"FILECRYPT_PASSPHRASE": "nope-nope"},
        capsys,
    )
    assert code == 3 and data["error"]["code"] == "BAD_PASSPHRASE"
    assert not out.exists() and not list(tmp_path.glob(".filecrypt-*"))


@pytest.mark.parametrize("damage", ["truncate", "flip", "reorder", "drop_last"])
def test_damaged_files_are_refused(tmp_path, damage, capsys):
    sealed = seal(tmp_path, capsys)
    raw = bytearray(sealed.read_bytes())
    head, body = raw[: fc.HEADER.size], raw[fc.HEADER.size :]
    size = fc.SEGMENT + fc.TAG
    segments = [body[i : i + size] for i in range(0, len(body), size)]
    if damage == "truncate":
        body = body[:-5]
    elif damage == "flip":
        body[70] ^= 0x01
    elif damage == "reorder":
        segments[0], segments[1] = segments[1], segments[0]
        body = b"".join(segments)
    else:
        body = b"".join(segments[:-1])
    sealed.write_bytes(bytes(head) + bytes(body))
    out = tmp_path / "out.bin"
    code, data, _ = run_util(fc, ["decrypt", str(sealed), "--out", str(out)], ENV, capsys)
    assert code == 1 and data["error"]["code"] == "DAMAGED"
    assert not out.exists()


def test_no_overwrite_without_force(tmp_path, capsys):
    sealed = seal(tmp_path, capsys)
    code, data, _ = run_util(fc, ["decrypt", str(sealed)], ENV, capsys)
    assert code == 2 and data["error"]["code"] == "OUTPUT_EXISTS"
    assert run_util(fc, ["decrypt", str(sealed), "--force"], ENV, capsys)[0] == 0


def test_not_a_filecrypt_file(tmp_path, capsys):
    other = tmp_path / "x.kfc"
    other.write_bytes(b"PK\x03\x04 a zip")
    code, data, _ = run_util(fc, ["decrypt", str(other)], ENV, capsys)
    assert code == 2 and data["error"]["code"] == "NOT_ENCRYPTED"


def test_short_passphrase_is_refused(tmp_path, capsys):
    plain = tmp_path / "a.txt"
    plain.write_text("x", encoding="utf-8")
    code, data, _ = run_util(fc, ["encrypt", str(plain)], {"FILECRYPT_PASSPHRASE": "short"}, capsys)
    assert code == 2 and data["error"]["code"] == "WEAK_PASSPHRASE"
    assert not (tmp_path / "a.txt.kfc").exists()


def test_no_passphrase_without_a_terminal(tmp_path, monkeypatch, capsys):
    plain = tmp_path / "a.txt"
    plain.write_text("x", encoding="utf-8")
    monkeypatch.setattr(fc.sys.stdin, "isatty", lambda: False, raising=False)
    code, data, _ = run_util(fc, ["encrypt", str(plain)], {}, capsys)
    assert code == 2 and data["error"]["code"] == "NO_PASSPHRASE"


def test_no_mode_exits_2(capsys):
    code, data, _ = run_util(fc, [], {}, capsys)
    assert code == 2 and data["error"]["code"] == "MISSING_INPUT"
