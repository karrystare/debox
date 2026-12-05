from __future__ import annotations

import hashlib

import pytest

from tool_harness import load_util, run_util

hv = load_util("hashverify")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(hv, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def export(tmp_path):
    folder = tmp_path / "export"
    (folder / "sub").mkdir(parents=True)
    (folder / "a.csv").write_bytes(b"id,name\n1,An\n")
    (folder / "sub" / "b.bin").write_bytes(bytes(range(256)) * 10)
    return folder


def sha(data: bytes, algo: str = "sha256") -> str:
    return hashlib.new(algo, data).hexdigest()


def test_write_then_check_passes(export, capsys):
    code, data, _ = run_util(hv, ["write", str(export)], {}, capsys)
    assert code == 0 and data["result"]["files"] == 2
    text = (export / "SHA256SUMS").read_text(encoding="utf-8")
    assert f"{sha(b'id,name' + bytes([10]) + b'1,An' + bytes([10]))}  a.csv" in text
    assert "sub/b.bin" in text
    code, data, _ = run_util(hv, ["check", str(export / "SHA256SUMS")], {}, capsys)
    assert code == 0 and data["result"]["counts"] == {"ok": 2, "changed": 0, "missing": 0}


def test_check_reports_changed_missing_and_extra(export, capsys):
    run_util(hv, ["write", str(export)], {}, capsys)
    (export / "a.csv").write_bytes(b"tampered")
    (export / "sub" / "b.bin").unlink()
    (export / "new.txt").write_text("x", encoding="utf-8")
    code, data, _ = run_util(hv, ["check", str(export)], {}, capsys)
    assert code == 1 and data["error"]["code"] == "MISMATCH"
    statuses = {r["path"]: r["status"] for r in data["result"]["results"]}
    assert statuses == {"a.csv": "changed", "sub/b.bin": "missing"}
    assert data["result"]["extra"] == ["new.txt"]


def test_write_refuses_to_overwrite(export, capsys):
    run_util(hv, ["write", str(export)], {}, capsys)
    code, data, _ = run_util(hv, ["write", str(export)], {}, capsys)
    assert code == 2 and data["error"]["code"] == "OUTPUT_EXISTS"
    code, _, _ = run_util(hv, ["write", str(export), "--force"], {}, capsys)
    assert code == 0


def test_windows_and_bsd_manifests_are_read(export, capsys):
    a = sha((export / "a.csv").read_bytes(), "md5")
    b = sha((export / "sub" / "b.bin").read_bytes())
    manifest = "﻿" + f"{a} *a.csv\r\n" + f"SHA256 (sub\\b.bin) = {b.upper()}\r\n"
    (export / "CHECKSUMS.txt").write_text(manifest, encoding="utf-8")
    code, data, _ = run_util(hv, ["check", str(export / "CHECKSUMS.txt")], {}, capsys)
    assert code == 0
    algos = {r["path"]: r["algorithm"] for r in data["result"]["results"]}
    assert algos == {"a.csv": "md5", "sub/b.bin": "sha256"}


def test_single_file_against_a_published_hash(export, capsys):
    target = export / "a.csv"
    good = sha(target.read_bytes(), "sha1")
    code, data, _ = run_util(hv, ["file", str(target), "--expect", good.upper()], {}, capsys)
    assert code == 0 and data["result"]["algorithm"] == "sha1" and data["result"]["matches"]
    code, data, _ = run_util(hv, ["file", str(target), "--expect", "0" * 64], {}, capsys)
    assert code == 1 and data["error"]["code"] == "MISMATCH"


def test_bad_expect_and_bad_manifest_exit_2(export, capsys):
    code, data, _ = run_util(hv, ["file", str(export / "a.csv"), "--expect", "xyz"], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_HASH"
    (export / "notes.txt").write_text("hello\n", encoding="utf-8")
    code, data, _ = run_util(hv, ["check", str(export / "notes.txt")], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_MANIFEST"


def test_algo_from_settings(export, capsys):
    code, data, _ = run_util(
        hv, ["file", str(export / "a.csv")], {"HASHVERIFY_ALGO": "md5"}, capsys
    )
    assert code == 0 and data["result"]["algorithm"] == "md5"


def test_no_mode_exits_2(capsys):
    code, data, _ = run_util(hv, [], {}, capsys)
    assert code == 2 and data["error"]["code"] == "MISSING_INPUT"
