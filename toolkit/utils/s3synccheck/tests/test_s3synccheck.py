from __future__ import annotations

import hashlib

import pytest

from s3_fixtures import ENV, put, s3  # noqa: F401 - s3 is a fixture
from tool_harness import load_util, run_util

sc = load_util("s3synccheck")
MIB = 1024 * 1024


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(sc, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "exports"
    for name, body in {"a.csv": b"aaa", "sub/b.csv": b"bbbb", "sub/c.tmp": b"t",
                       "same.txt": b"hello"}.items():  # fmt: skip
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    return root


def sync(capsys, *argv):
    return run_util(sc, list(argv), ENV, capsys)


def test_all_match(capsys, s3, tree):  # noqa: F811
    put(s3, "data", {"exports/a.csv": b"aaa", "exports/sub/b.csv": b"bbbb",
                     "exports/sub/c.tmp": b"t", "exports/same.txt": b"hello",
                     "exports/": b""})  # fmt: skip
    code, data, _ = sync(capsys, str(tree), "s3://data/exports")
    assert code == 0, data
    assert data["result"]["match"] == 4


def test_differences_exit_1(capsys, s3, tree):  # noqa: F811
    put(s3, "data", {"exports/a.csv": b"AAA", "exports/sub/b.csv": b"bb",
                     "exports/same.txt": b"hello", "exports/extra.bin": b"z"})  # fmt: skip
    code, data, _ = sync(capsys, str(tree), "s3://data/exports/")
    assert code == 1 and data["error"]["code"] == "DIFFERENT"
    result = data["result"]
    assert result["only_local"] == ["sub/c.tmp"]
    assert result["only_remote"] == ["extra.bin"]
    assert result["different_size"] == ["sub/b.csv"]
    assert result["different_content"] == ["a.csv"]
    assert result["match"] == 1


def test_size_only_and_exclude(capsys, s3, tree):  # noqa: F811
    put(s3, "data", {"exports/a.csv": b"AAA", "exports/sub/b.csv": b"bbbb",
                     "exports/same.txt": b"hello"})  # fmt: skip
    code, data, _ = sync(capsys, str(tree), "s3://data/exports", "--size-only",
                         "--exclude", "*.tmp")  # fmt: skip
    assert code == 0, data
    assert data["result"]["match"] == 3


def test_multipart_etag(capsys, s3, tmp_path):  # noqa: F811
    root = tmp_path / "big"
    root.mkdir()
    body = bytes(range(256)) * (24 * MIB // 256 + 10)  # three 8 MiB parts and a bit
    (root / "big.bin").write_bytes(body)
    s3.create_bucket(Bucket="data")
    upload = s3.create_multipart_upload(Bucket="data", Key="big/big.bin")
    parts = []
    for number, start in enumerate(range(0, len(body), 8 * MIB), 1):
        answer = s3.upload_part(
            Bucket="data",
            Key="big/big.bin",
            PartNumber=number,
            UploadId=upload["UploadId"],
            Body=body[start : start + 8 * MIB],
        )
        parts.append({"PartNumber": number, "ETag": answer["ETag"]})
    s3.complete_multipart_upload(Bucket="data", Key="big/big.bin", UploadId=upload["UploadId"],
                                 MultipartUpload={"Parts": parts})  # fmt: skip
    code, data, _ = sync(capsys, str(root), "s3://data/big")
    assert code == 0, data
    (root / "big.bin").write_bytes(body[:-1] + b"!")
    code, data, _ = sync(capsys, str(root), "s3://data/big")
    assert code == 1 and data["result"]["different_content"] == ["big.bin"]


def test_same_content_rules(tmp_path):
    path = tmp_path / "f"
    path.write_bytes(b"abc")
    assert sc.same_content(path, '"' + hashlib.md5(b"abc").hexdigest() + '"', None) is True
    assert sc.same_content(path, "not-an-md5", None) is None  # e.g. SSE-C
    assert sc.same_content(path, "0" * 32 + "-7", None) is None  # 3 bytes cannot be 7 parts


def test_missing_folder_and_bucket(capsys, s3, tmp_path):  # noqa: F811
    code, data, _ = sync(capsys, str(tmp_path / "nope"), "s3://data")
    assert code == 2 and data["error"]["code"] == "FILE_NOT_FOUND"
    code, data, _ = sync(capsys, str(tmp_path), "s3://nope/x")
    assert code == 2 and data["error"]["code"] == "NO_BUCKET"
    code, data, _ = sync(capsys, str(tmp_path))
    assert code == 2


def test_self_test(capsys):
    assert sc.main(["--self-test", "--quiet"], {}) == 0
