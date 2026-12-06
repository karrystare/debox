from __future__ import annotations

import pytest

from s3_fixtures import ENV, put, s3  # noqa: F401 - s3 is a fixture
from tool_harness import load_util, run_util

du = load_util("s3du")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(du, "DEFAULT_ENV", tmp_path / "none")


def usage(capsys, *argv, env=None):
    return run_util(du, list(argv), ENV if env is None else env, capsys)


@pytest.fixture
def data(s3):  # noqa: F811
    put(s3, "data", {"exports/2026/a.csv": 100, "exports/2026/b.csv": 50, "exports/2025/c.csv": 30,
                     "logs/x.log": 500, "readme.txt": 7})  # fmt: skip
    put(s3, "empty", {})
    return s3


def test_every_bucket(capsys, data):
    code, result, _ = usage(capsys)
    assert code == 0, result
    rows = {r["bucket"]: r for r in result["result"]["targets"]}
    assert (rows["data"]["size"], rows["data"]["objects"]) == (687, 5)
    assert rows["empty"]["objects"] == 0
    assert [f["folder"] for f in rows["data"]["folders"]] == ["logs/", "exports/"]
    assert result["result"]["size"] == 687


def test_prefix_and_depth(capsys, data):
    _, result, _ = usage(capsys, "s3://data/exports", "--depth", "2")
    (row,) = result["result"]["targets"]
    assert (row["size"], row["objects"]) == (180, 3)
    assert [(f["folder"], f["size"]) for f in row["folders"]] == [
        ("exports/2026/", 150),
        ("exports/2025/", 30),
    ]


def test_versions_and_delete_markers(capsys, s3):  # noqa: F811
    s3.create_bucket(Bucket="kept")
    s3.put_bucket_versioning(Bucket="kept", VersioningConfiguration={"Status": "Enabled"})
    put(s3, "kept", {"a.bin": 10})
    put(s3, "kept", {"a.bin": 20})
    s3.delete_object(Bucket="kept", Key="a.bin")
    _, plain, _ = usage(capsys, "kept")
    assert plain["result"]["targets"][0]["objects"] == 0
    _, result, _ = usage(capsys, "kept", "--versions")
    row = result["result"]["targets"][0]
    assert (row["objects"], row["old_versions"], row["old_size"], row["delete_markers"]) == (
        0,
        2,
        30,
        1,
    )


def test_human_output_and_classes(capsys, data):
    data.put_object(Bucket="data", Key="cold/old.bin", Body=b"y" * 1000, StorageClass="GLACIER")
    code = du.main(["data", "--by-class"], ENV)
    out = capsys.readouterr().out
    assert code == 0
    assert "cold/" in out and "(files directly here)" in out
    assert "class GLACIER" in out and "class STANDARD" in out
    assert ENV["S3_SECRET_ACCESS_KEY"] not in out


def test_max_objects_stops_with_exit_1(capsys, data):
    code, result, _ = usage(capsys, "data", "--max-objects", "2")
    assert code == 1 and result["error"]["code"] == "TOO_BIG"
    assert result["result"]["targets"][0]["stopped"] is True


def test_missing_bucket_exit_2(capsys, data):
    code, result, _ = usage(capsys, "s3://nope")
    assert code == 2 and result["error"]["code"] == "NO_BUCKET"


@pytest.mark.parametrize("env", [
    {**ENV, "S3_ACCESS_KEY_ID": ""},
    {**ENV, "S3_ENDPOINT": "minio:9000"},
])  # fmt: skip
def test_bad_settings_exit_2(capsys, data, env):
    code, _, _ = usage(capsys, env=env)
    assert code == 2


def test_folder_names():
    assert du.folder("a/b/c.txt", "", 1) == "a/"
    assert du.folder("a/b/c.txt", "a", 1) == "a/b/"
    assert du.folder("a/b/c.txt", "a/", 2) == "a/b/"
    assert du.folder("c.txt", "", 1) == ""
    assert du.split_target("s3://bkt/x/y") == ("bkt", "x/y")
    assert du.split_target("bkt") == ("bkt", "")
