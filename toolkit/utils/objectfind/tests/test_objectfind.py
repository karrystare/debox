from __future__ import annotations

import datetime as dt

import pytest

from s3_fixtures import ENV, put, s3  # noqa: F401 - s3 is a fixture
from tool_harness import load_util, run_util

of = load_util("objectfind")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(of, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def data(s3):  # noqa: F811
    put(s3, "data", {"exports/2026-12-01/a.csv": 100, "exports/2026-12-02/b.csv": 5000,
                     "exports/2026-12-02/b.json": 10, "logs/app.log": 2_000_000})  # fmt: skip
    s3.put_object(Bucket="data", Key="exports/old/c.csv", Body=b"c", StorageClass="GLACIER")
    return s3


def find(capsys, *argv):
    return run_util(of, list(argv), ENV, capsys)


def keys(data):
    return [o["key"] for o in data["result"]["objects"]]


def test_by_name(capsys, data):
    code, result, _ = find(capsys, "s3://data/exports", "--name", "*.csv")
    assert code == 0, result
    assert keys(result) == ["exports/2026-12-01/a.csv", "exports/2026-12-02/b.csv",
                            "exports/old/c.csv"]  # fmt: skip
    assert result["result"]["scanned"] == 4


def test_by_path_size_and_class(capsys, data):
    _, result, _ = find(capsys, "s3://data/exports/", "--key", "2026-12-0?/*")
    assert len(keys(result)) == 3
    _, result, _ = find(capsys, "s3://data", "--min-size", "1KB", "--max-size", "1.5MB")
    assert keys(result) == ["exports/2026-12-02/b.csv"]
    _, result, _ = find(capsys, "data", "--class", "glacier")
    assert keys(result) == ["exports/old/c.csv"]


def test_dates(capsys, data):
    _, result, _ = find(capsys, "s3://data", "--since", "1h")
    assert len(keys(result)) == 5
    code, result, _ = find(capsys, "s3://data", "--until", "2020-01-01")
    assert code == 1 and result["error"]["code"] == "NOTHING_FOUND"
    code, result, _ = find(capsys, "s3://data", "--since", "1d", "--until", "2d")
    assert code == 2 and result["error"]["code"] == "BAD_INPUT"


def test_newest_and_limit(capsys, data, monkeypatch):
    _, result, _ = find(capsys, "s3://data", "--limit", "2")
    assert len(keys(result)) == 2
    s3_time = of.dt.datetime(2030, 1, 1, tzinfo=of.dt.UTC)
    stamps = iter([s3_time, s3_time.replace(year=2031)] + [s3_time] * 3)
    real = of.objects

    def dated(client, bucket, prefix):
        for item in real(client, bucket, prefix):
            yield {**item, "LastModified": next(stamps)}

    monkeypatch.setattr(of, "objects", dated)
    _, result, _ = find(capsys, "s3://data", "--newest", "--limit", "1")
    assert keys(result) == ["exports/2026-12-02/b.csv"]  # the 2031 one


def test_human_output(capsys, data):
    code = of.main(["s3://data/logs"], ENV)
    out = capsys.readouterr().out
    assert code == 0 and "1.9 MB" in out and "logs/app.log" in out
    assert "1 of 1 objects under s3://data/logs match" in out


@pytest.mark.parametrize("argv", [["s3://data", "--since", "yesterday"],
                                  ["s3://data", "--min-size", "big"], [], ["s3://"]])  # fmt: skip
def test_bad_input_exit_2(capsys, data, argv):
    code, _, _ = find(capsys, *argv)
    assert code == 2


def test_moment():
    now = dt.datetime(2026, 12, 6, 12, tzinfo=dt.UTC)
    assert of.moment("90m", now).hour == 10
    assert of.moment("2026-12-01", now).tzinfo == dt.UTC
