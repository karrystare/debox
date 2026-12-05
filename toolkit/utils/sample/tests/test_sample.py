from __future__ import annotations

import csv

import pytest

from tool_harness import load_util, run_util

sa = load_util("sample")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(sa, "DEFAULT_ENV", tmp_path / "none")


def make(tmp_path, n=1000):
    path = tmp_path / "t.csv"
    lines = ["id,branch"] + [f"{i},{'TINY' if i == 5 else ('A' if i % 4 else 'B')}"
                             for i in range(n)]  # fmt: skip
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def ids(path):
    with path.open(encoding="utf-8", newline="") as handle:
        return [int(r["id"]) for r in csv.DictReader(handle)]


def test_rows_repeatable_and_in_order(tmp_path, capsys):
    path = make(tmp_path)
    first, second, other = (tmp_path / n for n in ("a.csv", "b.csv", "c.csv"))
    assert run_util(sa, [str(path), "--rows", "50", "--out", str(first)], {}, capsys)[0] == 0
    assert run_util(sa, [str(path), "--rows", "50", "--out", str(second)], {}, capsys)[0] == 0
    argv = [str(path), "--rows", "50", "--seed", "7", "--out", str(other)]
    assert run_util(sa, argv, {}, capsys)[0] == 0
    a = ids(first)
    assert len(a) == 50 and a == sorted(a) and a == ids(second) and a != ids(other)


def test_percent_to_parquet(tmp_path, capsys):
    duckdb = pytest.importorskip("duckdb")
    path, out = make(tmp_path), tmp_path / "s.parquet"
    code, data, _ = run_util(sa, [str(path), "--percent", "2.5", "--out", str(out)], {}, capsys)
    assert code == 0, data
    assert data["result"]["sampled"] == 25
    assert duckdb.connect().execute(f"SELECT count(*) FROM '{out}'").fetchone()[0] == 25


def test_stratified_keeps_share_and_small_groups(tmp_path, capsys):
    path, out = make(tmp_path), tmp_path / "s.csv"
    argv = [str(path), "--percent", "10", "--by", "branch", "--out", str(out)]
    code, data, _ = run_util(sa, argv, {}, capsys)
    assert code == 0, data
    groups = {g["value"]: (g["sampled"], g["rows"]) for g in data["result"]["groups"]}
    assert groups == {"A": (75, 749), "B": (25, 250), "TINY": (1, 1)}
    assert 5 in ids(out)


def test_bad_settings(tmp_path, capsys):
    path, out = make(tmp_path), str(tmp_path / "s.csv")
    for bad in ([], ["--rows", "1", "--percent", "1"], ["--rows", "0"], ["--percent", "120"]):
        code, data, _ = run_util(sa, [str(path), "--out", out, *bad], {}, capsys)
        assert code == 2 and data["error"]["code"] == "BAD_SETTING", bad
    code, data, _ = run_util(sa, [str(path), "--rows", "1", "--by", "x", "--out", out], {},
                             capsys)  # fmt: skip
    assert data["error"]["code"] == "NO_COLUMN"
    code, data, _ = run_util(sa, [str(path), "--rows", "1", "--out", out + ".xlsx"], {}, capsys)
    assert data["error"]["code"] == "BAD_SETTING"
    assert run_util(sa, [str(path)], {}, capsys)[1]["error"]["code"] == "MISSING_INPUT"
    (tmp_path / "s.csv").write_text("keep", encoding="utf-8")
    code, data, _ = run_util(sa, [str(path), "--rows", "1", "--out", out], {}, capsys)
    assert data["error"]["code"] == "OUTPUT_EXISTS"
