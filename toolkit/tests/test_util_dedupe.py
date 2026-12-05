from __future__ import annotations

import csv

import pytest

from tool_harness import load_util, run_util

dd = load_util("dedupe")

CUSTOMERS = (
    "id,cccd,full_name,dob\n"
    "1,001099012345,Nguyễn Văn An,1990-01-02\n"
    "2, 001099012345 ,Nguyen Van An,1990-01-02\n"
    "3,079088001234,Trần Thị Bình,1988-05-06\n"
    "4,001099012345,NGUYEN VAN ANN,1990-01-02\n"
    "5,,Lê Chi,1990-01-02\n"
    "6,,Le Chi,1991-01-01\n"
)


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(dd, "DEFAULT_ENV", tmp_path / "none")


def make(tmp_path):
    path = tmp_path / "kh.csv"
    path.write_text(CUSTOMERS, encoding="utf-8")
    return path


def read(path):
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def test_exact_key_with_cleaning(tmp_path, capsys):
    path = make(tmp_path)
    code, data, _ = run_util(dd, [str(path), "--key", "cccd"], {}, capsys)
    assert code == 0, data
    out = tmp_path / "kh_dedupe"
    drops = read(out / "drop.csv")
    assert [(d["_row"], d["_dup_of"], d["id"]) for d in drops] == [("2", "1", "2"),
                                                                   ("4", "1", "4")]  # fmt: skip
    assert [k["id"] for k in read(out / "keep.csv")] == ["1", "3", "5", "6"]  # blank keys stay
    assert data["result"]["dropped"] == 2 and data["result"]["groups"] == 1


def test_strict_and_keep_last(tmp_path, capsys):
    path = make(tmp_path)
    argv = [str(path), "--key", "cccd", "--strict", "--keep", "last", "--out-dir",
            str(tmp_path / "o")]  # fmt: skip
    code, data, _ = run_util(dd, argv, {}, capsys)
    assert code == 0, data
    drops = read(tmp_path / "o" / "drop.csv")
    assert [(d["id"], d["_dup_of"]) for d in drops] == [("1", "4")]


def test_fuzzy_names_inside_key_blocks(tmp_path, capsys):
    path = make(tmp_path)
    argv = [str(path), "--key", "dob", "--fuzzy", "full_name", "--threshold", "0.9"]
    code, data, _ = run_util(dd, argv, {}, capsys)
    assert code == 0, data
    drops = read(tmp_path / "kh_dedupe" / "drop.csv")
    assert [(d["id"], d["_dup_of"]) for d in drops] == [("2", "1"), ("4", "1")]
    assert all(0.9 <= float(d["_score"]) <= 1 for d in drops)
    # Lê Chi and Le Chi match by name but were born on other days, so both stay.
    assert data["result"]["mode"] == "fuzzy" and data["result"]["kept"] == 4


def test_no_duplicates_gives_header_only(tmp_path, capsys):
    path = tmp_path / "u.csv"
    path.write_text("id,k\n1,a\n2,b\n", encoding="utf-8")
    code, data, _ = run_util(dd, [str(path), "--key", "k"], {}, capsys)
    assert code == 0 and data["result"]["dropped"] == 0
    text = (tmp_path / "u_dedupe" / "drop.csv").read_text(encoding="utf-8")
    assert text.strip() == "_row,_dup_of,_score,id,k"


def test_bad_inputs(tmp_path, capsys):
    path = make(tmp_path)
    assert run_util(dd, [str(path)], {}, capsys)[1]["error"]["code"] == "MISSING_INPUT"
    code, data, _ = run_util(dd, [str(path), "--key", "nope"], {}, capsys)
    assert code == 2 and data["error"]["code"] == "NO_COLUMN" and "cccd" in data["error"]["message"]
    argv = [str(path), "--fuzzy", "full_name", "--threshold", "1.5"]
    assert run_util(dd, argv, {}, capsys)[1]["error"]["code"] == "BAD_SETTING"
    assert run_util(dd, [str(path), "--key", "cccd"], {}, capsys)[0] == 0
    code, data, _ = run_util(dd, [str(path), "--key", "cccd"], {}, capsys)
    assert code == 2 and data["error"]["code"] == "OUTPUT_EXISTS"
    assert run_util(dd, [str(path), "--key", "cccd", "--force"], {}, capsys)[0] == 0
