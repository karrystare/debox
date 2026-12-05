from __future__ import annotations

import csv

import pytest

from tool_harness import load_util, run_util

sf = load_util("splitfile")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(sf, "DEFAULT_ENV", tmp_path / "none")


def make(tmp_path, rows=10, encoding="utf-8"):
    path = tmp_path / "big.csv"
    lines = ["id,branch,note"] + [f'{i},B{i % 3},"line {i}"' for i in range(rows)]
    path.write_bytes(("\n".join(lines) + "\n").encode(encoding))
    return path


def read(path):
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.reader(handle))


def test_by_rows(tmp_path, capsys):
    path = make(tmp_path)
    code, data, _ = run_util(sf, [str(path), "--rows", "4"], {}, capsys)
    assert code == 0, data
    parts = tmp_path / "big_parts"
    assert [p["rows"] for p in data["result"]["parts"]] == [4, 4, 2]
    assert sorted(p.name for p in parts.iterdir()) == [
        "big_0001.csv", "big_0002.csv", "big_0003.csv"]  # fmt: skip
    for part in parts.iterdir():
        assert read(part)[0] == ["id", "branch", "note"]
    assert read(parts / "big_0003.csv")[1:] == [["8", "B2", "line 8"], ["9", "B0", "line 9"]]
    assert [p.name for p in tmp_path.iterdir() if p.name.startswith(".")] == []


def test_by_size(tmp_path, capsys):
    path = make(tmp_path, 2000)
    code, data, _ = run_util(sf, [str(path), "--size", "0.01"], {}, capsys)
    assert code == 0, data
    parts = data["result"]["parts"]
    assert len(parts) > 2 and sum(p["rows"] for p in parts) == 2000
    for part in (tmp_path / "big_parts").iterdir():
        assert part.stat().st_size <= 10_000 + 100  # one header over the limit at most


def test_by_column_with_unsafe_values(tmp_path, capsys):
    path = tmp_path / "t.csv"
    # Bytes, so Windows does not turn the quoted line break into \r\n before the test runs.
    path.write_bytes(b'id,branch\n1,a/b\n2,a_b\n3,\n4,"../x"\n5,a/b\n6,"multi\nline"\n')
    out = tmp_path / "out"
    code, data, _ = run_util(sf, [str(path), "--by", "branch", "--out-dir", str(out)], {}, capsys)
    assert code == 0, data
    names = {p["file"]: p["rows"] for p in data["result"]["parts"]}
    assert names == {"t_a_b.csv": 2, "t_a_b~2.csv": 1, "t__empty.csv": 1, "t_x.csv": 1,
                     "t_multi_line.csv": 1}  # fmt: skip
    assert {p.name for p in out.iterdir()} == set(names)
    assert read(out / "t_multi_line.csv")[1] == ["6", "multi\nline"]


def test_max_files_and_bad_settings(tmp_path, capsys):
    path = make(tmp_path)
    argv = [str(path), "--by", "id", "--max-files", "3"]
    code, data, _ = run_util(sf, argv, {}, capsys)
    assert code == 2 and data["error"]["code"] == "TOO_MANY_FILES"
    assert not (tmp_path / "big_parts").exists()
    assert [p.name for p in tmp_path.iterdir()] == ["big.csv"]
    for bad in (["--rows", "1", "--size", "1"], [], ["--rows", "0"], ["--size", "-1"]):
        code, data, _ = run_util(sf, [str(path), *bad], {}, capsys)
        assert code == 2 and data["error"]["code"] == "BAD_SETTING", bad
    code, data, _ = run_util(sf, [str(path), "--by", "nope"], {}, capsys)
    assert data["error"]["code"] == "NO_COLUMN" and "branch" in data["error"]["message"]


def test_existing_folder_needs_force(tmp_path, capsys):
    path = make(tmp_path)
    (tmp_path / "big_parts").mkdir()
    (tmp_path / "big_parts" / "keep.txt").write_text("x", encoding="utf-8")
    code, data, _ = run_util(sf, [str(path), "--rows", "5"], {}, capsys)
    assert code == 2 and data["error"]["code"] == "OUTPUT_EXISTS"
    assert run_util(sf, [str(path), "--rows", "5", "--force"], {}, capsys)[0] == 0
    assert len(list((tmp_path / "big_parts").iterdir())) == 3


def test_cp1258_and_tab(tmp_path, capsys):
    path = tmp_path / "v.txt"
    path.write_bytes("id\tten\n1\tNẵng\n".encode("cp1258"))
    argv = [str(path), "--rows", "5", "--delimiter", "tab", "--encoding", "cp1258"]
    code, data, _ = run_util(sf, argv, {}, capsys)
    assert code == 0, data
    text = (tmp_path / "v_parts" / "v_0001.csv").read_bytes().decode("cp1258")
    assert text == "id\tten\n1\tNẵng\n"
