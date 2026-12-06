from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

dd = load_util("diffdir")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(dd, "DEFAULT_ENV", tmp_path / "none")


def tree(root, files):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def test_missing_extra_and_changed(tmp_path, capsys):
    a = tree(tmp_path / "a", {"same.txt": "x", "sub/gone.txt": "1", "edit.txt": "aaa"})
    b = tree(tmp_path / "b", {"same.txt": "x", "new.txt": "2", "edit.txt": "aab"})
    code, data, _ = run_util(dd, [str(a), str(b)], {}, capsys)
    assert code == 1 and data["error"]["code"] == "DIFFERENT"
    result = data["result"]
    assert result["missing"] == ["sub/gone.txt"] and result["extra"] == ["new.txt"]
    assert result["changed"] == ["edit.txt"] and result["files"] == 4


def test_identical_trees_pass(tmp_path, capsys):
    a = tree(tmp_path / "a", {"x/y.txt": "1", "z.bin": "2"})
    b = tree(tmp_path / "b", {"x/y.txt": "1", "z.bin": "2"})
    code, data, _ = run_util(dd, [str(a), str(b)], {}, capsys)
    assert code == 0 and data["result"]["method"] == "sha256"


def test_quick_mode_misses_same_size_edits(tmp_path, capsys):
    a = tree(tmp_path / "a", {"edit.txt": "aaa"})
    b = tree(tmp_path / "b", {"edit.txt": "aab"})
    assert run_util(dd, [str(a), str(b), "--quick"], {}, capsys)[0] == 0


def test_ignore_patterns(tmp_path, capsys):
    a = tree(tmp_path / "a", {"keep.txt": "1", ".git/HEAD": "x", "a.pyc": "b"})
    b = tree(tmp_path / "b", {"keep.txt": "1", "logs/app.log": "y"})
    code, _, _ = run_util(dd, [str(a), str(b), "--ignore", "*.pyc", "--ignore", "logs"],
                          {"DIFFDIR_IGNORE": ".git"}, capsys)  # fmt: skip
    assert code == 0


@pytest.mark.parametrize("count", [0, 1])
def test_bad_input(tmp_path, count, capsys):
    argv = [str(tmp_path)] * count + ([str(tmp_path / "nope")] if count else [])
    code, data, _ = run_util(dd, argv, {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"
