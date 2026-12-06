from __future__ import annotations

import os

import pytest

from tool_harness import load_util, run_util

dh = load_util("diskhog")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(dh, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "data"
    (root / "big").mkdir(parents=True)
    (root / "small").mkdir()
    (root / "node_modules").mkdir()
    (root / "big" / "a.bin").write_bytes(b"x" * 5000)
    (root / "small" / "b.txt").write_bytes(b"y" * 10)
    (root / "node_modules" / "c.js").write_bytes(b"z" * 9000)
    return root


def test_largest_folders_and_files(tree, capsys):
    code, data, _ = run_util(dh, [str(tree)], capsys=capsys)
    assert code == 0, data["error"]
    folders = {f["path"]: f["bytes"] for f in data["result"]["folders"]}
    assert folders[str(tree.resolve())] == 14010
    assert data["result"]["files"][0]["path"].endswith("c.js")


def test_skip_and_top(tree, capsys):
    code, data, _ = run_util(dh, [str(tree), "--top", "1"], {"DISKHOG_SKIP": "node_modules"},
                             capsys)  # fmt: skip
    assert code == 0
    assert len(data["result"]["files"]) == 1 and data["result"]["files"][0]["path"].endswith(
        "a.bin"
    )
    assert data["result"]["folders"][0]["bytes"] == 5010


def test_save_then_compare_shows_growth(tree, tmp_path, capsys):
    snap = tmp_path / "snap.json"
    assert run_util(dh, [str(tree), "--save", str(snap)], capsys=capsys)[0] == 0
    (tree / "small" / "new.log").write_bytes(b"n" * 3000)
    code, data, _ = run_util(dh, [str(tree), "--compare", str(snap)], capsys=capsys)
    assert code == 0
    grew = data["result"]["grew"]
    assert grew[0]["grew"] == 3000 and grew[0]["path"] in (
        str(tree.resolve()),
        str((tree / "small").resolve()),
    )


def test_paths_from_env(tree, capsys):
    code, data, _ = run_util(dh, [], {"DISKHOG_PATHS": str(tree)}, capsys)
    assert code == 0 and data["result"]["folders"]


@pytest.mark.parametrize("argv", [[], ["nope-not-here"]])
def test_bad_path(argv, tmp_path, capsys):
    code, data, _ = run_util(dh, [str(tmp_path / a) for a in argv], capsys=capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"


def test_bad_snapshot(tree, tmp_path, capsys):
    snap = tmp_path / "snap.json"
    snap.write_text('{"schema": "other"}', encoding="utf-8")
    code, data, _ = run_util(dh, [str(tree), "--compare", str(snap)], capsys=capsys)
    assert code == 2 and data["error"]["code"] == "BAD_SNAPSHOT"


def test_folder_device_when_scandir_gives_no_device(tree):
    class Entry:  # what Windows scandir returns: st_dev left at 0
        path = str(tree / "big")

        def stat(self, follow_symlinks=True):
            return type("S", (), {"st_dev": 0})()

    assert dh.folder_device(Entry()) == os.lstat(tree / "big").st_dev
