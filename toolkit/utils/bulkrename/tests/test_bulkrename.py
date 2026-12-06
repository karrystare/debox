from __future__ import annotations

import os

import pytest

from tool_harness import load_util, run_util

br = load_util("bulkrename")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(br, "DEFAULT_ENV", tmp_path / "none")


def files(folder, *names):
    folder.mkdir(exist_ok=True)
    for name in names:
        (folder / name).write_text(name, encoding="utf-8")
    return folder


def names(folder):
    return sorted(p.name for p in folder.iterdir())


def go(args, capsys, env=None):
    return run_util(br, args, env or {}, capsys)


def test_preview_changes_nothing(tmp_path, capsys):
    folder = files(tmp_path / "p", "IMG_001.jpg", "IMG_002.jpg", "notes.txt")
    code, data, _ = go([str(folder), "--pattern", r"IMG_(\d+)", "--to", r"trip-\1"], capsys)
    assert code == 0 and not data["result"]["applied"]
    assert [r["new"] for r in data["result"]["renames"]] == ["trip-001.jpg", "trip-002.jpg"]
    assert names(folder) == ["IMG_001.jpg", "IMG_002.jpg", "notes.txt"]


def test_apply_with_template_and_undo(tmp_path, capsys):
    folder = files(tmp_path / "s", "b.pdf", "a.pdf", "x.txt")
    os.utime(folder / "a.pdf", (1767225600, 1767225600))
    os.utime(folder / "b.pdf", (1767225600, 1767225600))
    undo = tmp_path / "undo.csv"
    code, data, _ = go(
        [
            str(folder),
            "--glob",
            "*.pdf",
            "--to",
            "{mtime}-{n:03}{ext}",
            "--apply",
            "--undo",
            str(undo),
        ],
        capsys,
        {"BULKRENAME_START": "7"},
    )
    assert code == 0 and data["result"]["applied"]
    day = data["result"]["renames"][0]["new"][:10]
    assert names(folder) == [f"{day}-007.pdf", f"{day}-008.pdf", "x.txt"]
    assert (folder / f"{day}-007.pdf").read_text(encoding="utf-8") == "a.pdf"
    code, _, _ = go([str(folder), "--map", str(undo), "--apply"], capsys)
    assert code == 0 and names(folder) == ["a.pdf", "b.pdf", "x.txt"]


def test_ascii_spaces_case(tmp_path, capsys):
    folder = files(tmp_path / "v", "Hóa Đơn  Tháng 12.PDF")
    code, _, _ = go([str(folder), "--ascii", "--spaces", "-", "--case", "lower", "--apply"], capsys)
    assert code == 0 and names(folder) == ["hoa-don-thang-12.pdf"]


def test_swap_through_map(tmp_path, capsys):
    folder = files(tmp_path / "w", "a.txt", "b.txt")
    rename_map = tmp_path / "m.csv"
    rename_map.write_text("old,new\na.txt,b.txt\nb.txt,a.txt\n", encoding="utf-8")
    code, _, _ = go([str(folder), "--map", str(rename_map), "--apply"], capsys)
    assert code == 0 and (folder / "a.txt").read_text(encoding="utf-8") == "b.txt"


def test_case_only_rename(tmp_path, capsys):
    folder = files(tmp_path / "c", "readme.TXT")
    code, _, _ = go([str(folder), "--case", "upper", "--apply"], capsys)
    assert code == 0 and names(folder) == ["README.TXT"]


@pytest.mark.parametrize(("made", "to", "why"), [
    (["a.txt", "b.txt"], "same.txt", "both become"),
    (["a.txt", "taken.txt"], "taken.txt", "already exists"),
    (["a.txt"], "con.txt", "reserved"),
    (["a.txt"], "what?.txt", "Windows does not allow"),
])  # fmt: skip
def test_collisions_rename_nothing(made, to, why, tmp_path, capsys):
    folder = files(tmp_path / "k", *made)
    code, data, _ = go([str(folder), "--to", to, "--apply"], capsys)
    assert code == 1 and data["error"]["code"] == "COLLISION" and why in data["error"]["message"]
    assert names(folder) == sorted(made)


def test_existing_file_outside_the_set_blocks(tmp_path, capsys):
    folder = files(tmp_path / "e", "a.jpg", "b.txt")
    code, data, _ = go([str(folder), "--glob", "*.jpg", "--to", "b.txt", "--apply"], capsys)
    assert code == 1 and "already exists" in data["error"]["message"]


def test_failed_rename_puts_files_back(tmp_path, capsys, monkeypatch):
    folder = files(tmp_path / "f", "a.txt", "b.txt")
    real = os.rename
    calls = []

    def flaky(src, dst):
        calls.append(dst)
        if len(calls) == 3:
            raise PermissionError("locked")
        real(src, dst)

    monkeypatch.setattr(br.os, "rename", flaky)
    code, data, _ = go([str(folder), "--to", "{n}-{name}", "--apply"], capsys)
    assert code == 1 and data["error"]["code"] == "FAILED"
    assert names(folder) == ["1-a.txt", "b.txt"] or names(folder) == ["a.txt", "b.txt"]
    assert not [n for n in names(folder) if n.startswith(".bulkrename")]


@pytest.mark.parametrize("args", [
    [], ["{folder}"], ["{folder}", "--pattern", "("], ["{folder}", "--to", "{{nope}}"],
    ["{folder}", "--map", "missing.csv"], ["{tmp}/nofolder", "--to", "x"],
])  # fmt: skip
def test_bad_input(args, tmp_path, capsys):
    folder = files(tmp_path / "b", "a.txt")
    args = [a.format(folder=folder, tmp=tmp_path) for a in args]
    code, data, _ = go(args, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"


def test_map_cannot_leave_folder(tmp_path, capsys):
    folder = files(tmp_path / "g", "a.txt")
    rename_map = tmp_path / "m.csv"
    rename_map.write_text("a.txt,../escaped.txt\n", encoding="utf-8")
    code, data, _ = go([str(folder), "--map", str(rename_map), "--apply"], capsys)
    assert code == 2 and "leaves the folder" in data["error"]["message"]
