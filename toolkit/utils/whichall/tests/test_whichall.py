from __future__ import annotations

import os

import pytest

from tool_harness import load_util, run_util

wa = load_util("whichall")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(wa, "DEFAULT_ENV", tmp_path / "none")


def script(folder, name, version):
    folder.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        path = folder / f"{name}.cmd"
        path.write_text(f"@echo {version}\r\n", encoding="utf-8")
    else:
        path = folder / name
        path.write_text(f"#!/bin/sh\necho {version}\n", encoding="utf-8")
        path.chmod(0o755)
    return path


@pytest.fixture
def two_copies(tmp_path):
    first = script(tmp_path / "a", "hello", "hello-1.0")
    second = script(tmp_path / "b", "hello", "hello-2.0")
    env = {"PATH": os.pathsep.join([str(first.parent), str(second.parent)])}
    if os.name == "nt":
        env["PATHEXT"] = ".COM;.EXE;.BAT;.CMD"
    return first, second, env


def test_every_copy_in_order_with_winner_and_version(two_copies, capsys):
    first, second, env = two_copies
    code, data, _ = run_util(wa, ["hello"], env, capsys)
    assert code == 0, data["error"]
    copies = data["result"]["commands"]["hello"]
    assert [c["path"] for c in copies] == [str(first), str(second)]
    assert [c["wins"] for c in copies] == [True, False]
    assert copies[0]["version"] == "hello-1.0" and copies[1]["version"] == "hello-2.0"


def test_no_version_runs_nothing(two_copies, capsys, monkeypatch):
    _, _, env = two_copies
    monkeypatch.setattr(wa, "version_of", lambda *a: pytest.fail("ran a copy"))
    code, data, _ = run_util(wa, ["hello", "--no-version"], env, capsys)
    assert code == 0 and data["result"]["commands"]["hello"][0]["version"] == ""


def test_missing_command_fails(two_copies, capsys):
    _, _, env = two_copies
    code, data, _ = run_util(wa, ["hello", "nosuchcmd"], env, capsys)
    assert code == 1 and data["error"]["code"] == "NOT_FOUND"
    assert data["result"]["missing"] == ["nosuchcmd"]
    assert "hello" in data["result"]["commands"]


def test_no_command_is_bad_input(capsys):
    code, data, _ = run_util(wa, [], {"PATH": ""}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"


def test_linked_folder_is_searched_once(two_copies, tmp_path, capsys):
    first, _, env = two_copies
    link = tmp_path / "link"
    try:
        link.symlink_to(first.parent, target_is_directory=True)
    except OSError:
        pytest.skip("symbolic links need extra rights on this Windows machine")
    env["PATH"] = os.pathsep.join([env["PATH"], str(link)])
    code, data, _ = run_util(wa, ["hello", "--no-version"], env, capsys)
    assert code == 0 and len(data["result"]["commands"]["hello"]) == 2
