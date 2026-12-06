from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from tool_harness import load_util, run_util

gs = load_util("gitstats")
pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(gs, "DEFAULT_ENV", tmp_path / "none")


def git(repo, *args, author="Ann", when="2026-11-10T10:00:00+00:00"):
    env = {**os.environ, "GIT_AUTHOR_NAME": author, "GIT_AUTHOR_EMAIL": "a@example.invalid",
           "GIT_COMMITTER_NAME": author, "GIT_COMMITTER_EMAIL": "a@example.invalid",
           "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when}  # fmt: skip
    subprocess.run(["git", "-C", str(repo), *args], check=True, env=env, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    path = tmp_path / "repo"
    path.mkdir()
    git(path, "init", "-q", "-b", "main")
    (path / "src").mkdir()
    (path / "src" / "app.py").write_text("a\nb\nc\n", encoding="utf-8")
    git(path, "add", ".")
    git(path, "commit", "-q", "-m", "one")
    (path / "src" / "app.py").write_text("a\nB\nc\nd\n", encoding="utf-8")
    (path / "README.md").write_text("hi\n", encoding="utf-8")
    (path / "logo.bin").write_bytes(b"\x00\x01\x02")
    git(path, "add", ".")
    git(path, "commit", "-q", "-m", "two", author="Bảo", when="2026-11-20T10:00:00+00:00")
    return path


def test_authors_files_and_folders(repo, capsys):
    code, data, _ = run_util(gs, [str(repo)], {}, capsys)
    result = data["result"]
    assert code == 0 and result["commits"] == 2 and result["authors_total"] == 2
    assert {a["author"] for a in result["authors"]} == {"Ann", "Bảo"}
    app = next(f for f in result["files"] if f["path"] == "src/app.py")
    assert (app["added"], app["removed"], app["commits"]) == (5, 1, 2)
    assert {f["folder"] for f in result["folders"]} == {"src", "."}
    assert result["first"].startswith("2026-11-10") and result["last"].startswith("2026-11-20")


def test_date_range_and_path(repo, capsys):
    code, data, _ = run_util(gs, [str(repo), "--since", "2026-11-15", "--path", "src"], {}, capsys)
    assert code == 0 and data["result"]["commits"] == 1
    assert [a["author"] for a in data["result"]["authors"]] == ["Bảo"]


def test_no_commits_in_range(repo, capsys):
    code, data, _ = run_util(gs, [str(repo), "--until", "2020-01-01"], {}, capsys)
    assert code == 1 and data["error"]["code"] == "NO_COMMITS"


def test_not_a_repository(tmp_path, capsys):
    code, data, _ = run_util(gs, [str(tmp_path)], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"


def test_parse_handles_binary_and_separators():
    text = f"{gs.COMMIT_MARK}Ann\x1f2026-01-02T00:00:00Z\n\n-\t-\timg.png\n3\t1\ta/b.txt\n"
    stats = gs.parse_log(text)
    assert stats.total == 1 and stats.files["img.png"] == [0, 0, 1]
    assert stats.author_lines["Ann"] == 4


def test_git_missing(repo, capsys, monkeypatch):
    monkeypatch.setattr(gs.shutil, "which", lambda name: None)
    code, data, _ = run_util(gs, [str(repo)], {}, capsys)
    assert code == 1 and data["error"]["code"] == "NO_GIT"
