"""Project scopes: kind, git, template, nesting, show, search skips and the delete guard."""

from __future__ import annotations

import shutil
import subprocess

import pytest

import debox
from debox.contracts import Status
from debox.modules.database import AdapterRegistry

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


@pytest.fixture
def home(tmp_path):
    return tmp_path / "Công Việc home"


@pytest.fixture
def run(home):
    def run(operation, **params):
        return debox.run(
            operation, params, settings={"home": str(home)}, adapters=AdapterRegistry([])
        )

    return run


def ok(out):
    assert out.result.status is Status.SUCCESS, out.result.errors
    return out.report


def code(out):
    assert out.result.status is Status.FAILED
    return out.result.errors[0].code


def git(root, *args):
    subprocess.run(
        ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t", *args],
        check=True,
        capture_output=True,
    )


def test_create_project_inits_git_and_template(run, home):
    report = ok(
        run(
            "storage.create",
            scope="etl",
            kind="project",
            template="python",
            purpose="Monthly bank load",
        )
    )
    root = home / "files" / "etl"
    assert (root / ".git").is_dir()
    assert sorted(report["template_files"]) == [".gitignore", "README.md", "pyproject.toml"]
    assert 'description = "Monthly bank load"' in (root / "pyproject.toml").read_text()
    assert report["kind"] == "project"


def test_template_needs_project(run):
    assert code(run("storage.create", scope="x", template="python")) == "INVALID_PARAMS"


def test_purpose_from_pyproject_description(run, home):
    ok(run("storage.create", scope="p"))
    (home / "files" / "p" / "pyproject.toml").write_text(
        '[project]\nname = "p"\ndescription = "Reconcile ledgers"\n'
    )
    assert ok(run("storage.mark", scope="p", kind="project"))["purpose"] == "Reconcile ledgers"


def test_purpose_from_readme(run, home):
    ok(run("storage.create", scope="p"))
    (home / "files" / "p" / "README.md").write_text("# P\n\nLoads the FX rates.\n")
    assert ok(run("storage.mark", scope="p", kind="project"))["purpose"] == "Loads the FX rates."


def test_child_scope_under_project_refused(run):
    ok(run("storage.create", scope="p", kind="project"))
    assert code(run("storage.create", scope="p/inner")) == "INSIDE_PROJECT"
    ok(run("storage.mkdir", scope="p", path="inner"))  # plain folders are fine


def test_mark_project_with_children_refused(run):
    ok(run("storage.create", scope="a/b"))
    assert code(run("storage.mark", scope="a", kind="project")) == "PROJECT_NESTING"


def test_mark_needs_status_or_kind(run):
    ok(run("storage.create", scope="a"))
    assert code(run("storage.mark", scope="a")) == "MISSING_PARAMS"
    assert ok(run("storage.mark", scope="a", status="done"))["status"] == "done"


def test_show_project_git_runtime_disk(run, home):
    ok(run("storage.create", scope="p", kind="project", template="python"))
    root = home / "files" / "p"
    (root / "outputs").mkdir()
    (root / "outputs" / "big.csv").write_text("x" * 100)
    (root / ".venv" / "lib").mkdir(parents=True)
    (root / ".venv" / "lib" / "m.py").write_text("y" * 50)
    git(root, "add", "-A")
    git(root, "commit", "-qm", "init")
    git(root, "remote", "add", "origin", "https://user:tok@example.com/r.git")
    report = ok(run("storage.show", scope="p"))
    assert report["runtime"] == "uv"
    assert report["git"]["remote"] == "https://example.com/r.git"  # no credentials
    assert report["git"]["dirty"] == 0 and report["git"]["commit"]
    assert report["disk"]["env"] == 50 and report["disk"]["data"] == 100
    assert report["disk"]["code"] > 0


def test_search_skips_venv(run, home):
    ok(run("storage.create", scope="p", kind="project"))
    root = home / "files" / "p"
    (root / ".venv").mkdir()
    (root / ".venv" / "hit.txt").write_text("a")
    (root / "hit.txt").write_text("a")
    files = ok(run("storage.search", scope="p", name="hit.txt"))["files"]
    assert [f["path"] for f in files] == ["hit.txt"]


def test_delete_dirty_project_needs_force(run, home):
    ok(run("storage.create", scope="p", kind="project"))
    (home / "files" / "p" / "work.py").write_text("print(1)\n")
    out = run("storage.delete", scope="p")
    assert code(out) == "PROJECT_UNSAVED_WORK"
    assert "dirty: 1" in out.result.errors[0].message
    ok(run("storage.delete", scope="p", force=True))


def test_delete_empty_project_without_force(run):
    ok(run("storage.create", scope="p", kind="project"))
    ok(run("storage.delete", scope="p"))


def test_delete_restore_keeps_project_state(run, home):
    ok(run("storage.create", scope="p", kind="project"))
    state = home / "state" / "projects" / "p"
    state.mkdir(parents=True)
    (state / "runs.jsonl").write_text('{"run_id": "r1"}\n')
    trash_id = ok(run("storage.delete", scope="p"))["trash_id"]
    assert not state.exists()
    ok(run("storage.restore", trash_id=trash_id))
    assert (state / "runs.jsonl").read_text() == '{"run_id": "r1"}\n'
    assert ok(run("storage.show", scope="p"))["kind"] == "project"


def test_delete_guard_sees_unpushed_branch_without_upstream(run, home, tmp_path):
    ok(run("storage.create", scope="p", kind="project"))
    root = home / "files" / "p"
    bare = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", str(bare)], check=True)
    (root / "a.py").write_text("1\n")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "one")
    git(root, "remote", "add", "origin", str(bare))
    git(root, "push", "-q", "origin", "HEAD")
    git(root, "checkout", "-qb", "feature")
    (root / "b.py").write_text("2\n")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "two")
    out = run("storage.delete", scope="p")
    assert code(out) == "PROJECT_UNSAVED_WORK" and "unpushed: 1" in out.result.errors[0].message


def test_delete_guard_fails_closed_without_git(run, home, monkeypatch):
    ok(run("storage.create", scope="p", kind="project"))
    (home / "files" / "p" / "a.py").write_text("1\n")
    from debox.storage import project

    monkeypatch.setattr(project.shutil, "which", lambda name: None)
    out = run("storage.delete", scope="p")
    assert code(out) == "PROJECT_UNSAVED_WORK" and "git_unknown" in out.result.errors[0].message


def test_delete_guard_covers_child_projects(run, home):
    ok(run("storage.create", scope="work/p", kind="project"))
    (home / "files" / "work" / "p" / "a.py").write_text("1\n")
    assert code(run("storage.delete", scope="work")) == "PROJECT_UNSAVED_WORK"


def test_delete_refused_while_running(run, home):
    from debox.storage import project
    from debox.storage.scope import Scope

    ok(run("storage.create", scope="p", kind="project"))
    with project.run_lock(Scope(home, "p")):
        assert code(run("storage.delete", scope="p", force=True)) == "PROJECT_BUSY"


def test_restore_refuses_when_state_exists_again(run, home):
    ok(run("storage.create", scope="p", kind="project"))
    state = home / "state" / "projects" / "p"
    state.mkdir(parents=True)
    (state / "runs.jsonl").write_text("{}\n")
    trash_id = ok(run("storage.delete", scope="p"))["trash_id"]
    state.mkdir(parents=True)
    assert code(run("storage.restore", trash_id=trash_id)) == "FILE_EXISTS"


def test_template_purpose_with_backslash_is_valid_toml(run, home):
    import tomllib

    purpose = 'Reports from C:\\exports "daily"\nsecond line'
    ok(run("storage.create", scope="p", kind="project", template="python", purpose=purpose))
    meta = tomllib.loads((home / "files" / "p" / "pyproject.toml").read_text())
    assert meta["project"]["description"] == 'Reports from C:\\exports "daily" second line'


def test_git_never_runs_repo_fsmonitor(run, home):
    ok(run("storage.create", scope="p", kind="project"))
    root = home / "files" / "p"
    marker = root.parent / "fsmonitor-ran"
    git(root, "config", "core.fsmonitor", f"touch '{marker}'")
    ok(run("storage.show", scope="p"))
    assert not marker.exists()
