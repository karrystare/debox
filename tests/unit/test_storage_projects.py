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
