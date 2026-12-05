"""Project scopes: layout from ProjectConfig, git, nesting, show, search skips, delete guard."""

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


def test_create_project_full_layout(run, home):
    import tomllib

    report = ok(
        run(
            "storage.create",
            scope="jobs/fx.rates",
            kind="project",
            purpose="Monthly FX load",
            python="3.12",
            dependencies=["httpx>=0.27"],
            tasks={"run": "python -m fx_rates"},
            env={"FX_BASE": "EUR"},
            secrets={"API": "fx-api"},
        )
    )
    root = home / "files" / "jobs" / "fx.rates"
    assert sorted(report["files"]) == [
        ".gitignore", ".python-version", "README.md", "pyproject.toml", "src/fx_rates/__init__.py"
    ]  # fmt: skip
    assert all((root / d).is_dir() for d in ("inputs", "outputs", "notebooks"))
    meta = tomllib.loads((root / "pyproject.toml").read_text("utf-8"))
    assert meta["project"]["name"] == "fx-rates"
    assert meta["project"]["description"] == "Monthly FX load"
    assert meta["project"]["requires-python"] == ">=3.12"
    assert meta["project"]["dependencies"] == ["httpx>=0.27"]
    assert meta["tool"]["debox"] == {
        "tasks": {"run": "python -m fx_rates"},
        "env": {"FX_BASE": "EUR"},
        "secrets": {"API": "fx-api"},
    }
    assert (root / ".git").is_dir() and report["kind"] == "project"
    shown = ok(run("storage.show", scope="jobs/fx.rates"))
    assert shown["git"]["dirty"] == 0 and shown["git"]["commit"]
    assert shown["settings"] == {"tasks": ["run"], "env": ["FX_BASE"], "secrets": {"API": "fx-api"}}
    ok(run("storage.delete", scope="jobs/fx.rates"))  # nothing unsaved in a fresh project


def test_bad_project_config_refused(run, home):
    for bad in ({"python": "py3"}, {"tasks": {"a b": "x"}}, {"env": {"1X": "y"}},
                {"dependencies": ["", "x"]}):  # fmt: skip
        assert code(run("storage.create", scope="p", kind="project", **bad)) == "INVALID_PARAMS"
    assert not (home / "files" / "p" / "pyproject.toml").exists()


def test_existing_files_kept_and_purpose_from_pyproject(run, home):
    root = home / "files" / "p"
    root.mkdir(parents=True)
    (root / "pyproject.toml").write_text(
        '[project]\nname = "p"\ndescription = "Reconcile ledgers"\n'
    )
    out = run("storage.create", scope="p", kind="project")
    report = ok(out)
    assert report["purpose"] == "Reconcile ledgers" and report["kept"] == ["pyproject.toml"]
    assert out.result.warnings[0].code == "FILES_KEPT"
    assert "Reconcile" in (root / "pyproject.toml").read_text()


def test_purpose_from_readme(run, home):
    root = home / "files" / "p"
    root.mkdir(parents=True)
    (root / "README.md").write_text("# P\n\nLoads the FX rates.\n")
    assert ok(run("storage.create", scope="p", kind="project"))["purpose"] == "Loads the FX rates."


def test_child_scope_under_project_refused(run):
    ok(run("storage.create", scope="p", kind="project"))
    assert code(run("storage.create", scope="p/inner")) == "INSIDE_PROJECT"
    ok(run("storage.mkdir", scope="p", path="inner"))  # plain folders are fine


def test_mark_needs_status_or_kind(run):
    ok(run("storage.create", scope="a"))
    assert code(run("storage.mark", scope="a")) == "MISSING_PARAMS"
    assert ok(run("storage.mark", scope="a", status="done"))["status"] == "done"


def test_show_project_git_runtime_disk(run, home):
    ok(run("storage.create", scope="p", kind="project"))
    root = home / "files" / "p"
    (root / "outputs" / "big.csv").write_text("x" * 100)
    (root / ".venv" / "lib").mkdir(parents=True)
    (root / ".venv" / "lib" / "m.py").write_text("y" * 50)
    git(root, "add", "-A")
    git(root, "commit", "-q", "--allow-empty", "-m", "init")  # data and .venv are ignored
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
    state.mkdir(parents=True, exist_ok=True)  # debox keeps its own records there too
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
    state.mkdir(parents=True, exist_ok=True)  # debox keeps its own records there too
    (state / "runs.jsonl").write_text("{}\n")
    trash_id = ok(run("storage.delete", scope="p"))["trash_id"]
    state.mkdir(parents=True)
    assert code(run("storage.restore", trash_id=trash_id)) == "FILE_EXISTS"


def test_purpose_with_backslash_is_valid_toml(run, home):
    import tomllib

    purpose = 'Reports from C:\\exports "daily"\nsecond line'
    ok(run("storage.create", scope="p", kind="project", purpose=purpose))
    meta = tomllib.loads((home / "files" / "p" / "pyproject.toml").read_text())
    assert meta["project"]["description"] == 'Reports from C:\\exports "daily" second line'


def test_git_never_runs_repo_fsmonitor(run, home):
    ok(run("storage.create", scope="p", kind="project"))
    root = home / "files" / "p"
    marker = root.parent / "fsmonitor-ran"
    git(root, "config", "core.fsmonitor", f"touch '{marker}'")
    ok(run("storage.show", scope="p"))
    assert not marker.exists()


def test_cli_create_shortcuts(home, monkeypatch, capsys):
    import tomllib

    from debox.cli import main

    monkeypatch.setenv("DEBOX_HOME", str(home))
    assert main(["storage", "create", "lake", "work/sales", "--alias", "sales"]) == 0
    flags = ["--dep", "httpx", "--task", "run=python -m fx", "--env", "FX_BASE=EUR"]
    assert main(["storage", "create", "project", "jobs/fx", *flags, "--secret", "API=fx-api"]) == 0
    assert main(["storage", "create", "plain"]) == 0
    meta = tomllib.loads((home / "files" / "jobs" / "fx" / "pyproject.toml").read_text("utf-8"))
    assert meta["tool"]["debox"]["tasks"] == {"run": "python -m fx"}
    assert meta["project"]["dependencies"] == ["httpx"]
    from debox.storage.scope import Scope

    assert [Scope(home, n).kind for n in ("work/sales", "jobs/fx", "plain")] == [
        "lake", "project", "folder"
    ]  # fmt: skip
    capsys.readouterr()
    with pytest.raises(SystemExit):
        main(["storage", "create", "project", "x", "--env", "NOEQUALS"])


def test_storage_facade_creates_with_configs(home):
    from debox import LakeConfig, OperationError, ProjectConfig, Storage

    with Storage(settings={"home": str(home)}) as st:
        lake = st.create_lake("work/sales", LakeConfig(alias="sales", classification="restricted"))
        assert lake["alias"] == "sales" and lake["classification"] == "restricted"
        proj = st.create_project("jobs/fx", ProjectConfig(dependencies=("httpx",), env={"A": "1"}))
        assert "pyproject.toml" in proj["files"]
        assert st.show("jobs/fx")["settings"]["env"] == ["A"]
        assert {r["scope"] for r in st.list()} >= {"work/sales", "jobs/fx"}
        with pytest.raises(OperationError, match="SCOPE_EXISTS"):
            st.create("jobs/fx")
    with pytest.raises(Exception, match="python"):
        ProjectConfig(python="three")


def test_delete_guard_not_fooled_by_amended_scaffold_commit(run, home):
    ok(run("storage.create", scope="p", kind="project"))
    root = home / "files" / "p"
    (root / "work.py").write_text("print(1)\n")
    git(root, "add", "work.py")
    git(root, "commit", "-q", "--amend", "--no-edit")  # same message, real work in it
    assert code(run("storage.delete", scope="p")) == "PROJECT_UNSAVED_WORK"


def test_first_commit_only_when_debox_made_the_repo(run, home):
    root = home / "files" / "p"
    root.mkdir(parents=True)
    git(root, "init", "-q")
    (root / "secret.txt").write_text("staged by the user\n")
    git(root, "add", "secret.txt")
    ok(run("storage.create", scope="p", kind="project"))
    log = subprocess.run(["git", "-C", str(root), "log", "--oneline"], capture_output=True)
    assert log.returncode != 0 or log.stdout == b""  # no commit made for the user's repo
    assert code(run("storage.delete", scope="p")) == "PROJECT_UNSAVED_WORK"


def test_project_values_always_give_valid_toml(run, home):
    import tomllib

    ok(run("storage.create", scope="p", kind="project", env={"A": "x\x7fy\x01z"}))
    meta = tomllib.loads((home / "files" / "p" / "pyproject.toml").read_text("utf-8"))
    assert meta["tool"]["debox"]["env"]["A"] == "x\x7fy\x01z"
    assert code(run("storage.create", scope="q", kind="project", purpose="a\ud800")) == (
        "INVALID_PARAMS"
    )


def test_reserved_env_and_overlapping_prefixes_refused(run):
    for bad in (
        {"env": {"PATH": "/x"}},
        {"env": {"DEBOX_HOME": "/x"}},
        {"secrets": {"DEBOX_SECRET_A": "p"}},
        {"secrets": {"DB": "a", "DB_X": "b"}},
        {"env": {"API_HOST": "x"}, "secrets": {"API": "a"}},
    ):
        assert code(run("storage.create", scope="p", kind="project", **bad)) == "INVALID_PARAMS"


def test_project_name_is_a_valid_package_name(run, home):
    import tomllib

    ok(run("storage.create", scope="p4-", kind="project"))
    meta = tomllib.loads((home / "files" / "p4-" / "pyproject.toml").read_text("utf-8"))
    assert meta["project"]["name"] == "p4"


def test_cli_create_kind_needs_a_scope(home, monkeypatch):
    from debox.cli import main

    monkeypatch.setenv("DEBOX_HOME", str(home))
    for kind in ("project", "lake"):
        with pytest.raises(SystemExit):
            main(["storage", "create", kind])
    assert not (home / "files" / "project").exists()


@pytest.mark.parametrize("how", ["detached", "tag", "worktree"])
def test_delete_guard_sees_work_outside_branches(run, home, tmp_path, how):
    ok(run("storage.create", scope="p", kind="project"))
    root = home / "files" / "p"
    work = root
    if how == "worktree":
        work = tmp_path / "wt"
        git(root, "worktree", "add", "-q", "--detach", str(work))
    elif how == "detached":
        git(root, "checkout", "-q", "--detach")
    (work / "work.py").write_text("print(1)\n")
    git(work, "add", "work.py")
    git(work, "commit", "-qm", "work")
    if how == "tag":
        git(root, "tag", "keep")
        git(root, "reset", "-q", "--hard", "HEAD~1")
    assert code(run("storage.delete", scope="p")) == "PROJECT_UNSAVED_WORK"


def test_names_with_a_trailing_newline_refused(run):
    for bad in ({"python": "3.12\n"}, {"env": {"A\n": "x"}}, {"tasks": {"t\n": "echo"}}):
        assert code(run("storage.create", scope="p", kind="project", **bad)) == "INVALID_PARAMS"


def test_secret_prefixes_cannot_make_reserved_names(run):
    for prefix in ("DEBOX", "UV", "uv", "LC"):
        out = run("storage.create", scope="p", kind="project", secrets={prefix: "x"})
        assert code(out) == "INVALID_PARAMS", prefix
    out = run(
        "storage.create", scope="p", kind="project", env={"aws_KEY": "1"}, secrets={"AWS": "x"}
    )
    assert code(out) == "INVALID_PARAMS"


def test_failed_project_create_leaves_no_state(run, home, monkeypatch):
    from debox.storage import project

    monkeypatch.setattr(project.shutil, "which", lambda name: None)  # no git
    assert code(run("storage.create", scope="p", kind="project")) == "GIT_MISSING"
    assert not (home / "state" / "projects" / "p").exists()
