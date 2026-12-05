"""``storage.run``: launch in a project's runtime, record file changes, never leak secrets."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from debox.contracts import Status
from debox.handlers import build_dispatcher
from debox.modules.database import AdapterRegistry
from debox.runs.store import pid_alive, redact_argv
from debox.storage import project as projects
from debox.storage.scope import Scope

needs_uv = pytest.mark.skipif(
    shutil.which("uv") is None or shutil.which("git") is None, reason="needs uv and git"
)
SECRET = "s3cret-Value-42"


class FakeProfiles:
    def resolve(self, settings, ref, *, operation, run_id):
        return SimpleNamespace(
            name=ref, platform="postgres", params={"host": "db.local", "port": 5432},
            secret_ref="keyring:x",
        )  # fmt: skip

    def secret(self, ref):
        return SECRET


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("UV_OFFLINE", "1")
    monkeypatch.setenv("DEBOX_LEAK_CHECK", "from-parent")
    return tmp_path / "Công Việc home"


@pytest.fixture
def run(home):
    def run(operation, **params):
        with build_dispatcher(
            {"home": str(home)}, adapters=AdapterRegistry([]), profiles=FakeProfiles()
        ) as dispatcher:
            return dispatcher.dispatch(operation, params)

    return run


@pytest.fixture
def project(run, home):
    def make(name="p", tasks=""):
        out = run("storage.create", scope=name, kind="project")
        assert out.result.status is Status.SUCCESS, out.result.errors
        root = home / "files" / name
        (root / "pyproject.toml").write_text(
            f'[project]\nname = "p"\nversion = "0"\nrequires-python = ">=3.8"\n'
            f"dependencies = []\n{tasks}",
            encoding="utf-8",
        )
        return root

    return make


def py(code):
    return ["python", "-c", code]


@needs_uv
def test_run_records_created_files(run, project, home):
    root = project()
    out = run("storage.run", scope="p", command=py("open('out.csv','w').write('a,b')"))
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert out.report["created"] == ["out.csv", "uv.lock"]  # uv locks on first run
    assert out.report["exit_code"] == 0 and out.report["totals"]["created"] == 2
    runs = run("storage.runs", scope="p").report["runs"]
    assert runs[0]["run_id"] == out.result.run_id and runs[0]["files"] >= 1
    shown = run("storage.show", scope="p", files=True).report
    assert shown["produced_by"]["out.csv"] == out.result.run_id
    assert shown["last_run"]["run_id"] == out.result.run_id
    assert (root / "out.csv").exists() and not (root / ".debox").exists()


@needs_uv
def test_run_nonzero_exit_fails_with_record(run, project):
    project()
    out = run("storage.run", scope="p", command=py("import sys; sys.exit(3)"))
    assert out.result.status is Status.FAILED
    assert out.result.errors[0].code == "RUN_EXIT_NONZERO"
    assert out.report["exit_code"] == 3
    assert run("storage.runs", scope="p").report["runs"][0]["status"] == "failed"


@needs_uv
def test_run_env_has_no_debox_vars(run, project, home):
    root = project()
    code = "import os,sys,json; json.dump([dict(os.environ), sys.prefix], open('env.json','w'))"
    assert run("storage.run", scope="p", command=py(code)).result.status is Status.SUCCESS
    env, prefix = json.loads((root / "env.json").read_text())
    assert not [k for k in env if k.startswith("DEBOX_")]
    assert "VIRTUAL_ENV" not in env or env["VIRTUAL_ENV"].startswith(str(root))
    assert os.path.realpath(prefix) != os.path.realpath(sys.prefix)  # not debox's env


@needs_uv
def test_task_from_pyproject(run, project, home):
    root = project(tasks="[tool.debox.tasks]\nhello = \"python -c \\\"open('t.txt','w')\\\"\"\n")
    out = run("storage.run", scope="p", task="hello")
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert (root / "t.txt").exists() and out.report["task"] == "hello"
    assert run("storage.run", scope="p", task="nope").result.errors[0].code == "TASK_NOT_FOUND"


def test_redact_argv():
    assert redact_argv(
        ["tool", "--password", "pw", "password=pw2", "--secret-key=k", "--user", "bob",
         "postgres://bob:pw3@host/db"]
    ) == ["tool", "--password", "***", "password=***", "--secret-key=***", "--user", "bob",
          "postgres://host/db"]  # fmt: skip


@needs_uv
def test_secret_values_not_in_report_or_history(run, project, home):
    project()
    code = (
        "import os; print(os.environ['DEBOX_PROD_DB_PASSWORD'], os.environ['DEBOX_PROD_DB_HOST'])"
    )
    out = run(
        "storage.run", scope="p", secrets=["prod-db"], command=[*py(code), "--password", SECRET]
    )
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert SECRET in (home / "logs" / "runs" / f"{out.result.run_id}.log").read_text()
    assert SECRET not in json.dumps(dict(out.report), default=str) + out.result.to_json()
    leaks = [
        p for p in home.rglob("*")
        if p.is_file() and "logs/runs" not in p.as_posix() and SECRET.encode() in p.read_bytes()
    ]  # fmt: skip
    assert leaks == []
    assert out.report["secrets"] == ["prod-db"]


def test_stale_lock_is_taken_over(home):
    scope = Scope(home, "p")
    lock = projects.state_dir(scope) / "run.lock"
    lock.parent.mkdir(parents=True)
    dead = subprocess.Popen([sys.executable, "-c", "pass"])
    dead.wait()
    lock.write_text(str(dead.pid))
    with projects.run_lock(scope):
        assert lock.read_text() == str(os.getpid())
    assert not lock.exists()


def test_busy_project_refused(home):
    scope = Scope(home, "p")
    lock = projects.state_dir(scope) / "run.lock"
    lock.parent.mkdir(parents=True)
    alive = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        lock.write_text(str(alive.pid))
        with pytest.raises(Exception) as exc, projects.run_lock(scope):
            pass
        assert exc.value.code == "PROJECT_BUSY"
    finally:
        alive.kill()
        alive.wait()


@needs_uv
def test_run_timeout_kills_tree(run, project, home):
    root = project()
    code = (
        "import subprocess,sys,time; "
        "c=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']); "
        "open('child.pid','w').write(str(c.pid)); time.sleep(60)"
    )
    out = run("storage.run", scope="p", timeout=3, command=py(code))
    assert out.result.status is Status.FAILED
    assert out.result.errors[0].code == "CANCELLED"
    child = int((root / "child.pid").read_text())
    for _ in range(20):
        if not pid_alive(child):
            break
        time.sleep(0.25)
    assert not pid_alive(child)


@needs_uv
def test_run_in_path_with_spaces_and_unicode(run, project, home):
    root = project()  # home is "Công Việc home": non-ASCII and a space
    (root / "sub dir").mkdir()
    out = run("storage.run", scope="p", subdir="sub dir", command=py("open('é.txt','w')"))
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert (root / "sub dir" / "é.txt").exists()
    assert "sub dir/é.txt" in out.report["created"]


@needs_uv
def test_status_unknown_origin_and_changed(run, project, home):
    root = project()
    assert run("storage.run", scope="p", command=py("open('made.csv','w')")).result.status is (
        Status.SUCCESS
    )
    (root / "dropped.xlsx").write_text("x")
    (root / "made.csv").write_text("edited by hand")
    report = run("storage.status", scope="p").report
    assert "dropped.xlsx" in report["unknown_origin"]
    assert "made.csv" not in report["unknown_origin"]
    assert report["changed_since_last_run"]["created"] == ["dropped.xlsx"]
    assert report["changed_since_last_run"]["changed"] == ["made.csv"]


def test_run_needs_project_and_runtime(run, home):
    run("storage.create", scope="f")
    assert run("storage.run", scope="f", command=["x"]).result.errors[0].code == "NOT_A_PROJECT"
    run("storage.create", scope="p", kind="project")
    if shutil.which("git"):
        assert run("storage.run", scope="p", command=["x"]).result.errors[0].code == "NO_RUNTIME"


def test_cli_keeps_options_before_the_command():
    from debox.cli import build_parser

    args = build_parser().parse_args(
        ["storage", "run", "p", "--timeout", "5", "--secrets", "a", "--", "python", "-c", "x"]
    )
    assert args.build(args) == (
        "storage.run",
        {"scope": "p", "timeout": 5, "secrets": ["a"], "command": ["python", "-c", "x"]},
    )
