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
from debox.runs.store import hashed_paths, pid_alive, redact_argv, sanitize
from debox.runtime import HandlerError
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


def test_redact_argv_more_spellings_and_odd_passwords():
    assert redact_argv(
        ["-p", "hunter2", "--token", "abc", "--api-key=xyz", "--auth", "t",
         "postgres://u:p@ss@host/db", "mysql://u:pa/ss@h/x", "https://host/path"]
    ) == ["-p", "***", "--token", "***", "--api-key=***", "--auth", "***",
          "postgres://host/db", "mysql://h/x", "https://host/path"]  # fmt: skip


def test_masked_command_must_be_supplied_again_to_retry():
    stored = sanitize("storage.run", {"scope": "p", "command": ["x", "--password", "pw"]})
    assert stored["command"].startswith("sha256:")
    assert hashed_paths(stored) == [("command",)]
    plain = sanitize("storage.run", {"scope": "p", "command": ["python", "a.py"]})
    assert plain["command"] == ["python", "a.py"] and hashed_paths(plain) == []


@needs_uv
def test_run_flags_ignored_outputs(run, project, home):
    root = project()
    (root / ".gitignore").write_text("outputs/\n")
    code = (
        "import os; os.makedirs('outputs', exist_ok=True); open('outputs/r.parquet','w'); "
        "open('k.py','w')"
    )
    out = run("storage.run", scope="p", command=py(code))
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert out.report["ignored"] == ["outputs/r.parquet"]


def test_secret_name_collision_refused(run, home):
    run("storage.create", scope="p", kind="project")
    (home / "files" / "p" / "pyproject.toml").write_text('[project]\nname = "p"\n')
    out = run("storage.run", scope="p", secrets=["a-b", "a_b"], command=["x"])
    if shutil.which("uv"):
        assert out.result.errors[0].code == "INVALID_PARAMS"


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
        "import os; e = os.environ; "
        "print(e['DEBOX_SECRET_PROD_DB_PASSWORD'], e['DEBOX_SECRET_PROD_DB_HOST'])"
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
    """A lock file left by a dead process holds no OS lock: the next run just takes it."""
    scope = Scope(home, "p")
    lock = projects.state_dir(scope) / "run.lock"
    lock.parent.mkdir(parents=True)
    dead = subprocess.Popen([sys.executable, "-c", "pass"])
    dead.wait()
    lock.write_text(str(dead.pid))
    with projects.run_lock(scope):
        assert lock.read_text() == str(os.getpid())
    assert not projects.busy(scope)


def test_busy_project_refused(home):
    scope = Scope(home, "p")
    with projects.run_lock(scope):
        assert projects.busy(scope)
        with pytest.raises(HandlerError) as exc, projects.run_lock(scope):
            pass
        assert exc.value.code == "PROJECT_BUSY" and str(os.getpid()) in exc.value.message
    assert not projects.busy(scope)


def test_empty_lock_file_is_not_a_holder(home):
    scope = Scope(home, "p")
    lock = projects.state_dir(scope) / "run.lock"
    lock.parent.mkdir(parents=True)
    lock.write_text("")
    with projects.run_lock(scope):
        assert projects.busy(scope)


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
        (home / "files" / "p" / "pyproject.toml").unlink()  # a project the user stripped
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


def test_task_split_keeps_windows_paths(monkeypatch):
    monkeypatch.setattr(projects.os, "name", "nt")
    assert projects._split("python scripts\\build.py -c \"a b\" 'x'") == [
        "python", r"scripts\build.py", "-c", "a b", "x",
    ]  # fmt: skip


@needs_uv
def test_run_uses_project_env_and_named_secrets(run, project, home):
    project(tasks='\n[tool.debox.env]\nFX_BASE = "EUR"\n\n[tool.debox.secrets]\nAPI = "fx-api"\n')
    ok_approve = run("storage.approve_secrets", scope="p")  # written by hand: approve first
    assert ok_approve.result.status is Status.SUCCESS, ok_approve.result.errors
    code = (
        "import os; e = os.environ; "
        "assert e['FX_BASE'] == 'EUR'; assert e['API_HOST'] == 'db.local'; "
        f"assert e['API_PASSWORD'] == {SECRET[:4]!r} + {SECRET[4:]!r}; "
        "assert 'DEBOX_LEAK_CHECK' not in e"
    )
    out = run("storage.run", scope="p", command=py(code))
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert out.report["secrets"] == ["fx-api"]
    assert SECRET not in json.dumps(dict(out.report), default=str) + out.result.to_json()


def test_run_refuses_bad_project_settings(run, project):
    project(tasks="\n[tool.debox.env]\nFX_BASE = 3\n")
    out = run("storage.run", scope="p", command=["x"])
    if shutil.which("uv"):
        assert out.result.errors[0].code == "BAD_PROJECT"


def test_project_secrets_need_approval(run, home):
    """pyproject.toml is project code: it may not name new vault profiles on its own."""
    ok_create = run("storage.create", scope="p", kind="project", secrets={"API": "fx-api"})
    assert ok_create.result.status is Status.SUCCESS, ok_create.result.errors
    pyproject = home / "files" / "p" / "pyproject.toml"
    pyproject.write_text(
        pyproject.read_text("utf-8").replace('API = "fx-api"', 'API = "fx-api"\nX = "prod-db"'),
        encoding="utf-8",
    )
    out = run("storage.run", scope="p", command=["x"])
    if shutil.which("uv") and shutil.which("git"):
        assert out.result.errors[0].code == "SECRET_NOT_APPROVED"
        assert "prod-db" in out.result.errors[0].message
    approved = run("storage.approve_secrets", scope="p")
    assert approved.result.status is Status.SUCCESS, approved.result.errors
    assert approved.report["secrets"] == {"API": "fx-api", "X": "prod-db"}
    assert approved.report["previous"] == {"API": "fx-api"}


def test_unparsable_pyproject_is_an_error_not_silence(run, project, home):
    root = project()
    (root / "pyproject.toml").write_text('[project]\nname = "p"\n[tool.debox.env]\nA = "\x7f"\n')
    out = run("storage.run", scope="p", command=["x"])
    if shutil.which("uv"):
        assert out.result.errors[0].code == "BAD_PROJECT"
