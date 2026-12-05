"""``storage.notebook``, ``storage.sync`` and ``storage.open``: no cross-talk, nothing in
the project folder, outputs stripped on save."""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

import debox
from debox.contracts import Status
from debox.modules.database import AdapterRegistry
from debox.storage import jupyter

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("UV_OFFLINE", "1")
    monkeypatch.setenv("DEBOX_LEAK_CHECK", "from-parent")
    return tmp_path / "Công Việc home"


@pytest.fixture
def run(home):
    def run(operation, **params):
        return debox.run(
            operation, params, settings={"home": str(home)}, adapters=AdapterRegistry([])
        )

    return run


@pytest.fixture
def project(run, home):
    out = run("storage.create", scope="p", kind="project")
    assert out.result.status is Status.SUCCESS, out.result.errors
    return home / "files" / "p"


def test_strip_outputs_hook():
    model = {
        "type": "notebook",
        "content": {
            "cells": [
                {"cell_type": "code", "outputs": [{"text": "secret rows"}], "execution_count": 3},
                {"cell_type": "markdown", "source": "keep"},
            ]
        },
    }
    jupyter.strip_outputs(model, path="x.ipynb", contents_manager=None)
    code, markdown = model["content"]["cells"]
    assert code["outputs"] == [] and code["execution_count"] is None
    assert markdown == {"cell_type": "markdown", "source": "keep"}
    jupyter.strip_outputs({"type": "file", "content": "text"})  # other files untouched


@needs_git
def test_kernel_spec_written_in_state_not_repo(run, home, project, monkeypatch):
    monkeypatch.setattr(jupyter, "check_kernel", lambda root, uv: ["uv", "run", "python"])
    out = run("storage.notebook", scope="p", start=False)
    assert out.result.status is Status.SUCCESS, out.result.errors
    base = home / "state" / "projects" / "p" / "jupyter"
    spec = json.loads((base / "kernels" / "project" / "kernel.json").read_text())
    assert spec["argv"][-4:] == ["-m", "ipykernel_launcher", "-f", "{connection_file}"]
    config = json.loads((base / "jupyter_server_config.json").read_text())
    assert config["ServerApp"]["terminals_enabled"] is False
    assert config["KernelSpecManager"]["allowed_kernelspecs"] == ["project"]
    assert config["FileContentsManager"]["pre_save_hook"] == "debox.storage.jupyter.strip_outputs"
    assert not list(project.rglob("kernel.json")) and out.report["pid"] is None


@needs_git
def test_notebook_command_line_and_clean_env(run, home, project, monkeypatch):
    pytest.importorskip("jupyterlab")
    monkeypatch.setattr(jupyter, "check_kernel", lambda root, uv: ["uv", "run", "python"])
    started = {}

    class FakePopen:
        pid = 4242

        def __init__(self, argv, **kwargs):
            started.update(argv=argv, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    out = run("storage.notebook", scope="p")
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert out.report["pid"] == 4242
    assert started["argv"][1:3] == ["-m", "jupyterlab"]
    assert started["argv"][3].startswith("--config=")
    assert started["cwd"] == project
    env = started["env"]
    assert not [k for k in env if k.startswith("DEBOX_")]
    assert env["JUPYTER_PATH"].endswith("jupyter") and env["PYTHONNOUSERSITE"] == "1"


@needs_git
def test_notebook_requires_runtime(run, home):
    run("storage.create", scope="bare", kind="project")
    (home / "files" / "bare" / "pyproject.toml").unlink()  # a project the user stripped
    assert run("storage.notebook", scope="bare").result.errors[0].code == "NO_RUNTIME"
    run("storage.create", scope="f")
    assert run("storage.notebook", scope="f").result.errors[0].code == "NOT_A_PROJECT"


@needs_git
@pytest.mark.skipif(shutil.which("uv") is None, reason="needs uv")
def test_sync_reports_python_and_lock(run, project):
    out = run("storage.sync", scope="p")
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert out.report["python"].count(".") == 2
    assert out.report["lock_current"] is True
    assert (project / "uv.lock").exists() and (project / ".venv").is_dir()


def test_open_missing_editor(run):
    run("storage.create", scope="f")
    out = run("storage.open", scope="f", editor="no-such-editor-xyz")
    assert out.result.errors[0].code == "EDITOR_MISSING"


def test_open_launches_editor_with_clean_env(run, home, monkeypatch):
    run("storage.create", scope="f")
    started = {}

    class FakePopen:
        pid = 7

        def __init__(self, argv, **kwargs):
            started.update(argv=argv, **kwargs)

    monkeypatch.setattr(shutil, "which", lambda name: f"/bin/{name}")
    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    out = run("storage.open", scope="f", editor="code")
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert started["argv"] == ["/bin/code", str(home / "files" / "f")]
    assert not [k for k in started["env"] if k.startswith("DEBOX_")]
