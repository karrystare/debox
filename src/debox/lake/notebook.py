"""``notebook.open``: JupyterLab on the built-in ``workspace`` scope, in debox's own environment.

The notebook starts blank; ``from debox import Datasets`` is up to the user. Outputs are
stripped on save when the workspace scope is classified ``internal`` or above (owner's
threshold, 2026-12-06); execution counts are always cleared.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, ClassVar

from debox.contracts import ErrorCategory
from debox.runtime import Handler, HandlerError, Outcome, Request
from debox.state import paths
from debox.storage import scope as scopes

STRIP_FROM = "internal"
LEVELS = ("public", "internal", "confidential", "restricted")
CONFIG_DIR = "state/notebook"
STOP_GRACE = 30  # seconds: kernels and the server shut down on Ctrl-C


def strip_if_classified(model: dict[str, Any], **_: Any) -> None:
    """JupyterLab pre-save hook: clear execution counts; drop outputs from ``internal`` up."""
    if model.get("type") != "notebook" or not isinstance(model.get("content"), dict):
        return
    level = _workspace_level()
    strip = level is None or LEVELS.index(level) >= LEVELS.index(STRIP_FROM)
    for cell in model["content"].get("cells", []):
        if cell.get("cell_type") == "code":
            cell["execution_count"] = None
            if strip:
                cell["outputs"] = []


def _workspace_level() -> str | None:
    home = os.environ.get("DEBOX_HOME")
    if not home:
        return None  # unknown: strip, the safe side
    level = scopes.Scope(Path(home), "workspace").classification()
    return level if level in LEVELS else None


class OpenHandler(Handler):
    """Write the JupyterLab config and start it (detached, or in the foreground with wait)."""

    name = "notebook.open"
    safety_tier = "S0"
    accepts: ClassVar[frozenset[str]] = frozenset({"start", "wait"})

    def on_handle(self, request: Request) -> Outcome:
        params = request.params
        unknown = set(params) - self.accepts
        if unknown:
            raise _invalid("UNKNOWN_PARAMS", f"notebook.open does not accept: {sorted(unknown)}")
        for key in params:
            if not isinstance(params[key], bool):
                raise _invalid("INVALID_PARAMS", f"{key} must be true or false")
        home = paths.home(self.context.settings)
        workspace = scopes.system_scope(home, "workspace")
        config = home / CONFIG_DIR / "jupyter_server_config.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(
            json.dumps(
                {
                    "ServerApp": {"root_dir": str(workspace.root), "answer_yes": True},
                    "FileContentsManager": {
                        "pre_save_hook": "debox.lake.notebook.strip_if_classified"
                    },
                },
                indent=1,
            ),
            encoding="utf-8",
        )
        report: dict[str, Any] = {"root": str(workspace.root), "config": str(config)}
        if not params.get("start", True):
            return Outcome(report=report)
        if importlib.util.find_spec("jupyterlab") is None:
            raise HandlerError(
                ErrorCategory.UNSUPPORTED,
                "JUPYTER_MISSING",
                "JupyterLab is not installed: uv sync --extra notebook.",
            )
        argv = [sys.executable, "-m", "jupyterlab", f"--config={config}"]
        env = {**os.environ, "DEBOX_HOME": str(home)}  # the save hook reads the workspace
        if params.get("wait"):  # run.sh / run.bat: the server lives in this window
            # Same process group as the terminal: Ctrl-C reaches the server, which stops cleanly
            # without asking (answer_yes), and closing the window hangs it up directly, even if
            # debox (or uv above it) dies first.
            process = subprocess.Popen(argv, cwd=workspace.root, env=env)
            try:
                report["exit_code"] = process.wait()
            except BaseException:
                _stop(process)
                raise
            return Outcome(report=report)
        log = home / "logs" / "runs" / f"{request.run_id}.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        with open(log, "wb") as out:  # the server must not hold the caller's pipes
            process = subprocess.Popen(  # left running for the user; not a child we wait on
                argv,
                cwd=workspace.root,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=subprocess.STDOUT,
                **_detached(),
            )
        report.update(pid=process.pid, log=str(log))
        return Outcome(report=report)


def _stop(process: subprocess.Popen) -> None:
    """After Ctrl-C: the server got it too and is shutting down; give it time, then kill."""
    from debox.storage import project

    try:
        process.wait(timeout=STOP_GRACE)
    except BaseException:  # still running, or a second Ctrl-C: stop waiting
        project.kill_tree(process)


def _detached() -> dict[str, Any]:
    if sys.platform == "win32":
        flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS  # type: ignore[attr-defined]
        return {"creationflags": flags}
    return {"start_new_session": True}


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
