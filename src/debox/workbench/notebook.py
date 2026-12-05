"""``ws.notebook`` and ``nb.reproduce``: the notebook side of a workspace.

The pristine template ships in ``debox/templates/notebook/`` (no outputs, every
``execution_count`` null). ``ws.notebook`` copies it into the workspace's ``notebooks/``
(user state) and, unless told not to, starts JupyterLab there (``notebook`` extra).
``nb.reproduce`` re-runs a notebook top to bottom in a fresh kernel with nbconvert.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from importlib.resources import files
from pathlib import Path
from typing import Any, ClassVar

from debox.contracts import ErrorCategory, Status
from debox.runtime import Handler, HandlerError, Outcome, Request
from debox.state import paths
from debox.state.guard import ensure_outside_worktree

from .workspace import Workspace

TEMPLATE = "notebook/workspace.ipynb"
REPRODUCE_TIMEOUT = 3600  # seconds for the whole run; a cell may take at most 600


class NotebookHandler(Handler):
    safety_tier = "S0"  # local files and a local kernel
    requires: ClassVar[frozenset[str]] = frozenset()
    accepts: ClassVar[frozenset[str]] = frozenset()

    def on_handle(self, request: Request) -> Outcome:
        params = request.params
        unknown = set(params) - self.requires - self.accepts
        if unknown:
            raise _invalid("UNKNOWN_PARAMS", f"{self.name} does not accept: {_names(unknown)}")
        missing = self.requires - set(params)
        if missing:
            raise _invalid("MISSING_PARAMS", f"{self.name} needs: {_names(missing)}")
        self.home = paths.home(self.context.settings)
        return self.run(params)

    def run(self, params: dict[str, Any]) -> Outcome:
        raise NotImplementedError

    def env(self) -> dict[str, str]:
        return {**os.environ, "DEBOX_HOME": str(self.home)}  # the kernel sees the same home


class OpenHandler(NotebookHandler):
    """Copy the template into ``notebooks/<name>.ipynb`` and start JupyterLab on it."""

    name = "ws.notebook"
    requires = frozenset({"workspace"})
    accepts = frozenset({"name", "start"})

    def run(self, params):
        ws = Workspace(self.home, params["workspace"])
        if not ws.exists():
            raise _invalid("WORKSPACE_NOT_FOUND", f"No workspace {ws.name!r}. Try ws create.")
        name = params.get("name", ws.name)
        if not isinstance(name, str) or not name or "/" in name or "\\" in name:
            raise _invalid("INVALID_PARAMS", "name must be a file name without folders")
        target = ws.dir / "notebooks" / f"{name}.ipynb"
        created = not target.exists()
        if created:
            text = files("debox.templates").joinpath(TEMPLATE).read_text(encoding="utf-8")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text.replace("{workspace}", ws.name), encoding="utf-8")
        report: dict[str, Any] = {"path": str(target), "created": created, "pid": None}
        if params.get("start", True):
            _require("jupyterlab", "JupyterLab")
            process = subprocess.Popen(  # left running for the user; not a child we wait on
                [sys.executable, "-m", "jupyterlab", target.name],
                cwd=target.parent,
                env=self.env(),
                stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
            report["pid"] = process.pid
        return Outcome(report=report)


class ReproduceHandler(NotebookHandler):
    """Run a notebook top to bottom in a fresh kernel; write ``<stem>.reproduced.ipynb``."""

    name = "nb.reproduce"
    requires = frozenset({"path"})

    def run(self, params):
        if not isinstance(params["path"], str):
            raise _invalid("INVALID_PARAMS", "path must be a string")
        source = Path(params["path"]).expanduser().resolve()
        if source.suffix != ".ipynb" or not source.is_file():
            raise _invalid("NOTEBOOK_NOT_FOUND", f"No notebook {source.name!r}.")
        _require("nbconvert", "nbconvert")
        output = ensure_outside_worktree(source.parent) / f"{source.stem}.reproduced.ipynb"
        try:
            done = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "nbconvert",
                    "--to",
                    "notebook",
                    "--execute",
                    "--ExecutePreprocessor.timeout=600",
                    "--output",
                    output.name,
                    "--output-dir",
                    str(output.parent),
                    str(source),
                ],
                env=self.env(),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=REPRODUCE_TIMEOUT,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise HandlerError(
                ErrorCategory.EXECUTION, "REPRODUCE_TIMEOUT", "The notebook did not finish."
            ) from exc
        if done.returncode != 0:
            # the last error line names the failing cell's exception (the user's own code)
            lines = [ln for ln in done.stderr.splitlines() if ln.strip()]
            raise HandlerError(
                ErrorCategory.EXECUTION,
                "REPRODUCE_FAILED",
                (lines[-1] if lines else "nbconvert failed")[:500],
            )
        return Outcome(status=Status.SUCCESS, report={"source": str(source), "output": str(output)})


HANDLERS = (OpenHandler, ReproduceHandler)


def _require(module: str, label: str) -> None:
    if importlib.util.find_spec(module) is None:
        raise HandlerError(
            ErrorCategory.UNSUPPORTED,
            "DRIVER_MISSING",
            f"{label} is not installed: install the 'notebook' extra (uv sync --extra notebook).",
        )


def _names(keys: set[str]) -> str:
    return ", ".join(sorted(keys))


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
