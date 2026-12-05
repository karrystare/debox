"""Notebooks for projects: JupyterLab from debox's environment, kernels from the project's.

The server is started with the cleaned environment (kernels inherit it), terminals off (a
terminal would run in debox's environment), only the project's kernel allowed, and a
pre-save hook that strips outputs because project notebooks are committed. Its kernel spec
and config live in the project's state folder, never in the project.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory
from debox.runtime import HandlerError

from . import project as projects
from .scope import Scope

KERNEL = "project"
CHECK_TIMEOUT = 300  # seconds: the online fallback may download ipykernel


def strip_outputs(model: dict[str, Any], **_: Any) -> None:
    """JupyterLab pre-save hook: drop outputs and execution counts from code cells."""
    if model.get("type") != "notebook" or not isinstance(model.get("content"), dict):
        return
    for cell in model["content"].get("cells", []):
        if cell.get("cell_type") == "code":
            cell["outputs"] = []
            cell["execution_count"] = None


def check_kernel(root: Path, uv: str) -> list[str]:
    """The argv prefix that starts the project's Python with ipykernel: offline first."""
    base = [uv, "run", "--project", str(root)]
    for extra in (["--offline"], []):
        prefix = [*base, *extra, "--with", "ipykernel", "python"]
        try:
            done = subprocess.run(
                [*prefix, "-c", "import ipykernel"],
                cwd=root,
                env=projects.clean_env(),
                capture_output=True,
                timeout=CHECK_TIMEOUT,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if done.returncode == 0:
            return prefix
    raise HandlerError(
        ErrorCategory.UNSUPPORTED,
        "NO_KERNEL",
        "The project's environment cannot start a kernel: add ipykernel to its dev "
        "dependencies (uv add --dev ipykernel).",
    )


def write_config(scope: Scope, prefix: list[str]) -> Path:
    """Kernel spec and server config under ``state/projects/<scope>/jupyter``; rewritten on
    every open so a moved project or changed uv never leaves them stale."""
    base = projects.state_dir(scope) / "jupyter"
    kernel_dir = base / "kernels" / KERNEL
    kernel_dir.mkdir(parents=True, exist_ok=True)
    spec = {
        "argv": [*prefix, "-m", "ipykernel_launcher", "-f", "{connection_file}"],
        "display_name": f"{scope.name} (project)",
        "language": "python",
    }
    (kernel_dir / "kernel.json").write_text(json.dumps(spec, indent=1), encoding="utf-8")
    config = {
        "ServerApp": {"root_dir": str(scope.root), "terminals_enabled": False},
        "FileContentsManager": {"pre_save_hook": "debox.storage.jupyter.strip_outputs"},
        "MappingKernelManager": {"default_kernel_name": KERNEL},
        "KernelSpecManager": {"allowed_kernelspecs": [KERNEL], "ensure_native_kernel": False},
    }
    path = base / "jupyter_server_config.json"
    path.write_text(json.dumps(config, indent=1), encoding="utf-8")
    return path
