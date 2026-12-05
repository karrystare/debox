"""Projects: storage scopes that are git-versioned and may have a uv runtime.

debox only reads a project's git state and launches processes in it; its own bookkeeping
for a project (run history, receipts, kernel specs) lives in ``state/projects/<scope>/``,
never inside the project folder.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tomllib
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory
from debox.runtime import HandlerError

from .scope import PROJECTS_DIR, SKIP_DIRS, Scope

GIT_TIMEOUT = 10
TEMPLATE_GITIGNORE = "inputs/\noutputs/\n.venv/\n__pycache__/\n.ipynb_checkpoints/\n"


def state_dir(scope: Scope) -> Path:
    return scope.home / PROJECTS_DIR / scope.name


# -- git --------------------------------------------------------------------------------


def git(root: Path, *args: str) -> str | None:
    """``git -C root args`` stdout, or None when git is missing or the command fails."""
    exe = shutil.which("git")
    if exe is None:
        return None
    try:
        done = subprocess.run(
            [exe, "-C", str(root), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=GIT_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout if done.returncode == 0 else None


def git_init(root: Path) -> None:
    if (root / ".git").exists():
        return
    if shutil.which("git") is None:
        raise HandlerError(ErrorCategory.UNSUPPORTED, "GIT_MISSING", "git is not installed.")
    if git(root, "init", "-q") is None:
        raise HandlerError(ErrorCategory.EXECUTION, "GIT_INIT_FAILED", "git init failed.")


def git_info(root: Path) -> dict[str, Any] | None:
    """Commit, branch, uncommitted changes, remote and commits ahead of upstream."""
    if not (root / ".git").exists() or shutil.which("git") is None:
        return None
    commit = (git(root, "rev-parse", "--short", "HEAD") or "").strip() or None
    branch = (git(root, "rev-parse", "--abbrev-ref", "HEAD") or "").strip() or None
    status = git(root, "status", "--porcelain")
    remotes = (git(root, "remote") or "").split()
    remote = None
    if remotes:
        remote = _strip_userinfo((git(root, "remote", "get-url", remotes[0]) or "").strip())
    ahead = git(root, "rev-list", "--count", "@{upstream}..HEAD")
    return {
        "commit": commit,
        "branch": branch,
        "dirty": len(status.splitlines()) if status is not None else None,
        "remote": remote or None,
        "ahead": int(ahead) if ahead and ahead.strip().isdigit() else None,
    }


def ignored(root: Path) -> set[str]:
    """Files git ignores, as POSIX paths relative to ``root`` (empty without git)."""
    out = git(root, "ls-files", "--others", "--ignored", "--exclude-standard", "-z", "--directory")
    if not out:
        return set()
    prefixes = [p for p in out.split("\0") if p]
    files = set()
    for path in walk(root):
        if any(path == p or (p.endswith("/") and path.startswith(p)) for p in prefixes):
            files.add(path)
    return files


def _strip_userinfo(url: str) -> str:
    scheme, sep, rest = url.partition("://")
    if sep and "@" in rest.split("/", 1)[0]:
        return f"{scheme}://{rest.split('@', 1)[1]}"
    return url


# -- files ------------------------------------------------------------------------------


def walk(root: Path) -> dict[str, tuple[int, int]]:
    """Every file under ``root`` (skipping ``SKIP_DIRS``) → (size, mtime_ns)."""
    out: dict[str, tuple[int, int]] = {}
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not os.path.islink(Path(folder, d))]
        for name in files:
            path = Path(folder, name)
            if path.is_symlink():
                continue
            stat = path.stat()
            out[path.relative_to(root).as_posix()] = (stat.st_size, stat.st_mtime_ns)
    return out


def disk_use(root: Path) -> dict[str, int]:
    """Bytes in the environment (``.venv``), git-ignored data, and everything else."""
    env = sum(
        Path(folder, f).stat().st_size
        for folder, _, files in os.walk(root / ".venv")
        for f in files
        if not Path(folder, f).is_symlink()
    )
    files = walk(root)
    ignored_files = ignored(root)
    data = sum(size for path, (size, _) in files.items() if path in ignored_files)
    return {"env": env, "data": data, "code": sum(s for s, _ in files.values()) - data}


def runtime(root: Path) -> str:
    return "uv" if (root / "pyproject.toml").is_file() else "none"


# -- purpose and template ---------------------------------------------------------------


def fill_purpose(root: Path) -> str | None:
    """``[project].description`` from pyproject.toml, else the README's first prose line."""
    try:
        meta = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
        description = (meta.get("project") or {}).get("description")
        if isinstance(description, str) and description.strip():
            return description.strip()
    except (OSError, tomllib.TOMLDecodeError):
        pass
    try:
        lines = (root / "README.md").read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    for line in lines:
        text = line.strip()
        if text and not text.startswith(("#", "<!--", "[!", "![")):
            return text[:300]
    return None


def write_template(root: Path, name: str, purpose: str | None) -> list[str]:
    """A minimal uv project; existing files are left alone. Returns what was written."""
    files = {
        "pyproject.toml": (
            f'[project]\nname = "{name.replace(".", "-")}"\nversion = "0.1.0"\n'
            f'description = "{(purpose or "").replace(chr(34), chr(39))}"\n'
            'requires-python = ">=3.12"\ndependencies = []\n'
        ),
        ".gitignore": TEMPLATE_GITIGNORE,
        "README.md": f"# {name}\n\n{purpose or 'What this project is for.'}\n",
    }
    written = []
    for relative, text in files.items():
        path = root / relative
        if not path.exists():
            path.write_text(text, encoding="utf-8")
            written.append(relative)
    return written


# -- delete guard -----------------------------------------------------------------------


def unsaved_work(root: Path) -> dict[str, Any]:
    """What deleting the project would lose that exists nowhere else."""
    info = git_info(root) or {}
    found = {
        "dirty": info.get("dirty") or 0,
        "unpushed": info.get("ahead") or 0,
        "no_remote": bool((root / ".git").exists() and not info.get("remote")),
        "ignored_files": len(ignored(root)),
    }
    if found["no_remote"] and not info.get("commit"):
        found["no_remote"] = False  # nothing committed: nothing a remote would hold
    return {k: v for k, v in found.items() if v}
