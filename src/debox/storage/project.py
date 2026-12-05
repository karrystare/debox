"""Projects: storage scopes that are git-versioned and may have a uv runtime.

debox only reads a project's git state and launches processes in it; its own bookkeeping
for a project (run history, receipts, kernel specs) lives in ``state/projects/<scope>/``,
never inside the project folder.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
import tomllib
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory
from debox.runtime import HandlerError

from .scope import PROJECTS_DIR, SKIP_DIRS, Scope

GIT_TIMEOUT = 10
INITIAL_COMMIT = "New project from debox"


def state_dir(scope: Scope) -> Path:
    return scope.home / PROJECTS_DIR / scope.name


# -- git --------------------------------------------------------------------------------


def git(root: Path, *args: str) -> str | None:
    """``git -C root args`` stdout, or None when git is missing or the command fails."""
    exe = shutil.which("git")
    if exe is None:
        return None
    # The project's own .git/config could name commands (fsmonitor, hooks): run them never,
    # and never with debox's environment.
    safe = ["-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}"]
    try:
        done = subprocess.run(
            [exe, "-C", str(root), *safe, *args],
            env=clean_env(),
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


def git_init(root: Path) -> bool:
    """``git init`` unless the folder is a repo already; True when debox made the repo."""
    if (root / ".git").exists():
        return False
    if shutil.which("git") is None:
        raise HandlerError(ErrorCategory.UNSUPPORTED, "GIT_MISSING", "git is not installed.")
    if git(root, "init", "-q") is None:
        raise HandlerError(ErrorCategory.EXECUTION, "GIT_INIT_FAILED", "git init failed.")
    return True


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


def scaffold(root: Path, files: Mapping[str, str]) -> tuple[list[str], list[str]]:
    """Write the files that don't exist yet; returns (written, kept)."""
    written, kept = [], []
    for relative, text in files.items():
        path = root / relative
        if path.exists():
            kept.append(relative)
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
        written.append(relative)
    return written, kept


def initial_commit(root: Path, files: list[str]) -> str | None:
    """Commit the files debox wrote in the repo it just made, so a new project has nothing
    unsaved. The user's git identity is used when set; otherwise a debox one. Returns the
    commit, which ``unsaved_work`` recognises by its id (never by its message)."""
    if not files:
        return None
    identity = [] if git(root, "config", "user.email") else [
        "-c", "user.name=debox", "-c", "user.email=debox@localhost"
    ]  # fmt: skip
    if git(root, "add", "--", *files) is None:
        return None
    signing = ["-c", "commit.gpgsign=false"]
    if git(root, *identity, *signing, "commit", "-q", "-m", INITIAL_COMMIT) is None:
        return None
    return (git(root, "rev-parse", "HEAD") or "").strip() or None


def unsaved_work(root: Path, scaffold: str | None = None) -> dict[str, Any]:
    """What deleting the project would lose that exists nowhere else.

    When git can't answer (missing, failing, no ``.git``), ``git_unknown`` is set: the
    caller must treat that as unsaved work rather than as none.
    """
    if not root.is_dir() or not any(root.iterdir()):
        return {}
    info = git_info(root)
    unpushed = git(root, "rev-list", "--count", "--branches", "--not", "--remotes")
    stashes = git(root, "stash", "list")
    has_commit = git(root, "rev-parse", "--verify", "-q", "HEAD") is not None
    if (
        info is None
        or info["dirty"] is None
        or stashes is None
        or (has_commit and unpushed is None)
    ):
        return {"git_unknown": True}
    # every branch still at the commit debox made (``scaffold``): nothing debox can't redo
    # (HEAD, every ref: branches, tags, stash, notes, and every linked worktree's HEAD)
    refs = (git(root, "for-each-ref", "--format=%(objectname)") or "").split()
    head = (git(root, "rev-parse", "HEAD") or "").split()
    worktrees = [
        line.split()[1]
        for line in (git(root, "worktree", "list", "--porcelain") or "").splitlines()
        if line.startswith("HEAD ")
    ]
    only_scaffold = bool(scaffold) and has_commit and set(refs + head + worktrees) == {scaffold}
    found = {
        "dirty": info["dirty"],
        "unpushed": int(unpushed.strip() or 0)
        if has_commit and unpushed and not only_scaffold
        else 0,
        "stashes": len(stashes.splitlines()),
        "no_remote": has_commit and not only_scaffold and not info.get("remote"),
        "ignored_files": len(ignored(root)),
    }
    return {k: v for k, v in found.items() if v}


# -- running ----------------------------------------------------------------------------

ENV_ALLOW = frozenset(
    {
        "PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC", "PATHEXT",
        "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE", "APPDATA", "LOCALAPPDATA",
    }
)  # fmt: skip
LIST_CAP = 1000
KILL_GRACE = 5  # seconds between terminate and kill on POSIX


def clean_env(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    """The allow-listed environment: no ``DEBOX_*``, no venv, no debox's own bin folder."""
    env = {k: v for k, v in os.environ.items() if k in ENV_ALLOW or k.startswith("UV_")}
    own_bin = os.path.normcase(str(Path(sys.prefix) / ("Scripts" if os.name == "nt" else "bin")))
    env["PATH"] = os.pathsep.join(
        p for p in env.get("PATH", "").split(os.pathsep) if p and os.path.normcase(p) != own_bin
    )
    return {**env, **(extra or {})}


def tasks(root: Path) -> dict[str, list[str]]:
    """``[tool.debox.tasks]`` from pyproject.toml: name → argv (a string is shell-split)."""
    try:
        meta = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return {}
    table = meta.get("tool", {}).get("debox", {}).get("tasks", {})
    out = {}
    for name, command in table.items() if isinstance(table, dict) else ():
        if isinstance(command, str):
            out[name] = _split(command)
        elif isinstance(command, list) and all(isinstance(c, str) for c in command):
            out[name] = list(command)
    return out


LOCK_OFFSET = 4096  # the locked byte; the pid text before it stays readable on Windows


def _split(command: str) -> list[str]:
    """Shell-split a task string. On Windows, backslashes are path separators: split
    without POSIX escapes, then drop each token's matching outer quotes."""
    if os.name != "nt":
        return shlex.split(command)
    tokens = shlex.split(command, posix=False)
    return [t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in "\"'" else t for t in tokens]


@contextmanager
def run_lock(scope: Scope) -> Iterator[None]:
    """One run per project, held as an OS file lock: the OS releases it when the process
    dies, so there is no stale lock to take over and no window where two runs both win."""
    path = state_dir(scope) / "run.lock"
    path.parent.mkdir(parents=True, exist_ok=True)
    # Unbuffered: a buffered read would pull 8 KiB and touch the locked byte on Windows.
    fh = open(path, "a+b", buffering=0)  # noqa: SIM115  (held for the whole run)
    try:
        if not _try_lock(fh):
            try:
                fh.seek(0)
                holder = fh.read(32).decode("ascii", "replace").strip("\0 \n") or "?"
            except OSError:
                holder = "?"
            raise HandlerError(
                ErrorCategory.INVALID_INPUT,
                "PROJECT_BUSY",
                f"{scope.name} is already running something (process {holder}).",
            )
        fh.seek(0)
        fh.truncate()
        fh.write(str(os.getpid()).encode())
        try:
            yield
        finally:
            _unlock(fh)
    finally:
        fh.close()


def busy(scope: Scope) -> bool:
    """Whether a run holds the project's lock right now."""
    try:
        with run_lock(scope):
            return False
    except HandlerError:
        return True


def _try_lock(fh: Any) -> bool:
    if os.name == "nt":
        import msvcrt

        fh.seek(LOCK_OFFSET)
        try:
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
        except OSError:
            return False
        return True
    import fcntl

    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


def _unlock(fh: Any) -> None:
    if os.name == "nt":
        import msvcrt

        fh.seek(LOCK_OFFSET)
        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]
    else:
        import fcntl

        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def launch(
    argv: list[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    log: Path,
    timeout: float,
    tick: Callable[[float], None],
) -> int | None:
    """Run ``argv`` to the end; its output goes to ``log``. None means killed (timeout).

    ``KeyboardInterrupt`` kills the process tree too, then propagates.
    """
    log.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    with open(log, "wb") as out:
        kwargs: dict[str, Any] = (
            {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}  # type: ignore[attr-defined]
            if os.name == "nt"
            else {"start_new_session": True}
        )
        process = subprocess.Popen(
            argv, cwd=cwd, env=dict(env), stdin=subprocess.DEVNULL, stdout=out,
            stderr=subprocess.STDOUT, **kwargs,
        )  # fmt: skip
        try:
            while True:
                try:
                    return process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    elapsed = time.monotonic() - started
                    tick(elapsed)
                    if elapsed >= timeout:
                        kill_tree(process)
                        return None
        except BaseException:
            kill_tree(process)
            raise


def kill_tree(process: subprocess.Popen) -> None:
    if os.name == "nt":
        if process.poll() is None:
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(process.pid)],
                capture_output=True,
                check=False,
            )
    else:
        for sig in (signal.SIGTERM, signal.SIGKILL):  # KILL always: a grandchild may ignore TERM
            try:
                os.killpg(process.pid, sig)
            except (ProcessLookupError, PermissionError):
                break
            if sig == signal.SIGTERM:
                with suppress(subprocess.TimeoutExpired):
                    process.wait(timeout=KILL_GRACE)
    try:
        process.wait(timeout=KILL_GRACE)
    except subprocess.TimeoutExpired:
        process.kill()


def diff(before: Mapping[str, Any], after: Mapping[str, Any]) -> dict[str, list[str]]:
    return {
        "created": sorted(set(after) - set(before)),
        "changed": sorted(p for p in after if p in before and tuple(after[p]) != tuple(before[p])),
        "deleted": sorted(set(before) - set(after)),
    }


# -- project state files ----------------------------------------------------------------


def append_line(scope: Scope, name: str, record: Mapping[str, Any]) -> None:
    path = state_dir(scope) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")


def read_lines(scope: Scope, name: str) -> list[dict[str, Any]]:
    """Records of a JSONL state file, newest first; unreadable lines are skipped."""
    try:
        lines = (state_dir(scope) / name).read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    out = []
    for line in reversed(lines):
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def save_snapshot(scope: Scope, files: Mapping[str, tuple[int, int]]) -> None:
    path = state_dir(scope) / "snapshot.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(files), encoding="utf-8")
    os.replace(tmp, path)


def save_state(scope: Scope, name: str, data: Any) -> None:
    """A small JSON file in debox's own state for the project (never in the project tree,
    which the project's code can change)."""
    path = state_dir(scope) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def load_state(scope: Scope, name: str) -> Any:
    try:
        return json.loads((state_dir(scope) / name).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def load_snapshot(scope: Scope) -> dict[str, list[int]] | None:
    try:
        return json.loads((state_dir(scope) / "snapshot.json").read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def untracked(root: Path) -> set[str]:
    """Files git doesn't track (ignored or not): candidates for 'unknown origin'."""
    out = git(root, "ls-files", "--others", "-z")
    if out is None:
        return set(walk(root))
    return {p for p in out.split("\0") if p and SKIP_DIRS.isdisjoint(p.split("/"))}


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


# -- copying in -------------------------------------------------------------------------


def exclude(root: Path, relative: str) -> bool:
    """Add ``/relative`` to ``.git/info/exclude`` (not committed). False without a repo."""
    git_dir = root / ".git"
    if not git_dir.is_dir():
        return False
    path = git_dir / "info" / "exclude"
    path.parent.mkdir(parents=True, exist_ok=True)
    line = "/" + re.sub(r"([\\\[\]*?!#])", r"\\\1", relative.strip("/"))
    existing = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    if line not in existing:
        with open(path, "a", encoding="utf-8") as fh:
            prefix = "" if not existing or path.read_text(encoding="utf-8").endswith("\n") else "\n"
            fh.write(f"{prefix}{line}\n")
    return True


def copy_verified(
    pairs: list[tuple[Path, str, str | None]], target: Path, staging: Path, *, replace: bool
) -> list[dict[str, Any]]:
    """Copy (source, relative name, expected sha256) into ``staging``, verify, then publish
    it as ``target`` (a file when the only name is ``""``, else a folder).

    A replaced target is renamed aside first and put back if publishing fails, so a locked
    or half-deleted old copy never costs the data.
    """
    from debox.contracts.manifest import sha256_file

    if target.exists() and not replace:
        raise HandlerError(ErrorCategory.INVALID_INPUT, "FILE_EXISTS", f"{target.name} exists.")
    single = len(pairs) == 1 and pairs[0][1] == ""
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True)
    copied = []
    try:
        for source, relative, expected in pairs:
            dest = staging / (relative or target.name)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, dest)
            digest = sha256_file(dest)
            if digest != (expected or sha256_file(source)):
                raise HandlerError(
                    ErrorCategory.EXECUTION,
                    "INTEGRITY_FAILED",
                    f"{relative or source.name}: the copy does not match its source.",
                )
            copied.append({"path": relative, "bytes": dest.stat().st_size, "sha256": digest})
        built = staging / target.name if single else staging
        old = target.with_name(f"{target.name}.old-{staging.name.rsplit('-', 1)[-1]}")
        if target.exists():
            try:
                os.replace(target, old)
            except OSError as exc:
                raise HandlerError(
                    ErrorCategory.EXECUTION,
                    "FILE_IN_USE",
                    f"{target.name} is in use; close it and copy again.",
                ) from exc
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.replace(built, target)
        except OSError:
            if old.exists():
                os.replace(old, target)
            raise
        if old.exists():
            shutil.rmtree(old, ignore_errors=True) if old.is_dir() else old.unlink(missing_ok=True)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    return copied
