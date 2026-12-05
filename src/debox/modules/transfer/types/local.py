"""``local`` transport: copy files from a local folder into a scope. Originals are only read.

``location`` is a folder (absolute, or relative to the ``base_dir`` param); ``pattern``
is a glob matched against paths relative to it (``*`` also crosses folders, so ``*.csv``
finds nested files; ``sub/*.csv`` narrows). Symlinked folders are not followed.
"""

from __future__ import annotations

import fnmatch
import os
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory, Target
from debox.modules.database.diagnostics import Diagnosis
from debox.modules.database.reports import FAILED, PASSED, ConnectionReport, Stage
from debox.runtime import HandlerError

from ..adapter import RemoteEntry, TransportAdapter


@dataclass(frozen=True)
class LocalSettings:
    base_dir: Path | None
    profile: str | None = None

    def target(self) -> dict[str, Any]:
        return {"base_dir": str(self.base_dir)} if self.base_dir else {}

    def result_target(self) -> Target:
        return Target(platform="local", profile=self.profile)

    def folder(self, location: str | None) -> Path:
        if location is None:
            if self.base_dir is None:
                raise HandlerError(
                    ErrorCategory.INVALID_INPUT,
                    "MISSING_PARAMS",
                    "Give a folder (location / --path) or a base_dir.",
                )
            return self.base_dir
        path = Path(location).expanduser()
        return path if path.is_absolute() or self.base_dir is None else self.base_dir / path


@dataclass(frozen=True)
class _Session:
    settings: LocalSettings

    def close(self) -> None:
        pass


class _Probe:
    def run(self, settings: LocalSettings) -> ConnectionReport:
        folder = settings.base_dir
        ok = folder is None or (folder.is_dir() and os.access(folder, os.R_OK))
        return ConnectionReport(
            [
                Stage(
                    "read",
                    PASSED if ok else FAILED,
                    error=None
                    if ok
                    else Diagnosis(
                        "NOT_READABLE", "permission", "base_dir is not a readable folder", None
                    ),
                )
            ]
        )


class _Files:
    def list(self, session, location, pattern):
        root = session.settings.folder(location)
        if not root.is_dir():
            raise HandlerError(
                ErrorCategory.INVALID_INPUT, "NOT_FOUND", f"{root.name or root} is not a folder."
            )
        out = []
        for folder, dirs, names in os.walk(root):  # does not follow symlinked folders
            dirs.sort()
            for name in sorted(names):
                path = Path(folder) / name
                relative = path.relative_to(root).as_posix()
                if pattern and not fnmatch.fnmatch(relative, pattern):
                    continue
                if not path.is_file():
                    continue
                stat = path.stat()
                out.append(
                    RemoteEntry(
                        id=str(path.resolve()),
                        name=relative,
                        size=stat.st_size,
                        modified=datetime.fromtimestamp(stat.st_mtime, UTC).isoformat(),
                    )
                )
        return out

    def fetch(self, session, entry, dest, *, resume):
        offset = dest.stat().st_size if resume and dest.exists() else 0
        with open(entry.id, "rb") as src, open(dest, "ab" if offset else "wb") as out:
            src.seek(offset)
            shutil.copyfileobj(src, out, 1 << 20)


class LocalTransport(TransportAdapter):
    platform = "local"
    connection_params = frozenset({"base_dir", "profile"})

    def __init__(self) -> None:
        self.connection_probe = _Probe()
        self.lister = _Files()
        self.fetcher = self.lister

    def check_driver(self) -> None:
        pass

    def resolve_settings(self, params, *, secret=None, prompt=True) -> LocalSettings:
        base = params.get("base_dir")
        if base is not None and not isinstance(base, str):
            raise HandlerError(
                ErrorCategory.INVALID_INPUT, "INVALID_PARAMS", "base_dir must be a path"
            )
        return LocalSettings(Path(base).expanduser() if base else None, params.get("profile"))

    def connect(self, settings: LocalSettings) -> Any:
        return _Session(settings)

    def diagnose(self, exc, settings=None) -> Diagnosis:
        category = "permission" if isinstance(exc, PermissionError) else "unknown"
        return Diagnosis(type(exc).__name__.upper(), category, type(exc).__name__, None)
