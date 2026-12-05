"""Storage scopes: named, persistent folders under ``<home>/files/``.

A scope is a management handle, not a file system wrapper. Code asks it for a path and
gets a plain ``pathlib.Path`` that has been checked to lie inside the scope; the user
gets list, search, move, delete and status. Files are not tracked one by one: anything
under the scope's folder belongs to it.

Each scope has a record in ``<home>/state/scopes/<scope path>.toml`` (purpose, status,
classification, creator). Scope paths are ``/``-separated segments, each following the
dataset-name rule, so ``downloads/sftp-bank/2026-12`` is a child of ``downloads``.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import shutil
import time
import tomllib
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from debox.contracts import ErrorCategory
from debox.runtime import HandlerError
from debox.state.guard import ensure_outside_worktree
from debox.state.inventory import DATA, PRIMARY, REBUILDABLE, StateItem

FILES_DIR = "files"
SCOPES_DIR = "state/scopes"
PROJECTS_DIR = "state/projects"
TRASH_DIR = ".trash"

STATE_ITEMS = (
    StateItem(SCOPES_DIR + "/**", PRIMARY, "file", "storage scope records"),
    StateItem(FILES_DIR + "/*", DATA, "dir", "files kept in storage scopes"),
    StateItem(FILES_DIR + "/" + TRASH_DIR, REBUILDABLE, "dir", "deleted scope files"),
    StateItem(PROJECTS_DIR + "/**", PRIMARY, "dir", "project run history, receipts, kernels"),
)

SEGMENT = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,99}$")
MAX_DEPTH = 8
STATUSES = ("open", "done", "archived")
KINDS = ("folder", "project", "lake")
SEALED_KINDS = ("project", "lake")  # hold plain folders only: no child scopes, no nesting
LAKE_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,99}$")  # lake aliases and table names
SYSTEM_SCOPES = ("duckdb", "workspace")
RESERVED_ALIASES = frozenset(
    {"main", "memory", "temp", "scratch", "system", "information_schema", "pg_catalog"}
)
# Never walked, searched or backed up: environments and caches rebuild, .git is git's own.
SKIP_DIRS = frozenset({".git", ".venv", "node_modules", "__pycache__"})
CLASSIFICATIONS = ("public", "internal", "confidential", "restricted")
WINDOWS_RESERVED = re.compile(r"^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$", re.IGNORECASE)
TEXT_SEARCH_MAX_BYTES = 10 * 1024 * 1024
SEARCH_LIMIT = 200
AGE = re.compile(r"^(\d+)([smhd])$")
AGE_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def check_scope_name(name: Any) -> str:
    if not isinstance(name, str):
        raise _invalid("BAD_SCOPE_NAME", "scope must be a string")
    parts = name.split("/")
    if len(parts) > MAX_DEPTH or not all(SEGMENT.match(p) for p in parts):
        raise _invalid(
            "BAD_SCOPE_NAME",
            f"Scope paths are up to {MAX_DEPTH} '/'-separated segments of lowercase a-z, 0-9, "
            "'_', '.' or '-', each starting with a letter or digit.",
        )
    return name


def check_relative(relative: Any) -> PurePosixPath:
    """A relative path inside a scope: no '..', absolute paths, drives or reserved names."""
    if not isinstance(relative, str) or not relative or "\0" in relative:
        raise _outside("path must be a non-empty string")
    if "\\" in relative or ":" in relative:
        raise _outside("use '/' separators and no drive letters")
    path = PurePosixPath(relative)
    if path.is_absolute():
        raise _outside("absolute paths are not allowed")
    for part in path.parts:
        if part in ("..", "."):
            raise _outside("'..' is not allowed")
        if WINDOWS_RESERVED.match(part) or part != part.rstrip(". "):
            raise _outside(f"{part!r} is not a portable file name")
    return path


@dataclass(frozen=True)
class Scope:
    home: Path
    name: str

    @property
    def root(self) -> Path:
        return self.home / FILES_DIR / self.name

    @property
    def record_path(self) -> Path:
        return self.home / SCOPES_DIR / f"{self.name}.toml"

    # -- for code ---------------------------------------------------------------------

    def path(self, relative: str, *, parents: bool = True) -> Path:
        """A plain ``Path`` inside the scope; parent folders are created by default. Creating
        parents means writing, which a lake refuses (its tables change through Datasets)."""
        if parents:
            self.check_writable("writing files")
        target = self.root.joinpath(*check_relative(relative).parts)
        self._check_inside(target)
        if parents:
            target.parent.mkdir(parents=True, exist_ok=True)
            self._check_inside(target)  # a parent may have been a link
        return target

    def check_writable(self, action: str) -> None:
        """Refuse a storage write into a lake: only ``lake.*`` (Datasets) changes its tables."""
        if self.kind == "lake":
            raise _invalid(
                "LAKE_READ_ONLY",
                f"{self.name} is a lake: its tables change only through Datasets (ds.write, "
                f"ds.drop), so {action} here is refused. Delete or rename the whole lake with "
                "storage commands.",
            )

    def child(self, name: str, **record: Any) -> Scope:
        return open_scope(self.home, f"{self.name}/{name}", create=True, **record)

    def duckdb_source(self, pattern: str = "**/*.parquet") -> str:
        """A ``read_parquet([...])`` expression over the matching files, quotes doubled."""
        files = [str(p) for p in self.files(pattern)]
        if not files:
            raise _invalid("NO_FILES", f"No files match {pattern!r} in scope {self.name}.")
        return "read_parquet([" + ", ".join("'" + f.replace("'", "''") + "'" for f in files) + "])"

    # -- for the user -----------------------------------------------------------------

    def record(self) -> dict[str, Any]:
        try:
            return tomllib.loads(self.record_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}

    def classification(self) -> str | None:
        """Own classification, else the nearest parent's."""
        parts = self.name.split("/")
        for depth in range(len(parts), 0, -1):
            value = Scope(self.home, "/".join(parts[:depth])).record().get("classification")
            if value:
                return value
        return None

    @property
    def kind(self) -> str:
        return self.record().get("kind", "folder")

    def mark(self, status: str) -> None:
        if status not in STATUSES:
            raise _invalid("INVALID_PARAMS", f"status must be one of {', '.join(STATUSES)}")
        self._write_record({**self.record(), "status": status, "updated_at": _now()})

    def archive(self, *, undo: bool = False) -> None:
        """Status ``archived``; undo puts back the status it had before."""
        record = self.record()
        if undo:
            if record.get("status") == "archived":
                status = record.pop("status_before_archive", "open")
                self._write_record({**record, "status": status, "updated_at": _now()})
        elif record.get("status") != "archived":
            before = record.get("status", "open")
            self._write_record(
                {
                    **record,
                    "status": "archived",
                    "status_before_archive": before,
                    "updated_at": _now(),
                }
            )

    def set_kind(self, kind: str) -> None:
        if kind not in KINDS:
            raise _invalid("INVALID_PARAMS", f"kind must be one of {', '.join(KINDS)}")
        if self.record().get("system"):
            raise _invalid("SYSTEM_SCOPE", f"{self.name} is a built-in scope; its kind is fixed.")
        if kind in SEALED_KINDS and (project_ancestor(self) is not None or children(self)):
            raise _invalid(
                "PROJECT_NESTING",
                f"{self.name} has child scopes or sits inside a project or lake; "
                f"a {kind} holds plain folders only.",
            )
        record = {**self.record(), "kind": kind, "updated_at": _now()}
        record.pop("alias", None)
        if kind == "lake":
            record["alias"] = _free_alias(
                self, self.record().get("alias") or default_alias(self.name)
            )
        self._write_record(record)
        self._sync_lake_toml()

    def set_classification(self, level: str) -> None:
        if level not in CLASSIFICATIONS:
            raise _invalid(
                "INVALID_PARAMS", f"classification must be one of {', '.join(CLASSIFICATIONS)}"
            )
        self._write_record({**self.record(), "classification": level, "updated_at": _now()})
        self._sync_lake_toml()

    @property
    def alias(self) -> str | None:
        """The lake's schema name in DuckDB; ``None`` unless this is a lake."""
        record = self.record()
        return record.get("alias") if record.get("kind") == "lake" else None

    def set_alias(self, alias: str) -> None:
        if self.kind != "lake":
            raise _invalid(
                "INVALID_PARAMS", f"{self.name} is not a lake; only lakes have an alias."
            )
        self._write_record(
            {**self.record(), "alias": _free_alias(self, alias), "updated_at": _now()}
        )
        self._sync_lake_toml()

    def _sync_lake_toml(self) -> None:
        """A lake describes itself: ``lake.toml`` mirrors the record (debox owns it)."""
        if self.kind != "lake":
            return
        from .config import LAKE_TOML, lake_toml

        self.root.mkdir(parents=True, exist_ok=True)
        tmp = self.root / (LAKE_TOML + ".tmp")
        tmp.write_text(lake_toml(self.record()), encoding="utf-8")
        os.replace(tmp, self.root / LAKE_TOML)

    def files(self, pattern: str = "**/*") -> Iterator[Path]:
        """Files under the scope (children included) matching a glob, symlinks out skipped."""
        for path in sorted(self.root.glob(pattern)):
            relative = path.relative_to(self.root).parts
            if SKIP_DIRS.isdisjoint(relative) and path.is_file() and self._inside(path):
                yield path

    def entries(self, relative: str | None = None) -> list[dict[str, Any]]:
        folder = self.path(relative, parents=False) if relative else self.root
        if not folder.is_dir():
            raise _invalid("NOT_FOUND", f"No folder {relative!r} in scope {self.name}.")
        out = []
        for item in sorted(folder.iterdir()):
            if not self._inside(item):
                continue
            stat = item.stat()
            out.append(
                {
                    "name": item.name,
                    "type": "dir" if item.is_dir() else "file",
                    "bytes": stat.st_size if item.is_file() else None,
                    "modified": _iso(stat.st_mtime),
                }
            )
        return out

    def search(
        self,
        *,
        name: str | None = None,
        text: str | None = None,
        newer_than: str | None = None,
        older_than: str | None = None,
        min_bytes: int | None = None,
        max_bytes: int | None = None,
        limit: int = SEARCH_LIMIT,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Matching files, and whether the limit cut the list short."""
        now = time.time()
        newer = now - parse_age(newer_than) if newer_than else None
        older = now - parse_age(older_than) if older_than else None
        needle = text.lower().encode() if text else None
        hits: list[dict[str, Any]] = []
        for path in self.files():
            stat = path.stat()
            if name and not fnmatch.fnmatch(path.name.lower(), name.lower()):
                continue
            if newer is not None and stat.st_mtime < newer:
                continue
            if older is not None and stat.st_mtime > older:
                continue
            if min_bytes is not None and stat.st_size < min_bytes:
                continue
            if max_bytes is not None and stat.st_size > max_bytes:
                continue
            if needle is not None and (
                stat.st_size > TEXT_SEARCH_MAX_BYTES or needle not in path.read_bytes().lower()
            ):
                continue
            if len(hits) == limit:
                return hits, True
            hits.append(self._describe(path, stat))
        return hits, False

    def summary(self) -> dict[str, Any]:
        files = list(self.files())
        record = self.record()
        return {
            "scope": self.name,
            "kind": record.get("kind", "folder"),
            **({"alias": record.get("alias")} if record.get("kind") == "lake" else {}),
            **({"system": True} if record.get("system") else {}),
            "status": record.get("status", "open"),
            "purpose": record.get("purpose"),
            "classification": self.classification(),
            "created_at": record.get("created_at"),
            "created_by": record.get("created_by"),
            "files": len(files),
            "bytes": sum(p.stat().st_size for p in files),
        }

    # -- helpers ----------------------------------------------------------------------

    def _describe(self, path: Path, stat: os.stat_result) -> dict[str, Any]:
        return {
            "scope": self.name,
            "path": path.relative_to(self.root).as_posix(),
            "bytes": stat.st_size,
            "modified": _iso(stat.st_mtime),
        }

    def _inside(self, path: Path) -> bool:
        root = os.path.normcase(os.path.realpath(self.root))
        real = os.path.normcase(os.path.realpath(path))
        return real == root or real.startswith(root + os.sep)

    def _check_inside(self, path: Path) -> None:
        if not self._inside(path):
            raise _outside("it resolves outside the scope (a link?)")

    def _write_record(self, record: dict[str, Any]) -> None:
        self.record_path.parent.mkdir(parents=True, exist_ok=True)
        lines = [f"{k} = {json.dumps(v, ensure_ascii=False)}" for k, v in record.items() if v]
        tmp = self.record_path.with_suffix(".toml.tmp")
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.replace(tmp, self.record_path)


def open_scope(
    home: Path,
    name: str,
    *,
    create: bool = False,
    purpose: str | None = None,
    classification: str | None = None,
    created_by: str | None = None,
) -> Scope:
    """The scope ``name``; with ``create``, make it (and any missing parents) if needed."""
    home = ensure_outside_worktree(Path(home))
    scope = Scope(home, check_scope_name(name))
    if classification is not None and classification not in CLASSIFICATIONS:
        raise _invalid(
            "INVALID_PARAMS", f"classification must be one of {', '.join(CLASSIFICATIONS)}"
        )
    if scope.record_path.exists():
        return scope
    if not create:
        raise _invalid("SCOPE_NOT_FOUND", f"No scope {name!r}. See `debox storage list`.")
    if (project := project_ancestor(scope)) is not None:
        raise _invalid(
            "INSIDE_PROJECT",
            f"{project.name} is a {project.kind}; use plain folders inside it (storage mkdir).",
        )
    parts = name.split("/")
    for depth in range(1, len(parts)):  # parents exist as scopes too, so listing finds them
        parent = Scope(home, "/".join(parts[:depth]))
        if not parent.record_path.exists():
            parent._write_record({"status": "open", "created_at": _now()})
    scope.root.mkdir(parents=True, exist_ok=True)
    scope._write_record(
        {
            "status": "open",
            "purpose": purpose,
            "classification": classification,
            "created_by": created_by,
            "created_at": _now(),
        }
    )
    return scope


def all_scopes(home: Path) -> list[Scope]:
    base = Path(home) / SCOPES_DIR
    names = sorted(p.relative_to(base).with_suffix("").as_posix() for p in base.rglob("*.toml"))
    return [Scope(Path(home), n) for n in names]


def children(scope: Scope) -> list[Scope]:
    return [s for s in all_scopes(scope.home) if s.name.startswith(scope.name + "/")]


def project_ancestor(scope: Scope) -> Scope | None:
    """The nearest ancestor that holds plain folders only: a project or a lake."""
    parts = scope.name.split("/")
    for depth in range(1, len(parts)):
        parent = Scope(scope.home, "/".join(parts[:depth]))
        if parent.record().get("kind") in SEALED_KINDS:
            return parent
    return None


# -- lakes and built-in scopes --------------------------------------------------------


def default_alias(name: str) -> str:
    """The last segment, dots made underscores: ``work/2026.q3`` -> ``2026_q3``."""
    return name.rsplit("/", 1)[-1].replace(".", "_")


def lakes(home: Path) -> list[Scope]:
    return [s for s in all_scopes(home) if s.record().get("kind") == "lake"]


def _free_alias(scope: Scope, alias: str) -> str:
    if not isinstance(alias, str) or not LAKE_NAME.match(alias):
        raise _invalid(
            "INVALID_PARAMS",
            "A lake alias is 1-100 characters of a-z, 0-9, '_' or '-' (no dots).",
        )
    if alias in RESERVED_ALIASES:
        raise _invalid(
            "INVALID_PARAMS", f"{alias!r} is a DuckDB name; give the lake another --alias."
        )
    for other in lakes(scope.home):
        if other.name != scope.name and other.alias == alias:
            raise _invalid(
                "ALIAS_TAKEN",
                f"Lake {other.name} already uses the name {alias!r}; give this one another "
                "with storage mark SCOPE --alias NAME.",
            )
    return alias


def system_scope(home: Path, name: str) -> Scope:
    """A built-in scope, created on first use. A user's own scope with the same name is
    never taken over."""
    assert name in SYSTEM_SCOPES, name
    scope = Scope(ensure_outside_worktree(Path(home)), name)
    record = scope.record()
    if record:
        if not record.get("system"):
            raise _invalid(
                "SYSTEM_SCOPE_TAKEN",
                f"debox needs the scope name {name!r} for itself, and your own scope uses it. "
                f"Rename yours first: debox storage rename {name} NEW_NAME.",
            )
        scope.root.mkdir(parents=True, exist_ok=True)
        return scope
    scope.root.mkdir(parents=True, exist_ok=True)
    scope._write_record(
        {
            "status": "open",
            "system": True,
            "purpose": "built-in: " + ("DuckDB scratch file" if name == "duckdb" else "notebooks"),
            "classification": "internal",
            "created_at": _now(),
        }
    )
    return scope


def refuse_system(scope: Scope, action: str) -> None:
    if scope.record().get("system"):
        raise _invalid("SYSTEM_SCOPE", f"{scope.name} is a built-in scope and cannot be {action}.")


# -- rename ---------------------------------------------------------------------------


def rename(scope: Scope, new_name: str) -> Scope:
    """Move a scope with its children, records and project state to ``new_name``."""
    home = scope.home
    target = Scope(home, check_scope_name(new_name))
    if target.name == scope.name or target.name.startswith(scope.name + "/"):
        raise _invalid("INVALID_PARAMS", "A scope cannot move to itself or inside itself.")
    if target.record_path.exists() or target.root.exists():
        raise _invalid("FILE_EXISTS", f"{target.name} already exists.")
    moving = [scope, *children(scope)]
    if (project := project_ancestor(target)) is not None:
        raise _invalid(
            "INSIDE_PROJECT", f"{project.name} is a {project.kind}; it holds plain folders."
        )
    records = {s.name: s.record() for s in moving}
    # os.rename only: shutil.move would copy then delete, and a locked file or another
    # device would leave two half copies. Refuse instead, and undo what was done.
    old_state = home / PROJECTS_DIR / scope.name
    new_state = home / PROJECTS_DIR / target.name
    done: list[tuple[Path, Path]] = []
    try:
        target.root.parent.mkdir(parents=True, exist_ok=True)
        if scope.root.exists():
            os.rename(scope.root, target.root)
            done.append((target.root, scope.root))
        if old_state.exists():
            new_state.parent.mkdir(parents=True, exist_ok=True)
            os.rename(old_state, new_state)
            done.append((new_state, old_state))
    except OSError as exc:
        for moved, back in reversed(done):
            os.rename(moved, back)
        raise _invalid(
            "SCOPE_MOVE_FAILED",
            f"Could not move {scope.name} ({type(exc).__name__}): close files open in it; "
            "a scope cannot move to another drive.",
        ) from exc
    target.root.mkdir(parents=True, exist_ok=True)
    parts = target.name.split("/")
    for depth in range(1, len(parts)):  # parents exist as scopes too, as in open_scope
        parent = Scope(home, "/".join(parts[:depth]))
        if not parent.record_path.exists():
            parent._write_record({"status": "open", "created_at": _now()})
    for name, record in records.items():
        Scope(home, target.name + name[len(scope.name) :])._write_record(
            {**record, "updated_at": _now()}
        )
        Scope(home, name).record_path.unlink()
    return target


# -- trash ----------------------------------------------------------------------------


def trash(scope: Scope, relative: str | None, *, lake_table: bool = False) -> str:
    """Move a file or folder (or the whole scope with its children) to the trash. Inside a
    lake only ``lake.drop`` may move something, a whole table (``lake_table``)."""
    if relative and not lake_table:
        scope.check_writable("deleting a path")
    if relative:
        source = scope.path(relative, parents=False)
        if not source.exists():
            raise _invalid("NOT_FOUND", f"No {relative!r} in scope {scope.name}.")
    else:
        source = scope.root
    trash_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:8]
    slot = scope.home / FILES_DIR / TRASH_DIR / trash_id
    slot.mkdir(parents=True)
    records = {}
    if not relative:  # the scope itself goes, with its children's records
        for s in [scope, *children(scope)]:
            records[s.name] = s.record()
    item = {"scope": scope.name, "path": relative, "deleted_at": _now(), "records": records}
    if lake_table:
        item["lake_table"] = True
    (slot / "item.json").write_text(json.dumps(item, ensure_ascii=False), encoding="utf-8")
    if source.exists():
        shutil.move(source, slot / "data")
    for name in records:
        Scope(scope.home, name).record_path.unlink(missing_ok=True)
    state = scope.home / PROJECTS_DIR / scope.name
    if not relative and state.exists():
        shutil.move(state, slot / "project_state")
    return trash_id


def restore(home: Path, trash_id: str) -> dict[str, Any]:
    if not re.fullmatch(r"[0-9T]{15}-[0-9a-f]{8}", trash_id or ""):
        raise _invalid("NOT_FOUND", "No such trash item.")
    slot = Path(home) / FILES_DIR / TRASH_DIR / trash_id
    try:
        item = json.loads((slot / "item.json").read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise _invalid("NOT_FOUND", "No such trash item.") from exc
    scope = Scope(Path(home), item["scope"])
    if item.get("lake_table") and scope.kind != "lake":
        raise _invalid(
            "LAKE_NOT_FOUND",
            f"The table belonged to lake {item['scope']}, which is gone or no longer a lake; "
            "restore the lake first.",
        )
    if not item["path"] and (sealed := project_ancestor(scope)) is not None:
        raise _invalid(
            "INSIDE_PROJECT", f"{sealed.name} is now a {sealed.kind}; it holds plain folders."
        )
    if item["path"] and not item.get("lake_table"):
        scope.check_writable("restoring a path")  # a dropped table may come back; nothing else
    target = scope.path(item["path"], parents=False) if item["path"] else scope.root
    if target.exists() and (item["path"] or any(target.iterdir())):
        raise _invalid("FILE_EXISTS", f"{item['scope']}/{item['path'] or ''} exists again.")
    state = Path(home) / PROJECTS_DIR / item["scope"]
    if (slot / "project_state").exists() and state.exists():
        raise _invalid("FILE_EXISTS", f"Project state for {item['scope']} exists again.")
    for name, record in item["records"].items():  # before anything moves back
        if record.get("kind") == "lake" and record.get("alias"):
            _free_alias(Scope(Path(home), name), record["alias"])
    if (slot / "data").exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            target.rmdir()
        shutil.move(slot / "data", target)
    if (slot / "project_state").exists():
        state.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(slot / "project_state", state)
    for name, record in item["records"].items():
        Scope(Path(home), name)._write_record(record)
    if not item["path"] and not scope.record_path.exists():
        scope._write_record({"status": "open", "created_at": _now()})
    shutil.rmtree(slot)
    return item


def trash_items(home: Path) -> list[dict[str, Any]]:
    base = Path(home) / FILES_DIR / TRASH_DIR
    out = []
    for slot in sorted(base.glob("*/item.json")):
        item = json.loads(slot.read_text(encoding="utf-8"))
        out.append(
            {
                "trash_id": slot.parent.name,
                "scope": item["scope"],
                "path": item["path"],
                "deleted_at": item["deleted_at"],
            }
        )
    return out


def empty_trash(home: Path, older_than_days: int, *, dry_run: bool) -> list[str]:
    cutoff = time.time() - older_than_days * 86400
    removed = []
    for item in trash_items(home):
        deleted = datetime.fromisoformat(item["deleted_at"]).timestamp()
        if deleted < cutoff:
            removed.append(item["trash_id"])
            if not dry_run:
                shutil.rmtree(Path(home) / FILES_DIR / TRASH_DIR / item["trash_id"])
    return removed


def parse_age(text: str) -> float:
    """Seconds in an age like ``30m``, ``24h`` or ``7d``."""
    match = AGE.match(text or "")
    if not match:
        raise _invalid("INVALID_PARAMS", "ages look like 30m, 24h or 7d")
    return int(match[1]) * AGE_SECONDS[match[2]]


def _iso(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, UTC).isoformat(timespec="seconds")


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _outside(detail: str) -> HandlerError:
    return _invalid("PATH_OUTSIDE_SCOPE", f"Path refused: {detail}.")


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
