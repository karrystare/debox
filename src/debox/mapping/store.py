"""Mapping project state: revision files under ``mappings/<project>/`` plus registry rows.

Revision files are written once (exclusive create) and never changed; the registry keeps
their sha256 and review status. References are checked when a project is created:
the source is a dataset version (pinned as ``name@N``), the target a dataset version or
``catalog:<snapshot_id>/SCHEMA.TABLE`` naming an object in a catalog snapshot.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from debox.contracts import CatalogSnapshot, ContractError, ErrorCategory
from debox.contracts.catalog import SNAPSHOT_FILENAME
from debox.contracts.mapping import MAPPING_SCHEMA_VERSION, check_revision, dumps
from debox.datasets.publish import DATASET_NAME
from debox.datasets.registry import DatasetIndex
from debox.runtime import HandlerError
from debox.state.inventory import PRIMARY, StateItem
from debox.state.sqlite import transaction

STATE_ITEMS = (StateItem("mappings", PRIMARY, "dir", "mapping projects and their revisions"),)


class MappingStore:
    def __init__(self, con: sqlite3.Connection, home: Path) -> None:
        self.con = con
        self.home = Path(home)

    # -- references ---------------------------------------------------------------------

    def pin_dataset(self, ref: str) -> dict[str, Any]:
        version = DatasetIndex(self.con, self.home).resolve(ref)
        return {
            "ref": f"{version['dataset']}@{version['version']}",
            "version_id": version["version_id"],
        }

    def pin_target(self, ref: str) -> dict[str, Any]:
        if not ref.startswith("catalog:"):
            return self.pin_dataset(ref)
        snapshot_id, _, obj = ref.removeprefix("catalog:").partition("/")
        schema, _, table = obj.partition(".")
        if not (snapshot_id and schema and table):
            raise _invalid("BAD_REF", "Use catalog:<snapshot_id>/SCHEMA.TABLE.")
        snapshot, directory = self._snapshot(snapshot_id)
        found = any(
            r["schema"].lower() == schema.lower() and r["name"].lower() == table.lower()
            for r in snapshot.read_rows(directory, "objects")
        )
        if not found:
            raise _invalid("TARGET_NOT_FOUND", f"{obj} is not in snapshot {snapshot_id}.")
        return {"ref": ref}

    def _snapshot(self, snapshot_id: str) -> tuple[CatalogSnapshot, Path]:
        root = self.home / "artifacts" / "catalog"
        for path in sorted(root.glob(f"*/{SNAPSHOT_FILENAME}")) if root.is_dir() else []:
            try:
                snapshot = CatalogSnapshot.load(path.parent)
            except (OSError, ContractError):
                continue
            if snapshot.snapshot_id == snapshot_id:
                return snapshot, path.parent
        raise _invalid("SNAPSHOT_NOT_FOUND", f"No catalog snapshot {snapshot_id} under artifacts.")

    def columns(self, side: Mapping[str, Any]) -> list[dict[str, Any]]:
        """``{name, type, nullable}`` per column of a pinned source or target."""
        ref = side["ref"]
        if ref.startswith("catalog:"):
            snapshot_id, _, obj = ref.removeprefix("catalog:").partition("/")
            schema, _, table = obj.partition(".")
            snapshot, directory = self._snapshot(snapshot_id)
            return [
                {
                    "name": r["column"],
                    "type": r.get("logical_type") or r.get("data_type"),
                    "nullable": r.get("nullable", True),
                }
                for r in snapshot.read_rows(directory, "columns")
                if r["schema"].lower() == schema.lower() and r["table"].lower() == table.lower()
            ]
        index = DatasetIndex(self.con, self.home)
        manifest, _ = index.manifest(
            index.resolve(side.get("version_id") or ref, include_expired=True)
        )
        return [{"name": c.name, "type": c.type, "nullable": c.nullable} for c in manifest.columns]

    def source_files(self, side: Mapping[str, Any]) -> tuple[Path, list[Path]]:
        """The pinned source version's directory and Parquet files."""
        index = DatasetIndex(self.con, self.home)
        manifest, directory = index.manifest(
            index.resolve(side.get("version_id") or side["ref"], include_expired=True)
        )
        return directory, [
            directory / f.path for f in manifest.files if f.path.endswith(".parquet")
        ]

    def set_status(self, project: str, rev: int, status: str, note: str | None = None) -> None:
        decided = _now() if status in ("approved", "rejected") else None
        with transaction(self.con):
            if status == "approved":  # one approved revision per project
                self.con.execute(
                    "UPDATE mapping_revisions SET status = 'superseded' "
                    "WHERE project = ? AND status = 'approved'",
                    (project,),
                )
            self.con.execute(
                "UPDATE mapping_revisions SET status = ?, decided_at = coalesce(?, decided_at), "
                "note = coalesce(?, note) WHERE project = ? AND rev = ?",
                (status, decided, note, project, rev),
            )

    # -- projects and revisions ---------------------------------------------------------

    def create(self, name: str, source: dict, target: dict, note: str | None) -> dict[str, Any]:
        if not isinstance(name, str) or not DATASET_NAME.match(name):
            raise _invalid(
                "BAD_PROJECT_NAME",
                "Project names are 1-100 characters of a-z, 0-9, '_', '.' or '-'.",
            )
        if self.con.execute("SELECT 1 FROM mapping_projects WHERE name = ?", (name,)).fetchone():
            raise _invalid("PROJECT_EXISTS", f"Mapping project {name!r} already exists.")
        with transaction(self.con):
            self.con.execute(
                "INSERT INTO mapping_projects VALUES (?, ?, ?, ?)",
                (name, source["ref"], target["ref"], _now()),
            )
            return self._write(
                name,
                {
                    "schema_version": MAPPING_SCHEMA_VERSION,
                    "project": name,
                    "rev": 1,
                    "parent": None,
                    "source": source,
                    "target": target,
                    "fields": [],
                    "lookups": {},
                    "unmapped": [],
                },
                note,
            )

    def add_revision(self, revision: dict[str, Any], note: str | None) -> dict[str, Any]:
        with transaction(self.con):
            rev = self.con.execute(
                "SELECT max(rev) FROM mapping_revisions WHERE project = ?", (revision["project"],)
            ).fetchone()[0]
            return self._write(revision["project"], {**revision, "rev": rev + 1}, note)

    def _write(self, project: str, revision: dict[str, Any], note: str | None) -> dict[str, Any]:
        try:
            data = dumps(revision)
        except ContractError as exc:
            raise _invalid("INVALID_MAPPING", str(exc)) from exc
        path = self.path(project, revision["rev"])
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as fh:  # never overwrite a revision
            fh.write(data)
        self.con.execute(
            "INSERT INTO mapping_revisions (project, rev, sha256, parent, status, note, "
            "created_at) VALUES (?, ?, ?, ?, 'draft', ?, ?)",
            (
                project,
                revision["rev"],
                hashlib.sha256(data).hexdigest(),
                revision["parent"],
                note,
                _now(),
            ),
        )
        return revision

    def path(self, project: str, rev: int) -> Path:
        return self.home / "mappings" / project / "revisions" / f"r{rev:04d}.json"

    def project(self, name: str) -> dict[str, Any]:
        row = self.con.execute("SELECT * FROM mapping_projects WHERE name = ?", (name,)).fetchone()
        if row is None:
            raise _invalid("PROJECT_NOT_FOUND", f"No mapping project {name!r}.")
        revisions = [
            dict(r)
            for r in self.con.execute(
                "SELECT rev, parent, status, note, sha256, created_at, decided_at "
                "FROM mapping_revisions WHERE project = ? ORDER BY rev",
                (name,),
            )
        ]
        return {**dict(row), "revisions": revisions}

    def load(self, project: str, rev: int | None = None) -> tuple[dict[str, Any], dict]:
        """A revision's content and its registry row (latest when ``rev`` is None)."""
        info = self.project(project)
        rows = {r["rev"]: r for r in info["revisions"]}
        rev = max(rows) if rev is None else rev
        if rev not in rows:
            raise _invalid("REVISION_NOT_FOUND", f"{project} has no revision {rev}.")
        data = self.path(project, rev).read_bytes()
        row = {**rows[rev], "intact": hashlib.sha256(data).hexdigest() == rows[rev]["sha256"]}
        try:
            return check_revision(json.loads(data)), row
        except (ValueError, ContractError) as exc:
            raise HandlerError(
                ErrorCategory.EXECUTION, "MAPPING_UNREADABLE", f"{project} r{rev}: {exc}"
            ) from exc


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
