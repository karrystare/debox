"""The dataset index (``dataset.*``): published versions, searchable and annotatable.

The files are the truth: each version directory holds its ``manifest.json``. The index
in ``state/registry.sqlite`` is rebuilt from them by ``rebuild``, so a lost or failed
index never loses a version. Dataset-level annotations (tags, purpose, classification,
retention) live only in the index.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from debox.contracts import ContractError, DatasetManifest, ErrorCategory
from debox.contracts.manifest import MANIFEST_FILENAME, sha256_file
from debox.registry.db import open_registry
from debox.runtime import HandlerError
from debox.state import paths
from debox.state.sqlite import transaction

from .publish import CLAIMS_DIR, STAGING_DIR

CLASSIFICATIONS = ("public", "internal", "confidential", "restricted")
REF = re.compile(r"^(?P<name>[a-z0-9][a-z0-9_.-]{0,99})@(?P<version>\d+)$")


class DatasetIndex:
    def __init__(self, con: sqlite3.Connection, home: Path) -> None:
        self.con = con
        self.home = Path(home)

    # -- writes -----------------------------------------------------------------------

    def index(self, directory: Path) -> DatasetManifest:
        """Add or refresh one published version. Idempotent; one transaction."""
        directory = Path(directory)
        manifest = DatasetManifest.load(directory / MANIFEST_FILENAME)
        relative = directory.resolve().relative_to(self.home.resolve()).as_posix()
        with transaction(self.con):
            self.con.execute(
                "INSERT OR IGNORE INTO datasets (name) VALUES (?)", (manifest.dataset,)
            )
            self.con.execute(
                "INSERT INTO dataset_versions (version_id, dataset, version, run_id, format, path, "
                "row_count, bytes, manifest_sha256, extracted_at, cache_key) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (version_id) DO UPDATE SET "
                "path = excluded.path, row_count = excluded.row_count, bytes = excluded.bytes, "
                "manifest_sha256 = excluded.manifest_sha256, cache_key = excluded.cache_key",
                # expired_at survives a re-index
                (
                    manifest.version_id,
                    manifest.dataset,
                    manifest.version,
                    manifest.run_id,
                    manifest.format,
                    relative,
                    manifest.row_count,
                    manifest.size_bytes,
                    sha256_file(directory / MANIFEST_FILENAME),
                    manifest.extracted_at.isoformat(),
                    (manifest.source.cache or {}).get("key"),
                ),
            )
            for input_id in manifest.source.input_version_ids:
                self.con.execute(
                    "INSERT OR IGNORE INTO dataset_inputs (version_id, input_version_id) "
                    "VALUES (?, ?)",
                    (manifest.version_id, input_id),
                )
        return manifest

    def rebuild(self) -> dict[str, Any]:
        """Index every ``datasets/<name>/<version>/manifest.json``; report what is off."""
        indexed, failed = [], []
        root = self.home / "datasets"
        for path in sorted(root.glob(f"*/*/{MANIFEST_FILENAME}")) if root.is_dir() else []:
            name, version_dir = path.parent.parent.name, path.parent.name
            if name in (STAGING_DIR,) or version_dir == CLAIMS_DIR or name.startswith("."):
                continue
            try:
                indexed.append(self.index(path.parent).version_id)
            except (ContractError, OSError, ValueError) as exc:
                failed.append(
                    {
                        "path": path.parent.relative_to(self.home).as_posix(),
                        "reason": type(exc).__name__,
                    }
                )
        missing = [
            r["version_id"]
            for r in self.con.execute("SELECT version_id, path FROM dataset_versions")
            if not (self.home / r["path"]).is_dir()
        ]
        return {"indexed": indexed, "failed": failed, "missing": missing}

    def annotate(self, name: str, **fields: Any) -> dict[str, Any]:
        self._dataset_row(name)
        columns = {
            "tags": ("tags_json", lambda v: json.dumps(sorted(set(v)))),
            "purpose": ("purpose", lambda v: v),
            "classification": ("classification", lambda v: v),
            "retention_days": ("retention_days", lambda v: v),
        }
        if "classification" in fields and fields["classification"] not in CLASSIFICATIONS:
            raise _invalid(
                "INVALID_PARAMS", f"classification must be one of {', '.join(CLASSIFICATIONS)}"
            )
        with transaction(self.con):
            for key, value in fields.items():
                column, encode = columns[key]
                self.con.execute(
                    f"UPDATE datasets SET {column} = ? WHERE name = ?", (encode(value), name)
                )
        return self.dataset(name)

    def expire(self, ref: str) -> list[str]:
        """Mark one version, or every version of a dataset, as expired. Files stay."""
        now = datetime.now(UTC).isoformat(timespec="seconds")
        if REF.match(ref) or self._version_row(ref):
            ids = [self.resolve(ref, include_expired=True)["version_id"]]
        else:
            self._dataset_row(ref)
            ids = [
                r[0]
                for r in self.con.execute(
                    "SELECT version_id FROM dataset_versions WHERE dataset = ?", (ref,)
                )
            ]
        with transaction(self.con):
            for version_id in ids:
                self.con.execute(
                    "UPDATE dataset_versions SET expired_at = coalesce(expired_at, ?) "
                    "WHERE version_id = ?",
                    (now, version_id),
                )
        return ids

    # -- reads ------------------------------------------------------------------------

    def resolve(self, ref: str, *, include_expired: bool = False) -> dict[str, Any]:
        """``name`` (newest unexpired version), ``name@3`` or a version id."""
        if not isinstance(ref, str) or not ref:
            raise _invalid("INVALID_PARAMS", "dataset reference must be a string")
        row = self._version_row(ref)
        if row is None and (m := REF.match(ref)):
            row = self.con.execute(
                "SELECT * FROM dataset_versions WHERE dataset = ? AND version = ?",
                (m["name"], int(m["version"])),
            ).fetchone()
        if row is None and "@" not in ref:
            row = self.con.execute(
                "SELECT * FROM dataset_versions WHERE dataset = ? AND expired_at IS NULL "
                "ORDER BY version DESC LIMIT 1",
                (ref,),
            ).fetchone()
        if row is None:
            raise _invalid("DATASET_NOT_FOUND", f"No dataset version {ref!r}. Try dataset rebuild.")
        if row["expired_at"] and not include_expired:
            raise _invalid("DATASET_EXPIRED", f"{row['version_id']} is expired.")
        return _version(row)

    def manifest(self, version: Mapping[str, Any]) -> tuple[DatasetManifest, Path]:
        directory = self.home / version["path"]
        try:
            return DatasetManifest.load(directory / MANIFEST_FILENAME), directory
        except FileNotFoundError as exc:
            raise _invalid("DATASET_MISSING", f"{version['version_id']} is not on disk.") from exc

    def dataset(self, name: str) -> dict[str, Any]:
        row = self._dataset_row(name)
        versions = [
            _version(r)
            for r in self.con.execute(
                "SELECT * FROM dataset_versions WHERE dataset = ? ORDER BY version DESC", (name,)
            )
        ]
        return {**_dataset(row), "versions": versions}

    def find(self, *, tag: str | None = None, text: str | None = None) -> list[dict[str, Any]]:
        sql = (
            "SELECT d.*, count(v.version_id) AS versions, max(v.version) AS latest, "
            "max(v.extracted_at) AS last_extracted FROM datasets d "
            "LEFT JOIN dataset_versions v ON v.dataset = d.name WHERE 1 = 1"
        )
        args: list[Any] = []
        if tag is not None:
            sql += " AND EXISTS (SELECT 1 FROM json_each(d.tags_json) WHERE value = ?)"
            args.append(tag)
        for token in (text or "").split():
            sql += (
                " AND instr(lower(d.name || ' ' || coalesce(d.purpose, '') || ' ' || d.tags_json"
                " || ' ' || d.classification), lower(?)) > 0"
            )
            args.append(token)
        rows = self.con.execute(sql + " GROUP BY d.name ORDER BY d.name", args).fetchall()
        return [
            {
                **_dataset(r),
                "versions": r["versions"],
                "latest": r["latest"],
                "last_extracted": r["last_extracted"],
            }
            for r in rows
        ]

    # -- helpers ----------------------------------------------------------------------

    def _version_row(self, version_id: str) -> sqlite3.Row | None:
        return self.con.execute(
            "SELECT * FROM dataset_versions WHERE version_id = ?", (version_id,)
        ).fetchone()

    def _dataset_row(self, name: str) -> sqlite3.Row:
        row = self.con.execute("SELECT * FROM datasets WHERE name = ?", (name,)).fetchone()
        if row is None:
            raise _invalid("DATASET_NOT_FOUND", f"No dataset {name!r}. Try dataset rebuild.")
        return row


class DatasetIndexer:
    """Injected into ``db.*`` handlers: index a version right after it is published."""

    def __init__(self, home: Path | None = None) -> None:
        self._home = home

    def index(self, settings: Mapping[str, Any] | None, directory: Path) -> None:
        home = Path(self._home) if self._home is not None else paths.home(settings)
        con = open_registry(home)
        try:
            DatasetIndex(con, home).index(directory)
        finally:
            con.close()

    def versions(self, settings: Mapping[str, Any] | None, dataset: str) -> list[dict[str, Any]]:
        """Indexed versions of ``dataset``, newest first, with absolute ``path``."""
        home = Path(self._home) if self._home is not None else paths.home(settings)
        if not (home / "state").is_dir():
            return []
        con = open_registry(home)
        try:
            rows = con.execute(
                "SELECT * FROM dataset_versions WHERE dataset = ? ORDER BY version DESC",
                (dataset,),
            ).fetchall()
        finally:
            con.close()
        return [
            {**_version(r), "cache_key": r["cache_key"], "path": str(home / r["path"])}
            for r in rows
        ]


def _version(row: sqlite3.Row) -> dict[str, Any]:
    keys = (
        "version_id",
        "dataset",
        "version",
        "run_id",
        "format",
        "path",
        "row_count",
        "bytes",
        "extracted_at",
        "expired_at",
    )
    return {k: row[k] for k in keys}


def _dataset(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "name": row["name"],
        "tags": json.loads(row["tags_json"]),
        "purpose": row["purpose"],
        "classification": row["classification"],
        "retention_days": row["retention_days"],
    }


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
