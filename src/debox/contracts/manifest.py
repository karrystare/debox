"""Dataset version manifest (docs/analytical-workbench.md, docs/architecture.md).

Persisted next to the data files so the SQLite registry can be rebuilt from disk.
Carries schema version, dataset/version IDs, producing run, relative paths, format,
bytes, checksums, row count, observed schema and type mappings. Never credentials:
the source is a profile reference and a query fingerprint.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from debox.contracts._codec import (
    as_mapping,
    check_schema_version,
    format_timestamp,
    optional,
    parse_timestamp,
    require,
)
from debox.contracts.errors import ContractError

MANIFEST_SCHEMA_VERSION = 1
MANIFEST_FILENAME = "manifest.json"
_CHUNK = 1024 * 1024


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def _check_relative(path: str, where: str) -> str:
    if not path or path.startswith("/") or ".." in path.split("/") or "\\" in path:
        raise ContractError(f"{where}: path must be relative, POSIX-style, and inside the version")
    return path


@dataclass(frozen=True)
class SourceReference:
    """Where the data came from: a profile reference, never a connection string."""

    connection: str | None = None
    query_hash: str | None = None
    run_date: str | None = None
    input_version_ids: tuple[str, ...] = ()
    cache: dict[str, Any] | None = None  # additive: extraction cache key and components
    files: dict[str, Any] | None = None  # additive: {scope_uri, inputs, format, options}

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key in ("connection", "query_hash", "run_date"):
            if getattr(self, key) is not None:
                out[key] = getattr(self, key)
        if self.input_version_ids:
            out["input_version_ids"] = list(self.input_version_ids)
        if self.cache is not None:
            out["cache"] = self.cache
        if self.files is not None:
            out["files"] = self.files
        return out

    @classmethod
    def from_dict(cls, data: Any) -> SourceReference:
        where = "manifest.source"
        data = as_mapping(data, where)
        connection = optional(data, "connection", str, where)
        if connection is not None and "://" in connection:
            raise ContractError(f"{where}.connection: must be a profile name, not a URL")
        return cls(
            connection=connection,
            query_hash=optional(data, "query_hash", str, where),
            run_date=optional(data, "run_date", str, where),
            input_version_ids=tuple(optional(data, "input_version_ids", list, where, default=[])),
            cache=optional(data, "cache", dict, where),
            files=optional(data, "files", dict, where),
        )


@dataclass(frozen=True)
class ColumnSchema:
    """An observed column, keeping the engine's native type alongside the mapped one."""

    name: str
    type: str
    native_type: str | None = None
    nullable: bool = True

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name, "type": self.type}
        if self.native_type is not None:
            out["native_type"] = self.native_type
        out["nullable"] = self.nullable
        return out

    @classmethod
    def from_dict(cls, data: Any, where: str) -> ColumnSchema:
        data = as_mapping(data, where)
        return cls(
            name=require(data, "name", str, where),
            type=require(data, "type", str, where),
            native_type=optional(data, "native_type", str, where),
            nullable=optional(data, "nullable", bool, where, default=True),
        )


@dataclass(frozen=True)
class ManifestFile:
    path: str
    bytes: int
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {"path": self.path, "bytes": self.bytes, "sha256": self.sha256}

    @classmethod
    def from_dict(cls, data: Any, where: str) -> ManifestFile:
        data = as_mapping(data, where)
        digest = require(data, "sha256", str, where)
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ContractError(f"{where}.sha256: expected 64 lowercase hex characters")
        size = require(data, "bytes", int, where)
        if size < 0:
            raise ContractError(f"{where}.bytes: must be >= 0")
        return cls(
            path=_check_relative(require(data, "path", str, where), where),
            bytes=size,
            sha256=digest,
        )

    @classmethod
    def from_path(cls, root: Path, relative: str) -> ManifestFile:
        _check_relative(relative, "file")
        full = root / relative
        return cls(path=relative, bytes=full.stat().st_size, sha256=sha256_file(full))


@dataclass(frozen=True)
class DatasetManifest:
    dataset: str
    dataset_id: str
    version: int
    version_id: str
    run_id: str
    format: str
    files: tuple[ManifestFile, ...]
    row_count: int
    columns: tuple[ColumnSchema, ...]
    extracted_at: datetime
    source: SourceReference = field(default_factory=SourceReference)
    tool: str | None = None
    tool_version: str | None = None
    recipe: dict[str, str] | None = None  # additive: {name, sha256} of the recipe that ran
    mapping: dict[str, Any] | None = None  # additive: {project, rev, sha256} that was applied
    schema_version: int = MANIFEST_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.version < 1:
            raise ContractError("manifest.version must be >= 1")
        if self.row_count < 0:
            raise ContractError("manifest.row_count must be >= 0")
        paths = [f.path for f in self.files]
        if len(paths) != len(set(paths)):
            raise ContractError("manifest.files: duplicate paths")

    @property
    def size_bytes(self) -> int:
        return sum(f.bytes for f in self.files)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema_version": self.schema_version,
            "dataset": self.dataset,
            "dataset_id": self.dataset_id,
            "version": self.version,
            "version_id": self.version_id,
            "run_id": self.run_id,
        }
        if self.tool is not None:
            out["tool"] = self.tool
        if self.tool_version is not None:
            out["tool_version"] = self.tool_version
        if self.recipe is not None:
            out["recipe"] = dict(self.recipe)
        if self.mapping is not None:
            out["mapping"] = dict(self.mapping)
        out.update(
            {
                "source": self.source.to_dict(),
                "format": self.format,
                "row_count": self.row_count,
                "size_bytes": self.size_bytes,
                "extracted_at": format_timestamp(self.extracted_at),
                "columns": [c.to_dict() for c in self.columns],
                "files": [f.to_dict() for f in self.files],
            }
        )
        return out

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: Any) -> DatasetManifest:
        where = "manifest"
        data = as_mapping(data, where)
        check_schema_version(data, MANIFEST_SCHEMA_VERSION, where)
        files = tuple(
            ManifestFile.from_dict(f, f"{where}.files[{i}]")
            for i, f in enumerate(require(data, "files", list, where))
        )
        manifest = cls(
            dataset=require(data, "dataset", str, where),
            dataset_id=require(data, "dataset_id", str, where),
            version=require(data, "version", int, where),
            version_id=require(data, "version_id", str, where),
            run_id=require(data, "run_id", str, where),
            tool=optional(data, "tool", str, where),
            tool_version=optional(data, "tool_version", str, where),
            recipe=optional(data, "recipe", dict, where),
            mapping=optional(data, "mapping", dict, where),
            source=SourceReference.from_dict(optional(data, "source", dict, where, default={})),
            format=require(data, "format", str, where),
            row_count=require(data, "row_count", int, where),
            extracted_at=parse_timestamp(require(data, "extracted_at", str, where), where),
            columns=tuple(
                ColumnSchema.from_dict(c, f"{where}.columns[{i}]")
                for i, c in enumerate(require(data, "columns", list, where))
            ),
            files=files,
        )
        declared = optional(data, "size_bytes", int, where)
        if declared is not None and declared != manifest.size_bytes:
            raise ContractError(
                f"{where}.size_bytes: {declared} does not match "
                f"the sum of file sizes ({manifest.size_bytes})"
            )
        return manifest

    @classmethod
    def from_json(cls, text: str) -> DatasetManifest:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ContractError(f"manifest: invalid JSON: {exc}") from exc
        return cls.from_dict(data)

    @classmethod
    def load(cls, path: Path) -> DatasetManifest:
        return cls.from_json(path.read_text(encoding="utf-8"))

    def write(self, directory: Path) -> Path:
        target = directory / MANIFEST_FILENAME
        target.write_text(self.to_json() + "\n", encoding="utf-8")
        return target

    def verify(self, directory: Path) -> list[str]:
        """Check files under `directory` against the manifest. Returns problems (empty = ok)."""
        problems: list[str] = []
        for entry in self.files:
            full = directory / entry.path
            if not full.is_file():
                problems.append(f"{entry.path}: missing")
                continue
            size = full.stat().st_size
            if size != entry.bytes:
                problems.append(f"{entry.path}: size {size} != {entry.bytes}")
            elif sha256_file(full) != entry.sha256:
                problems.append(f"{entry.path}: checksum mismatch")
        return problems
