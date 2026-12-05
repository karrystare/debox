"""Atomic publication of dataset versions (docs/proposal/analytical-workbench.md).

A writer stages files under ``<home>/datasets/.staging/``, checks them, claims the next
version number, writes ``manifest.json`` and renames the staging directory into
``<home>/datasets/<dataset>/<version_id>/``. Readers therefore see a complete version
or nothing. Versions are claimed with an exclusive ``mkdir`` so concurrent writers of
the same dataset never share a number, with no registry needed. A claim left by a
crashed run becomes a gap in the numbering and is never reused.
"""

from __future__ import annotations

import datetime as dt
import os
import re
import shutil
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from debox.contracts import (
    ColumnSchema,
    DatasetManifest,
    ErrorCategory,
    ManifestFile,
    SourceReference,
)
from debox.runtime import HandlerError
from debox.state.guard import ensure_outside_worktree
from debox.state.inventory import DATA, REBUILDABLE, StateItem

STATE_ITEMS = (
    StateItem("datasets/*/*", DATA, "dir", "published dataset versions"),
    StateItem("datasets/.staging", REBUILDABLE, "dir", "unpublished staging; discarded"),
    StateItem("datasets/*/.claims/*", REBUILDABLE, "dir", "version number claims"),
)

DATASET_NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,99}$")
STAGING_DIR = ".staging"
CLAIMS_DIR = ".claims"


def check_dataset_name(dataset: str) -> None:
    if not DATASET_NAME.match(dataset):
        raise HandlerError(
            ErrorCategory.INVALID_INPUT,
            "BAD_DATASET_NAME",
            "Dataset names are 1-100 characters of lowercase a-z, 0-9, '_', '.' or '-', "
            "starting with a letter or digit.",
        )


class DatasetWriter:
    """Stages one dataset version. Call ``publish`` once, or ``discard`` on failure."""

    def __init__(self, home: Path, dataset: str, run_id: str) -> None:
        check_dataset_name(dataset)
        self.root = ensure_outside_worktree(Path(home)) / "datasets"
        self.dataset = dataset
        self.run_id = run_id
        self.staging: Path | None = self.root / STAGING_DIR / f"{dataset}--{run_id}"
        self.staging.mkdir(parents=True)

    def publish(
        self,
        *,
        row_count: int,
        columns: Iterable[ColumnSchema],
        source: SourceReference | None = None,
        fmt: str = "parquet",
        tool: str | None = None,
        tool_version: str | None = None,
        extracted_at: dt.datetime | None = None,
        recipe: dict[str, str] | None = None,
        mapping: dict[str, Any] | None = None,
    ) -> tuple[DatasetManifest, Path]:
        """Validate the staged files and make them a published version."""
        staging = self._staging()
        files = sorted(p.relative_to(staging).as_posix() for p in staging.rglob("*") if p.is_file())
        if fmt == "parquet":
            rows = _parquet_rows(staging, files)
            if rows != row_count:
                raise HandlerError(
                    ErrorCategory.EXECUTION,
                    "ROW_COUNT_MISMATCH",
                    f"Staged files hold {rows} rows but {row_count} were expected.",
                )
        version = self._claim_version()
        manifest = DatasetManifest(
            dataset=self.dataset,
            dataset_id=self.dataset,
            version=version,
            version_id=f"{self.dataset}-v{version}-{self.run_id[:8]}",
            run_id=self.run_id,
            format=fmt,
            files=tuple(ManifestFile.from_path(staging, f) for f in files),
            row_count=row_count,
            columns=tuple(columns),
            extracted_at=extracted_at or dt.datetime.now(dt.UTC),
            source=source or SourceReference(),
            tool=tool,
            tool_version=tool_version,
            recipe=recipe,
            mapping=mapping,
        )
        manifest.write(staging)
        _fsync_tree(staging)  # files and manifest are durable before they become visible
        final = self.root / self.dataset / manifest.version_id
        os.rename(staging, final)  # same filesystem; fails rather than overwrite
        _fsync_dir(final.parent)
        self.staging = None
        return manifest, final

    def discard(self) -> None:
        staging, self.staging = self.staging, None
        if staging is not None and staging.exists():
            shutil.rmtree(staging, ignore_errors=True)

    def _staging(self) -> Path:
        if self.staging is None:
            raise RuntimeError("DatasetWriter has already published or been discarded")
        return self.staging

    def _claim_version(self) -> int:
        claims = self.root / self.dataset / CLAIMS_DIR
        claims.mkdir(parents=True, exist_ok=True)
        n = 1 + max((int(p.name) for p in claims.iterdir() if p.name.isdigit()), default=0)
        while True:
            try:
                (claims / str(n)).mkdir()  # exclusive: exactly one writer wins each number
                return n
            except FileExistsError:
                n += 1


def parquet_module():
    """``pyarrow.parquet``, or ``DRIVER_MISSING`` when the 'data' extra is not installed."""
    try:
        import pyarrow.parquet as pq
    except ImportError as exc:
        raise HandlerError(
            ErrorCategory.UNSUPPORTED,
            "DRIVER_MISSING",
            "Parquet datasets need pyarrow: install the 'data' extra (uv sync --extra data).",
        ) from exc
    return pq


def _parquet_rows(staging: Path, files: list[str]) -> int:
    pq = parquet_module()
    return sum(
        pq.ParquetFile(staging / f).metadata.num_rows for f in files if f.endswith(".parquet")
    )


def _fsync_tree(root: Path) -> None:
    for path in root.rglob("*"):
        if path.is_file():
            # r+b: Windows fsync (FlushFileBuffers) needs a writable handle; nothing is written.
            with path.open("r+b") as fh:
                os.fsync(fh.fileno())
    _fsync_dir(root)


def _fsync_dir(path: Path) -> None:
    if os.name == "nt":  # Windows cannot open a directory for fsync
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
