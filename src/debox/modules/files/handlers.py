"""``file.inspect`` and ``file.ingest`` (S0): read files in a storage scope.

``file.inspect`` reports the format, columns, a 20-row sample and format facts.
``file.ingest`` reads one file (``path``) or a glob (``pattern``) into a new dataset
version; the manifest's ``source.files`` records ``{scope_uri, inputs: [{path, sha256}],
format, options}``. Every input must read with the same schema.
"""

from __future__ import annotations

import os
import re
import shutil
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import TYPE_CHECKING

from debox.contracts import ColumnSchema, ErrorCategory, Issue, SourceReference
from debox.contracts.manifest import sha256_file
from debox.datasets.publish import DatasetWriter, check_dataset_name, parquet_module
from debox.datasets.registry import DatasetIndexer
from debox.runtime import Handler, HandlerError, Outcome, Request
from debox.storage import StorageProvider

from . import archive
from .reader import FormatRegistry

if TYPE_CHECKING:
    from debox.runtime import Dispatcher

SAMPLE_ROWS = 20
BATCH_ROWS = 50_000


class FileHandler(Handler):
    safety_tier = "S0"
    required: frozenset[str] = frozenset({"scope"})
    optional: frozenset[str] = frozenset({"format", "options"})

    def __init__(self, formats: FormatRegistry, storage: StorageProvider | None = None) -> None:
        super().__init__()
        self._formats = formats
        self._storage = storage or StorageProvider()

    def on_handle(self, request: Request) -> Outcome:
        params = request.params
        unknown = set(params) - self.required - self.optional
        if unknown:
            raise _invalid("UNKNOWN_PARAMS", f"Not accepted: {', '.join(sorted(unknown))}")
        missing = self.required - set(params)
        if missing:
            raise _invalid("MISSING_PARAMS", f"Needs: {', '.join(sorted(missing))}")
        for key in ("scope", "path", "pattern", "format", "dataset"):
            if key in params and not isinstance(params[key], str):
                raise _invalid("INVALID_PARAMS", f"{key} must be a string")
        options = params.get("options", {})
        if not isinstance(options, Mapping):
            raise _invalid("INVALID_PARAMS", "options must be an object")
        scope = self._storage.scope(self.context.settings, params["scope"])
        self.request_run_id = request.run_id
        return self.run(scope, params, dict(options))

    @contextmanager
    def _file(self, scope, relative: str) -> Iterator:
        """A scope file, or an archive member (``a.zip!/inner/b.csv``) as a temp copy."""
        outer, sep, inner = relative.partition("!/")
        path = scope.path(outer, parents=False)
        if not path.is_file():
            raise _invalid("FILE_NOT_FOUND", f"No file {outer} in scope {scope.name}.")
        if not sep:
            yield path
            return
        with archive.member_file(path, archive.safe_name(inner), _max_unpack(scope.home)) as tmp:
            yield tmp

    def _reader(self, path, fmt, options):
        reader = self._formats.pick(path, fmt)
        unknown = set(options) - reader.options
        if unknown:
            raise _invalid(
                "UNKNOWN_OPTIONS", f"{reader.name} does not take: {', '.join(sorted(unknown))}"
            )
        return reader

    def run(self, scope, params, options) -> Outcome:
        raise NotImplementedError


class InspectHandler(FileHandler):
    name = "file.inspect"
    required = frozenset({"scope", "path"})

    def run(self, scope, params, options):
        with self._file(scope, params["path"]) as path:
            reader = self._reader(path, params.get("format"), options)
            warnings: list[Issue] = []
            described = reader.describe(path, options, warnings.append)
            rows = []
            if not isinstance(reader, archive.ArchiveReader):
                sample = next(iter(reader.batches(path, options, SAMPLE_ROWS, warnings.append)))
                rows = sample.to_pylist()[:SAMPLE_ROWS]
            size = path.stat().st_size
        return Outcome(
            warnings=tuple(_unique(warnings)),
            report={
                "path": params["path"],
                "format": reader.name,
                "bytes": size,
                **described,
                "sample": rows,
            },
        )


class IngestHandler(FileHandler):
    name = "file.ingest"
    required = frozenset({"scope", "dataset"})
    optional = frozenset({"path", "pattern", "format", "options"})

    def __init__(self, formats, storage=None, datasets: DatasetIndexer | None = None) -> None:
        super().__init__(formats, storage)
        self._datasets = datasets or DatasetIndexer()

    def run(self, scope, params, options):
        check_dataset_name(params["dataset"])
        if ("path" in params) == ("pattern" in params):
            raise _invalid("MISSING_PARAMS", "Give exactly one of path or pattern.")
        if "path" in params:
            names = [params["path"]]
        else:
            names = [
                f.relative_to(scope.root).as_posix()
                for f in scope.files(params["pattern"])
                if f.is_file() and not f.name.endswith(".part") and f.name != "fetched.jsonl"
            ]
            if not names:
                raise _invalid("NO_FILES", f"No files match {params['pattern']!r} in {scope.name}.")
        pq = parquet_module()
        warnings: list[Issue] = []
        writer = DatasetWriter(scope.home, params["dataset"], self.request_run_id)
        schema, rows, fmt, inputs = None, 0, None, []
        try:
            for n, relative in enumerate(names):
                with self._file(scope, relative) as path:
                    reader = self._reader(path, params.get("format"), options)
                    fmt = fmt or reader.name
                    inputs.append({"path": relative, "sha256": sha256_file(path)})
                    if getattr(reader, "zero_copy", False):
                        schema, count = _link(
                            pq,
                            reader,
                            path,
                            options,
                            schema,
                            relative,
                            writer.staging / f"part-{n:04d}.parquet",
                            inputs[-1]["sha256"],
                        )
                        rows += count
                        continue
                    out = None
                    try:
                        for batch in reader.batches(path, options, BATCH_ROWS, warnings.append):
                            if schema is None:
                                schema = batch.schema
                            if not batch.schema.equals(schema):
                                raise HandlerError(
                                    ErrorCategory.INVALID_INPUT,
                                    "SCHEMA_MISMATCH",
                                    f"{relative} reads with a different schema than the first file",
                                )
                            if out is None:
                                out = pq.ParquetWriter(
                                    writer.staging / f"part-{n:04d}.parquet", schema
                                )
                            out.write_batch(batch)
                            rows += batch.num_rows
                    finally:
                        if out is not None:
                            out.close()
            if schema is None:
                raise HandlerError(
                    ErrorCategory.EXECUTION, "NO_SCHEMA", f"The {fmt} reader returned no batches."
                )
            manifest, final = writer.publish(
                row_count=rows,
                columns=[ColumnSchema(f.name, str(f.type)) for f in schema],
                tool=self.name,
                source=SourceReference(
                    files={
                        "scope_uri": f"scope:{scope.name}",
                        "inputs": inputs,
                        "format": fmt,
                        "options": options,
                    }
                ),
            )
        except BaseException:
            writer.discard()
            raise
        self._datasets.index(self.context.settings, final)
        return Outcome(
            metrics={"rows": rows, "files": len(names)},
            warnings=tuple(_unique(warnings)),
            report={
                "version_id": manifest.version_id,
                "path": str(final),
                "rows": rows,
                "format": fmt,
                "inputs": inputs,
            },
        )


def _link(pq, reader, path, options, schema, relative, dest, digest):
    """Publish a Parquet input as it is: hard link (same volume) or copy, then sha check."""
    with pq.ParquetFile(path) as meta:
        own, count = meta.schema_arrow, meta.metadata.num_rows
    reader.check(path, own, options)
    if schema is not None and not own.equals(schema):
        raise HandlerError(
            ErrorCategory.INVALID_INPUT,
            "SCHEMA_MISMATCH",
            f"{relative} has a different schema than the first file",
        )
    try:
        os.link(path, dest)
    except OSError:  # another volume, or links not allowed
        shutil.copyfile(path, dest)
    if sha256_file(dest) != digest:
        raise HandlerError(
            ErrorCategory.EXECUTION,
            "INTEGRITY_FAILED",
            f"{relative} changed while it was published",
        )
    return own, count


def _unique(issues: list[Issue]) -> list[Issue]:
    seen, out = set(), []
    for issue in issues:
        if (issue.code, issue.message) not in seen:
            seen.add((issue.code, issue.message))
            out.append(issue)
    return out


def register(dispatcher: Dispatcher, formats: FormatRegistry, storage: StorageProvider) -> None:
    dispatcher.register(
        InspectHandler.name, lambda: InspectHandler(formats, storage), safety_tier="S0"
    )
    dispatcher.register(
        IngestHandler.name, lambda: IngestHandler(formats, storage), safety_tier="S0"
    )
    dispatcher.register(
        UnpackHandler.name, lambda: UnpackHandler(formats, storage), safety_tier="S0"
    )


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)


def _max_unpack(home) -> int:
    from debox.storage.handlers import _setting

    return _setting(home, "max_unpack_bytes", archive.DEFAULT_MAX_BYTES)


class UnpackHandler(FileHandler):
    """Extract an archive into a child scope (default ``<scope>/<archive stem>``)."""

    name = "file.unpack"
    required = frozenset({"scope", "path"})
    optional = frozenset({"into", "depth"})

    def run(self, scope, params, options):
        path = scope.path(params["path"], parents=False)
        if not path.is_file():
            raise _invalid("FILE_NOT_FOUND", f"No file {params['path']} in scope {scope.name}.")
        depth = params.get("depth", 1)
        if isinstance(depth, bool) or not isinstance(depth, int) or not 1 <= depth <= 5:
            raise _invalid("INVALID_PARAMS", "depth must be an integer from 1 to 5")
        into = params.get("into")
        if into is None:
            stem = path.name.lower()
            stem = stem[: -len(next((s for s in archive.SUFFIXES if stem.endswith(s)), "")) or None]
            into = f"{scope.name}/{re.sub(r'[^a-z0-9_.-]+', '-', stem).strip('.-') or 'unpacked'}"
        if not isinstance(into, str):
            raise _invalid("INVALID_PARAMS", "into must be a scope name")
        target = self._storage.scope(
            self.context.settings,
            into,
            create=True,
            purpose=self.name,
            created_by=f"{self.name} {self.request_run_id}",
        )
        target.check_writable("unpacking")
        files = archive.unpack(path, target.root, _max_unpack(scope.home), depth)
        return Outcome(metrics={"files": len(files)}, report={"scope": target.name, "files": files})
