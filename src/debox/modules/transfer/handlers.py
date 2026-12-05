"""``transfer.*``: test a transport, list remote files, fetch them into a storage scope.

``transfer.fetch`` writes each file as ``<name>.part`` and renames it when complete and
of the listed size, then appends ``{remote_id, size, modified, path, sha256}`` to the
scope's ``fetched.jsonl``. ``skip_fetched`` skips entries already fetched unchanged
(same id, size and modified time, file still there). ``max_files`` / ``max_bytes``
bound a run; hitting either makes it ``partial`` with ``TRUNCATED``. The scope stays
``open`` until the user marks it done.
"""

from __future__ import annotations

import json
import shutil
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from debox.connectors import ConnectorHandler, ProfileResolver
from debox.contracts import ErrorCategory, Issue, Status
from debox.contracts.manifest import sha256_file
from debox.modules.database.reports import FAILED, PASSED, SKIPPED
from debox.runtime import HandlerError, Outcome, Request
from debox.storage import StorageProvider

from .adapter import FETCH, LIST, PROBE, RemoteEntry, TransportRegistry

if TYPE_CHECKING:
    from debox.runtime import Dispatcher

FETCHED_LOG = "fetched.jsonl"
LIST_SHOWN = 1000


class TransferHandler(ConnectorHandler):
    kind = "transport"

    def __init__(
        self,
        adapters: TransportRegistry,
        profiles: ProfileResolver | None = None,
        storage: StorageProvider | None = None,
    ) -> None:
        super().__init__(adapters, profiles)
        self._storage = storage or StorageProvider()

    def _guarded(self, adapter, settings, call):
        """Run ``call()``; driver errors become classified ``HandlerError``s."""
        try:
            return call()
        except HandlerError:
            raise
        except Exception as exc:  # noqa: BLE001 - classified by the adapter
            issue = adapter.diagnose(exc, settings).to_issue("TRANSFER_FAILED")
            raise HandlerError(issue.category, issue.code, issue.message) from exc

    def _listing(self, adapter, settings, session, params) -> list[RemoteEntry]:
        lister = adapter.capability(LIST)
        if lister is None:
            raise HandlerError(
                ErrorCategory.UNSUPPORTED,
                "UNSUPPORTED_OPERATION",
                f"Listing is not supported for platform {adapter.platform!r}.",
            )
        location, pattern = params.get("location"), params.get("pattern")
        for key, value in (("location", location), ("pattern", pattern)):
            if value is not None and not isinstance(value, str):
                raise _invalid("INVALID_PARAMS", f"{key} must be a string")
        cutoff = _since(params.get("since"))
        entries = self._guarded(adapter, settings, lambda: lister.list(session, location, pattern))
        return sorted(
            (
                e
                for e in entries
                if e.kind == "file"
                and (cutoff is None or e.modified is None or e.modified >= cutoff)
            ),
            key=lambda e: e.name,
        )


class TestHandler(TransferHandler):
    name = "transfer.test"
    safety_tier = "S1"
    capability = PROBE

    def on_handle(self, request: Request) -> Outcome:
        params = self._params(request)
        adapter, probe = self._adapter(params)
        settings = self._settings(adapter, params)
        report = probe.run(settings)
        failure = report.failure
        errors = ()
        if failure is not None and failure.error is not None:
            errors = (
                failure.error.to_issue(
                    f"{failure.name.upper()}_FAILED", prefix=f"{failure.name} stage failed: "
                ),
            )
        return Outcome(
            status=Status.SUCCESS if report.ok else Status.FAILED,
            target=settings.result_target(),
            metrics={
                f"stages_{s}": sum(x.status == s for x in report.stages)
                for s in (PASSED, FAILED, SKIPPED)
            },
            warnings=tuple(report.warnings),
            errors=errors,
            report={
                "connection": settings.target(),
                "stages": [s.as_dict() for s in report.stages],
            },
        )


class ListHandler(TransferHandler):
    """Remote files (metadata only) under ``location`` matching ``pattern``."""

    name = "transfer.list"
    safety_tier = "S1"
    capability = LIST
    extra_params = frozenset({"location", "pattern", "since"})

    def on_handle(self, request: Request) -> Outcome:
        params = self._params(request)
        adapter, _ = self._adapter(params)
        settings = self._settings(adapter, params)
        session = self._guarded(adapter, settings, lambda: self._connect(adapter, settings))
        try:
            entries = self._listing(adapter, settings, session, params)
        finally:
            self._release(session)
        return Outcome(
            target=settings.result_target(),
            metrics={"files": len(entries), "bytes": sum(e.size or 0 for e in entries)},
            report={
                "connection": settings.target(),
                "truncated": len(entries) > LIST_SHOWN,
                "entries": [e.to_dict() for e in entries[:LIST_SHOWN]],
            },
        )


class FetchHandler(TransferHandler):
    """Copy matching remote files into a storage scope (default a fresh run scope)."""

    name = "transfer.fetch"
    safety_tier = "S2"  # reads file contents
    capability = FETCH
    extra_params = frozenset(
        {
            "location",
            "pattern",
            "since",
            "scope",
            "skip_fetched",
            "max_files",
            "max_bytes",
            "resume",
        }
    )

    def on_handle(self, request: Request) -> Outcome:
        params = self._params(request)
        adapter, fetcher = self._adapter(params)
        max_files = _positive(params, "max_files", 1000)
        max_bytes = _positive(params, "max_bytes", 10 * 1024**3)
        flags = {k: params.get(k, False) for k in ("skip_fetched", "resume")}
        if not all(isinstance(v, bool) for v in flags.values()):
            raise _invalid("INVALID_PARAMS", "skip_fetched and resume must be true or false")
        if params.get("scope") is not None and not isinstance(params["scope"], str):
            raise _invalid("INVALID_PARAMS", "scope must be a string")
        settings = self._settings(adapter, params)
        session = self._guarded(adapter, settings, lambda: self._connect(adapter, settings))
        try:
            entries = self._listing(adapter, settings, session, params)
            scope = self._storage.for_run(
                self.context.settings, self.name, request.run_id, params.get("scope")
            )
            log = scope.path(FETCHED_LOG)
            done = _fetched(log) if flags["skip_fetched"] else {}
            todo, skipped = [], []
            for entry in entries:
                previous = done.get(entry.id)
                if (
                    previous
                    and previous["size"] == entry.size
                    and previous["modified"] == entry.modified
                    and scope.path(previous["path"], parents=False).is_file()
                ):
                    skipped.append(entry.name)
                else:
                    todo.append(entry)
            warnings: list[Issue] = []
            if len(todo) > max_files:
                warnings.append(
                    Issue(
                        "TRUNCATED",
                        f"{len(todo)} files match; fetching the first {max_files} (max_files)",
                    )
                )
                todo = todo[:max_files]
            _check_disk(scope.root, min(sum(e.size or 0 for e in todo), max_bytes))
            fetched, failed, total = [], [], 0
            for entry in todo:
                if total >= max_bytes:
                    warnings.append(Issue("TRUNCATED", f"stopped at max_bytes={max_bytes}"))
                    break
                try:
                    record = self._one(
                        adapter, settings, session, fetcher, scope, entry, resume=flags["resume"]
                    )
                except HandlerError as exc:
                    failed.append({"name": entry.name, "code": exc.code, "message": exc.message})
                    continue
                with log.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record) + "\n")
                fetched.append(record)
                total += record["size"]
        finally:
            self._release(session)
        errors = tuple(
            Issue(f["code"], f"{f['name']}: {f['message']}", ErrorCategory.EXECUTION)
            for f in failed
        )
        if failed:
            status = Status.PARTIAL if fetched or skipped else Status.FAILED
        else:
            status = (
                Status.PARTIAL if any(w.code == "TRUNCATED" for w in warnings) else Status.SUCCESS
            )
        return Outcome(
            status=status,
            target=settings.result_target(),
            metrics={
                "files": len(fetched),
                "bytes": total,
                "skipped": len(skipped),
                "failed": len(failed),
            },
            warnings=tuple(warnings),
            errors=errors,
            report={"scope": scope.name, "fetched": fetched, "skipped": skipped, "failed": failed},
        )

    def _one(self, adapter, settings, session, fetcher, scope, entry, *, resume):
        dest = scope.path(entry.name)
        part = dest.with_name(dest.name + ".part")
        if not resume:
            part.unlink(missing_ok=True)
        self._guarded(
            adapter, settings, lambda: fetcher.fetch(session, entry, part, resume=part.exists())
        )
        size = part.stat().st_size
        if entry.size is not None and size != entry.size:
            raise HandlerError(
                ErrorCategory.EXECUTION,
                "SIZE_MISMATCH",
                f"got {size} bytes, the listing said {entry.size}; "
                "the .part file is kept for resume",
            )
        part.replace(dest)
        return {
            "remote_id": entry.id,
            "size": size,
            "modified": entry.modified,
            "path": dest.relative_to(scope.root).as_posix(),
            "sha256": sha256_file(dest),
        }


def _fetched(log) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    if log.is_file():
        for line in log.read_text(encoding="utf-8").splitlines():
            if line.strip():
                record = json.loads(line)
                out[record["remote_id"]] = record
    return out


def _check_disk(path, needed: int) -> None:
    free = shutil.disk_usage(path).free
    if needed and free < needed + 512 * 1024**2:  # keep 512 MiB spare
        raise HandlerError(
            ErrorCategory.EXECUTION,
            "DISK_BUDGET",
            f"Only {free // 2**20} MiB free; the files need {needed // 2**20} MiB "
            "plus 512 MiB spare. Free space or lower max_bytes.",
        )


def _positive(params: Mapping[str, Any], key: str, default: int) -> int:
    value = params.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise _invalid("INVALID_PARAMS", f"{key} must be a positive integer")
    return value


def register(
    dispatcher: Dispatcher,
    transports: TransportRegistry,
    profiles: ProfileResolver | None,
    storage: StorageProvider,
) -> None:
    for cls in (TestHandler, ListHandler, FetchHandler):
        dispatcher.register(
            cls.name,
            lambda cls=cls: cls(transports, profiles, storage),
            safety_tier=cls.safety_tier,
        )


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)


def _since(value) -> str | None:
    """``since`` (an age like ``7d`` or an ISO date/time) as an ISO-8601 UTC cutoff."""
    from datetime import UTC, datetime, timedelta

    from debox.storage.scope import parse_age

    if value is None:
        return None
    if not isinstance(value, str):
        raise _invalid("INVALID_PARAMS", "since must be an age (7d) or an ISO date")
    try:
        when = datetime.now(UTC) - timedelta(seconds=parse_age(value))
    except HandlerError:
        try:
            when = datetime.fromisoformat(value)
        except ValueError as exc:
            raise _invalid("INVALID_PARAMS", "since must be an age (7d) or an ISO date") from exc
        when = when.replace(tzinfo=UTC) if when.tzinfo is None else when.astimezone(UTC)
    return when.isoformat()
