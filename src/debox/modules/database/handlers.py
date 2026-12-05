"""Engine-neutral database handlers: ``db.connection_test``, ``db.permissions``,
``db.catalog``, ``db.extract`` and ``db.ddl``.

Every call runs through the Dispatcher (see CLAUDE.md). Handlers receive the
``AdapterRegistry`` by constructor injection and pick the adapter named by the
request's ``platform`` param, so adding an engine means registering an adapter,
not writing new handlers.

Request params: ``platform`` (required) plus the adapter's connection params
(for Oracle: ``dsn``, ``host``, ``port``, ``service_name``, ``user``,
``password_env``, ``timeout``, ``profile``; PostgreSQL takes ``database`` instead of
``service_name``). ``db.permissions`` also takes
``tables``, ``routines`` and ``required_privileges`` (lists of strings).
``db.catalog`` takes ``schemas`` (list of strings; default every visible user
schema) and ``output`` (snapshot directory; default
``$DEBOX_HOME/artifacts/catalog/<run_id>``, with ``DEBOX_HOME`` defaulting to
``~/.debox``). ``db.extract`` params are listed on ``ExtractHandler``.

With a ``ProfileResolver`` injected (the vault, by default), ``profile`` names a saved
connection profile whose params sit under the explicit ones; ``platform`` may then be
omitted.

Passwords are never params: adapters read them from an environment variable or a
terminal prompt.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import shutil
import threading
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, Protocol

from debox.contracts import Artifact, ErrorCategory, Issue, SourceReference, Status
from debox.contracts.catalog import COLLECTED, DENIED, SNAPSHOT_FILENAME, UNSUPPORTED
from debox.datasets.publish import DatasetWriter, check_dataset_name, parquet_module
from debox.runtime import Handler, HandlerContext, HandlerError, Outcome, Request
from debox.state import paths
from debox.state.guard import ensure_outside_worktree
from debox.storage.scope import parse_age

from . import cache
from .adapter import (
    CATALOG,
    CONNECTION_TEST,
    DDL,
    EXTRACT,
    PERMISSIONS,
    AdapterRegistry,
    DatabaseAdapter,
    ExtractPlan,
    UnsupportedColumnsError,
)
from .catalog import OutputExistsError, SnapshotWriter
from .ddl import ddl_path, order_objects
from .reports import FAILED, PASSED, SKIPPED

if TYPE_CHECKING:
    from debox.runtime import Dispatcher


class ProfileResolver(Protocol):
    """Looks up a stored connection profile (``debox.vault``) and records its use."""

    def resolve(
        self, settings: Mapping[str, Any], ref: str, *, operation: str, run_id: str | None
    ) -> Any:
        """An object with ``name``, ``platform``, ``params`` and ``secret_ref``."""
        ...

    def secret(self, ref: str) -> str:
        """The secret behind ``secret_ref``; raises ``HandlerError`` if unavailable."""
        ...


class DatasetIndexHook(Protocol):
    """Indexes a just-published dataset version (``debox.datasets.registry``)."""

    def index(self, settings: Mapping[str, Any], directory: Path) -> None: ...

    def versions(self, settings: Mapping[str, Any], dataset: str) -> list[dict[str, Any]]: ...


class ProfileParams(dict):
    """Merged request params. Profile facts ride along as attributes, never as params."""

    secret_ref: str | None = None
    profile_id: str | None = None
    classification: str | None = None


def register(
    dispatcher: Dispatcher,
    adapters: AdapterRegistry,
    profiles: ProfileResolver | None = None,
    datasets: DatasetIndexHook | None = None,
) -> None:
    for cls in (
        ConnectionTestHandler,
        PermissionsHandler,
        CatalogHandler,
        ExtractHandler,
        DdlHandler,
    ):
        dispatcher.register(
            cls.name,
            lambda cls=cls: cls(adapters, profiles, datasets),
            safety_tier=cls.safety_tier,
        )
    from .catalog_diff import CatalogDiffHandler

    dispatcher.register(
        CatalogDiffHandler.name,
        lambda: CatalogDiffHandler(datasets),
        safety_tier=CatalogDiffHandler.safety_tier,
    )


class DatabaseHandler(Handler):
    """Shared lifecycle for database handlers.

    State tracked across the lifecycle: the injected adapters and every connection
    this handler has open. Connections are closed at the end of each request and,
    if a request was interrupted, by ``on_shutdown``.
    """

    capability: ClassVar[str]
    extra_params: ClassVar[frozenset[str]] = frozenset()

    def __init__(
        self,
        adapters: AdapterRegistry,
        profiles: ProfileResolver | None = None,
        datasets: DatasetIndexHook | None = None,
    ) -> None:
        super().__init__()
        self._adapters = adapters
        self._profiles = profiles
        self._datasets = datasets
        self._connections: list[Any] = []
        self._connections_lock = threading.Lock()

    @property
    def open_connections(self) -> int:
        return len(self._connections)

    def on_init(self, context: HandlerContext) -> None:
        if not any(a.capability(self.capability) for a in self._adapters):
            raise HandlerError(
                ErrorCategory.UNSUPPORTED,
                "NO_ADAPTER",
                f"No registered database adapter supports {self.name}.",
            )

    def on_shutdown(self) -> None:
        with self._connections_lock:
            connections, self._connections = self._connections, []
        for connection in connections:
            with contextlib.suppress(Exception):
                connection.close()

    # -- helpers for subclasses -------------------------------------------------------

    def _params(self, request: Request) -> Mapping[str, Any]:
        """Request params with a ``profile`` expanded: stored params under explicit ones.

        Without a resolver, ``profile`` is only a label for the result's target.
        """
        params, ref = request.params, request.params.get("profile")
        if self._profiles is None or ref is None:
            return params
        if not isinstance(ref, str):
            raise HandlerError(
                ErrorCategory.INVALID_INPUT, "INVALID_PARAMS", "profile must be a string"
            )
        profile = self._profiles.resolve(
            self.context.settings, ref, operation=self.name, run_id=request.run_id
        )
        platform = params.get("platform", profile.platform)
        if platform != profile.platform:
            raise HandlerError(
                ErrorCategory.INVALID_INPUT,
                "PROFILE_PLATFORM_MISMATCH",
                f"Profile {profile.name!r} is for {profile.platform!r}, not {platform!r}.",
            )
        merged = ProfileParams(
            {**profile.params, **params, "platform": platform, "profile": profile.name}
        )
        if "password_env" not in params:  # an explicit env var wins over the keyring
            merged.secret_ref = profile.secret_ref
        merged.profile_id = getattr(profile, "id", None)
        merged.classification = getattr(profile, "classification", None)
        return merged

    def _adapter(self, params: Mapping[str, Any]) -> tuple[DatabaseAdapter, Any]:
        """Resolve the adapter and its capability component, then check the driver."""
        platform = params.get("platform")
        if platform is not None and not isinstance(platform, str):
            raise HandlerError(
                ErrorCategory.INVALID_INPUT, "INVALID_PARAMS", "platform must be a string"
            )
        adapter = self._adapters.get(platform)
        component = adapter.capability(self.capability)
        if component is None:
            raise HandlerError(
                ErrorCategory.UNSUPPORTED,
                "UNSUPPORTED_OPERATION",
                f"{self.name} is not supported for platform {adapter.platform!r}.",
            )
        unknown = set(params) - {"platform"} - adapter.connection_params - self.extra_params
        if unknown:
            raise HandlerError(
                ErrorCategory.INVALID_INPUT,
                "UNKNOWN_PARAMS",
                f"{self.name} does not accept: {', '.join(sorted(unknown))}",
            )
        adapter.check_driver()
        return adapter, component

    def _settings(self, adapter: DatabaseAdapter, params: Mapping[str, Any]) -> Any:
        connection_params = {k: v for k, v in params.items() if k in adapter.connection_params}
        secret_ref = getattr(params, "secret_ref", None)
        if secret_ref is None or self._profiles is None:
            return adapter.resolve_settings(connection_params)
        return adapter.resolve_settings(connection_params, secret=self._profiles.secret(secret_ref))

    def _connect(self, adapter: DatabaseAdapter, settings: Any) -> Any:
        connection = adapter.connect(settings)
        with self._connections_lock:
            self._connections.append(connection)
        return connection

    def _index(self, directory: Path) -> tuple[Issue, ...]:
        """Index a published version; a failure leaves it on disk for ``dataset rebuild``."""
        if self._datasets is None:
            return ()
        try:
            self._datasets.index(self.context.settings, directory)
        except Exception as exc:  # noqa: BLE001 - the version is published either way
            return (
                Issue(
                    "INDEX_FAILED",
                    f"Published, but not indexed ({type(exc).__name__}); "
                    "run `debox dataset rebuild`.",
                ),
            )
        return ()

    def _home(self) -> Path:
        return paths.home(self.context.settings)

    def _release(self, connection: Any) -> None:
        with self._connections_lock:
            if connection in self._connections:
                self._connections.remove(connection)
        with contextlib.suppress(Exception):
            connection.close()


class ConnectionTestHandler(DatabaseHandler):
    name = "db.connection_test"
    safety_tier = "S1"  # metadata reads only
    capability = CONNECTION_TEST

    def on_handle(self, request: Request) -> Outcome:
        params = self._params(request)
        adapter, probe = self._adapter(params)
        settings = self._settings(adapter, params)
        report = probe.run(settings)

        metrics: dict[str, int | float] = {
            f"stages_{state}": sum(s.status == state for s in report.stages)
            for state in (PASSED, FAILED, SKIPPED)
        }
        for name in ("login", "round_trip"):
            stage = report.find(name)
            if stage is not None and stage.status == PASSED:
                metrics[f"{name}_ms"] = round(stage.duration_ms, 2)

        errs: tuple[Issue, ...] = ()
        failure = report.failure
        if failure is not None and failure.error is not None:
            errs = (
                failure.error.to_issue(
                    f"{failure.name.upper()}_FAILED", prefix=f"{failure.name} stage failed: "
                ),
            )
        return Outcome(
            status=Status.SUCCESS if report.ok else Status.FAILED,
            target=settings.result_target(),
            metrics=metrics,
            warnings=tuple(report.warnings),
            errors=errs,
            report={
                "connection": settings.target(),
                "stages": [s.as_dict() for s in report.stages],
            },
        )


class PermissionsHandler(DatabaseHandler):
    name = "db.permissions"
    safety_tier = "S1"  # metadata reads only
    capability = PERMISSIONS
    extra_params = frozenset({"tables", "routines", "required_privileges"})

    def on_handle(self, request: Request) -> Outcome:
        params = self._params(request)
        adapter, inspector = self._adapter(params)
        try:
            requirements = inspector.parse_requirements(
                _strings(params, "tables"),
                _strings(params, "routines"),
                _strings(params, "required_privileges"),
            )
        except ValueError as exc:
            raise HandlerError(
                ErrorCategory.INVALID_INPUT, "INVALID_REQUIREMENT", str(exc)
            ) from exc
        settings = self._settings(adapter, params)
        target = settings.result_target()

        try:
            connection = self._connect(adapter, settings)
        except Exception as exc:  # noqa: BLE001 - classified by the adapter
            diagnosis = adapter.diagnose(exc, settings)
            return Outcome(
                status=Status.FAILED,
                target=target,
                errors=(diagnosis.to_issue("LOGIN_FAILED", prefix="login failed: "),),
            )
        try:
            report = inspector.collect(connection, requirements)
        except Exception as exc:  # noqa: BLE001
            diagnosis = adapter.diagnose(exc, settings)
            return Outcome(
                status=Status.FAILED,
                target=target,
                errors=(diagnosis.to_issue("COLLECTION_FAILED"),),
            )
        finally:
            self._release(connection)

        counts = report.counts()
        metrics: dict[str, int | float] = {
            "roles": len(report.roles),
            "session_privileges": len(report.session_privileges),
            "object_privileges": len(report.object_privileges),
            **{f"capabilities_{k}": v for k, v in counts.items()},
            "missing": len(report.missing),
        }
        warnings = tuple(
            Issue("COLLECTION_ERROR", f"{e['source']}: {e['message']}")
            for e in report.collection_errors
        ) + tuple(report.warnings)
        errs = tuple(
            Issue(
                "MISSING_PRIVILEGE",
                f"Missing {m['privilege']}" + (f" on {m['object']}" if "object" in m else ""),
                ErrorCategory.PERMISSION,
            )
            for m in report.missing
        )
        if errs:
            status = Status.FAILED
        elif report.collection_errors:
            status = Status.PARTIAL
        else:
            status = Status.SUCCESS
        return Outcome(
            status=status,
            target=target,
            metrics=metrics,
            warnings=warnings,
            errors=errs,
            report={"connection": settings.target(), **report.as_dict()},
        )


class CatalogHandler(DatabaseHandler):
    """Collect a normalized catalog snapshot.

    Besides connections, it tracks the snapshot being written: an interrupted run's
    staging directory is removed on shutdown, so no partial snapshot is left behind.
    """

    name = "db.catalog"
    safety_tier = "S1"  # metadata reads only
    capability = CATALOG
    extra_params = frozenset({"schemas", "output"})

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._writer: SnapshotWriter | None = None

    def on_shutdown(self) -> None:
        super().on_shutdown()
        writer, self._writer = self._writer, None
        if writer is not None:
            writer.discard()

    def on_handle(self, request: Request) -> Outcome:
        params = self._params(request)
        adapter, collector = self._adapter(params)
        try:
            schemas = collector.parse_schemas(_strings(params, "schemas"))
        except ValueError as exc:
            raise HandlerError(ErrorCategory.INVALID_INPUT, "INVALID_SCHEMA", str(exc)) from exc
        destination = self._destination(params.get("output"), request.run_id)
        writer = SnapshotWriter(destination)
        try:
            writer.check_destination()
        except OutputExistsError as exc:
            raise HandlerError(ErrorCategory.INVALID_INPUT, "OUTPUT_EXISTS", str(exc)) from exc
        settings = self._settings(adapter, params)
        target = settings.result_target()
        collected_at = datetime.now(UTC)

        try:
            connection = self._connect(adapter, settings)
        except Exception as exc:  # noqa: BLE001 - classified by the adapter
            diagnosis = adapter.diagnose(exc, settings)
            return Outcome(
                status=Status.FAILED,
                target=target,
                errors=(diagnosis.to_issue("LOGIN_FAILED", prefix="login failed: "),),
            )
        try:
            collection = collector.collect(connection, schemas)
        except Exception as exc:  # noqa: BLE001
            diagnosis = adapter.diagnose(exc, settings)
            return Outcome(
                status=Status.FAILED,
                target=target,
                errors=(diagnosis.to_issue("COLLECTION_FAILED"),),
            )
        finally:
            self._release(connection)

        self._writer = writer
        try:
            snapshot = writer.write(
                collection,
                run_id=request.run_id,
                tool=self.name,
                tool_version=self.version,
                target=target,
                collected_at=collected_at,
            )
        except OSError as exc:
            writer.discard()
            raise HandlerError(
                ErrorCategory.EXECUTION,
                "OUTPUT_FAILED",
                f"Could not write the snapshot: {type(exc).__name__}",
            ) from exc
        finally:
            self._writer = None

        metrics: dict[str, int | float] = {f"{d.name}_rows": d.rows for d in snapshot.datasets}
        metrics["schemas"] = len(collection.scope.get("schemas", []))
        metrics["collection_errors"] = len(collection.collection_errors)
        warnings = tuple(
            Issue("COLLECTION_ERROR", f"{e['dataset']}: {e['source']}: {e['message']}")
            for e in collection.collection_errors
        ) + tuple(collection.warnings)

        objects = snapshot.coverage_of("objects")
        if objects is None or objects.status == DENIED:
            status = Status.FAILED
            errs: tuple[Issue, ...] = (
                Issue(
                    "CATALOG_UNAVAILABLE",
                    "The object inventory could not be read; see collection errors.",
                    ErrorCategory.PERMISSION,
                ),
            )
        else:
            errs = ()
            incomplete = any(
                c.status != COLLECTED for c in snapshot.coverage if c.status != UNSUPPORTED
            )
            status = Status.PARTIAL if incomplete else Status.SUCCESS

        artifacts = (Artifact("catalog_snapshot", "json", SNAPSHOT_FILENAME),) + tuple(
            Artifact("catalog_dataset", snapshot.format, d.file.path) for d in snapshot.datasets
        )
        return Outcome(
            status=status,
            target=target,
            metrics=metrics,
            warnings=warnings,
            errors=errs,
            artifacts=artifacts,
            report={
                "connection": settings.target(),
                "output": str(destination),
                "snapshot_id": snapshot.snapshot_id,
                "scope": snapshot.scope,
                "system": snapshot.system,
                "datasets": {d.name: d.rows for d in snapshot.datasets},
                "coverage": [c.to_dict() for c in snapshot.coverage],
                "collection_errors": list(snapshot.collection_errors),
            },
        )

    def _destination(self, output: Any, run_id: str) -> Path:
        if output is not None:
            if not isinstance(output, str | os.PathLike) or not str(output):
                raise HandlerError(
                    ErrorCategory.INVALID_INPUT, "INVALID_PARAMS", "output must be a path"
                )
            return ensure_outside_worktree(Path(output).expanduser().resolve())
        return self._home() / "artifacts" / "catalog" / run_id


class ExtractHandler(DatabaseHandler):
    """Extract a table or query into a new, immutable Parquet dataset version.

    Params: ``dataset`` (name), exactly one of ``table`` (``OWNER.NAME``) or ``sql``,
    ``where`` (table only; values go in ``binds``), ``binds`` (name to scalar),
    ``columns`` / ``exclude_columns``, limits ``max_rows`` (default 1,000,000),
    ``max_bytes`` (in-memory Arrow bytes, default 2 GiB) and ``batch_size``,
    ``number_as`` / ``number_scale`` / ``call_timeout`` (passed to the reader),
    ``run_date`` (recorded in the manifest) and ``dry_run`` (plan only, no rows).

    The version lands under ``$DEBOX_HOME/datasets/<dataset>/``. Hitting a limit
    publishes what was read and makes the result ``partial`` with ``TRUNCATED``.
    Bind values are never stored: the manifest keeps a hash of the SQL only.
    """

    name = "db.extract"
    safety_tier = "S2"  # reads row data and writes local datasets
    capability = EXTRACT
    extra_params = frozenset(
        {
            "dataset",
            "table",
            "sql",
            "where",
            "binds",
            "columns",
            "exclude_columns",
            "max_rows",
            "max_bytes",
            "batch_size",
            "number_as",
            "number_scale",
            "call_timeout",
            "run_date",
            "dry_run",
            "reuse",
            "ttl",
            "freshness_sql",
            "verify",
        }
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._writer: DatasetWriter | None = None
        self._fetching: tuple[Any, Any] | None = None  # (reader, connection)

    def on_shutdown(self) -> None:
        fetching, self._fetching = self._fetching, None
        if fetching is not None:  # interrupted mid-fetch: stop the statement first
            with contextlib.suppress(Exception):
                fetching[0].cancel(fetching[1])
        super().on_shutdown()
        writer, self._writer = self._writer, None
        if writer is not None:
            writer.discard()

    def on_handle(self, request: Request) -> Outcome:
        params = self._params(request)
        adapter, reader = self._adapter(params)
        spec = _extract_spec(params)
        home = ensure_outside_worktree(self._home())
        if not spec["dry_run"]:
            _check_disk_budget(home, spec["max_bytes"])
        settings = self._settings(adapter, params)
        target = settings.result_target()

        try:
            connection = self._connect(adapter, settings)
        except Exception as exc:  # noqa: BLE001 - classified by the adapter
            diagnosis = adapter.diagnose(exc, settings)
            return Outcome(
                status=Status.FAILED,
                target=target,
                errors=(diagnosis.to_issue("LOGIN_FAILED", prefix="login failed: "),),
            )
        try:
            try:
                plan = _plan(reader, connection, spec)
            except UnsupportedColumnsError as exc:
                raise HandlerError(
                    ErrorCategory.UNSUPPORTED, "UNSUPPORTED_COLUMN_TYPE", str(exc)
                ) from exc
            except HandlerError:
                raise
            except ValueError as exc:
                raise HandlerError(
                    ErrorCategory.INVALID_INPUT, "INVALID_EXTRACT", str(exc)
                ) from exc
            except Exception as exc:  # noqa: BLE001
                diagnosis = adapter.diagnose(exc, settings)
                return Outcome(
                    status=Status.FAILED,
                    target=target,
                    errors=(diagnosis.to_issue("PLAN_FAILED"),),
                )
            if spec["dry_run"]:
                return Outcome(
                    status=Status.SUCCESS,
                    target=target,
                    warnings=plan.warnings,
                    report={
                        "dry_run": True,
                        "dataset": spec["dataset"],
                        "destination": str(home / "datasets" / spec["dataset"]),
                        "sql": plan.sql,
                        "bind_names": sorted(plan.binds),
                        "limit_pushed_down": plan.limit_pushed_down,
                        "max_rows": spec["max_rows"],
                        "max_bytes": spec["max_bytes"],
                        "columns": [c.to_dict() for c in plan.columns],
                    },
                )
            spec["cache"] = self._cache_parts(adapter, params, spec, plan)
            if spec["freshness_sql"] is not None:
                spec["cache"]["freshness"] = self._freshness(
                    adapter, settings, reader, connection, spec
                )
            if spec["reuse"]:
                hit = self._reuse(spec, plan, target)
                if hit is not None:
                    return hit
            return self._extract(request, adapter, settings, reader, connection, plan, spec, home)
        finally:
            self._release(connection)

    def _cache_parts(self, adapter, params, spec, plan) -> dict[str, Any]:
        parts = cache.components(
            platform=adapter.platform,
            profile_id=getattr(params, "profile_id", None),
            user=params.get("user"),
            classification=getattr(params, "classification", None),
            extractor={"debox": self.version, "driver": adapter.driver_version()},
            sql=plan.sql,
            binds=plan.binds,
            options={
                "max_rows": spec["max_rows"],
                "max_bytes": spec["max_bytes"],
                "run_date": spec["run_date"],
                **{k: v for k, v in spec["options"].items() if k != "call_timeout"},
            },
        )
        return {"key": cache.key_of(parts), "components": parts}

    def _freshness(self, adapter, settings, reader, connection, spec) -> dict[str, Any]:
        """Run the freshness probe (no binds) and keep its first value, as text."""
        sql = spec["freshness_sql"]
        try:
            probe = reader.plan_query(connection, sql, binds={}, options={})
            batches = reader.batches(connection, probe, 1)
            with contextlib.closing(batches):
                first = next(iter(batches), None)
        except Exception as exc:  # noqa: BLE001
            raise HandlerError(
                ErrorCategory.EXECUTION,
                "FRESHNESS_FAILED",
                adapter.diagnose(exc, settings).to_issue("FRESHNESS_FAILED").message,
            ) from exc
        value = None
        if first is not None and first.num_rows and first.num_columns:
            value = first.column(0)[0].as_py()
        return {"sql_hash": hashlib.sha256(sql.encode()).hexdigest(), "value": str(value)}

    def _reuse(self, spec, plan, target) -> Outcome | None:
        """An outcome for a reusable version, or ``None`` with ``spec['reuse_miss']`` set."""
        info = spec["cache"]
        versions = (
            self._datasets.versions(self.context.settings, spec["dataset"])
            if self._datasets is not None
            else []
        )
        manifest, directory, reason = cache.find(
            versions,
            key=info["key"],
            parts=info["components"],
            ttl=spec["ttl"],
            columns=plan.columns,
            verify=spec["verify"],
        )
        stored = (manifest.source.cache or {}).get("freshness") if manifest else None
        if manifest is not None and "freshness" in info and stored != info["freshness"]:
            reason = "SOURCE_CHANGED" if stored else "NO_FRESHNESS_RECORDED"
            manifest = None
        if manifest is None:
            spec["reuse_miss"] = reason
            return None
        return Outcome(
            status=Status.SUCCESS,
            target=target,
            metrics={"rows": manifest.row_count, "columns": len(manifest.columns)},
            artifacts=(
                Artifact(
                    "dataset", "parquet", f"datasets/{manifest.dataset}/{manifest.version_id}"
                ),
            ),
            report={
                "dataset": manifest.dataset,
                "version": manifest.version,
                "version_id": manifest.version_id,
                "path": str(directory),
                "row_count": manifest.row_count,
                "truncated": False,
                "columns": [c.to_dict() for c in manifest.columns],
                "cache": {"requested": True, "hit": True, "key": info["key"], "reason": None},
            },
        )

    def _extract(self, request, adapter, settings, reader, connection, plan, spec, home):
        target = settings.result_target()
        pq = parquet_module()
        import pyarrow as pa  # present whenever pyarrow.parquet is

        writer = DatasetWriter(home, spec["dataset"], request.run_id)
        self._writer = writer
        rows = nbytes = 0
        truncated = False
        failure: Issue | None = None
        try:
            sink = pq.ParquetWriter(writer.staging / "part-0000.parquet", plan.schema)
            self._fetching = (reader, connection)
            try:
                batches = reader.batches(connection, plan, spec["batch_size"])
                with contextlib.closing(batches):
                    for batch in batches:
                        if batch.schema != plan.schema:
                            batch = batch.cast(plan.schema)
                        room = spec["max_rows"] - rows
                        if batch.num_rows > room:
                            batch, truncated = batch.slice(0, room), True
                        sink.write_table(batch)
                        rows += batch.num_rows
                        nbytes += batch.nbytes
                        self.context.progress(rows=rows, arrow_bytes=nbytes)
                        if truncated:
                            break
                        if nbytes > spec["max_bytes"]:
                            truncated = True
                            break
            finally:
                self._fetching = None
                sink.close()
        except OSError as exc:  # includes Arrow I/O errors
            failure = Issue(
                "OUTPUT_FAILED",
                f"Could not write the dataset: {type(exc).__name__}",
                ErrorCategory.EXECUTION,
            )
        except pa.ArrowException as exc:
            failure = Issue(
                "SCHEMA_DRIFT",
                f"A batch did not fit the planned column types ({type(exc).__name__}); "
                "for unconstrained NUMBER columns, raise number_scale or use number_as=double.",
                ErrorCategory.EXECUTION,
            )
        except Exception as exc:  # noqa: BLE001 - classified by the adapter
            failure = adapter.diagnose(exc, settings).to_issue("EXTRACT_FAILED")
        if failure is not None:
            writer.discard()
            self._writer = None
            return Outcome(
                status=Status.FAILED, target=target, warnings=plan.warnings, errors=(failure,)
            )

        try:
            manifest, final = writer.publish(
                row_count=rows,
                columns=plan.columns,
                source=SourceReference(
                    connection=getattr(settings, "profile", None),
                    query_hash=hashlib.sha256(plan.sql.encode()).hexdigest(),
                    run_date=spec["run_date"],
                    cache={**spec["cache"], "truncated": truncated},
                ),
                tool=self.name,
                tool_version=self.version,
            )
        except OSError as exc:
            writer.discard()
            raise HandlerError(
                ErrorCategory.EXECUTION,
                "OUTPUT_FAILED",
                f"Could not publish the dataset: {type(exc).__name__}",
            ) from exc
        except HandlerError:
            writer.discard()
            raise
        finally:
            self._writer = None

        warnings = plan.warnings + self._index(final)
        if truncated:
            limit = "max_bytes" if rows < spec["max_rows"] else "max_rows"
            warnings += (
                Issue("TRUNCATED", f"Stopped at {limit}; the dataset holds the first {rows} rows."),
            )
        return Outcome(
            status=Status.PARTIAL if truncated else Status.SUCCESS,
            target=target,
            metrics={"rows": rows, "arrow_bytes": nbytes, "columns": len(plan.columns)},
            warnings=warnings,
            artifacts=(
                Artifact(
                    "dataset", "parquet", f"datasets/{manifest.dataset}/{manifest.version_id}"
                ),
            ),
            report={
                "dataset": manifest.dataset,
                "version": manifest.version,
                "version_id": manifest.version_id,
                "path": str(final),
                "row_count": rows,
                "truncated": truncated,
                "limit_pushed_down": plan.limit_pushed_down,
                "columns": [c.to_dict() for c in plan.columns],
                "cache": {
                    "requested": spec["reuse"],
                    "hit": False,
                    "key": spec["cache"]["key"],
                    "reason": spec.get("reuse_miss"),
                },
            },
        )


class DdlHandler(DatabaseHandler):
    """Export object DDL, in dependency order, as a ``sql`` dataset version.

    Params: ``schemas`` (default every visible user schema) and ``dataset`` (default
    ``ddl``). Files are ``ddl/<schema>/<type>/<name>.sql`` plus ``order.txt``, which
    lists them in an order that creates every dependency first. Objects whose DDL
    cannot be read are reported and skipped (``partial``).
    """

    name = "db.ddl"
    safety_tier = "S1"  # metadata reads only
    capability = DDL
    extra_params = frozenset({"schemas", "dataset"})

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._writer: DatasetWriter | None = None

    def on_shutdown(self) -> None:
        super().on_shutdown()
        writer, self._writer = self._writer, None
        if writer is not None:
            writer.discard()

    def on_handle(self, request: Request) -> Outcome:
        params = self._params(request)
        adapter, exporter = self._adapter(params)
        try:
            schemas = exporter.parse_schemas(_strings(params, "schemas"))
        except ValueError as exc:
            raise HandlerError(ErrorCategory.INVALID_INPUT, "INVALID_SCHEMA", str(exc)) from exc
        dataset = params.get("dataset", "ddl")
        if not isinstance(dataset, str):
            raise HandlerError(
                ErrorCategory.INVALID_INPUT, "INVALID_PARAMS", "dataset must be a string"
            )
        check_dataset_name(dataset)
        home = ensure_outside_worktree(self._home())
        settings = self._settings(adapter, params)
        target = settings.result_target()

        try:
            connection = self._connect(adapter, settings)
        except Exception as exc:  # noqa: BLE001 - classified by the adapter
            diagnosis = adapter.diagnose(exc, settings)
            return Outcome(
                status=Status.FAILED,
                target=target,
                errors=(diagnosis.to_issue("LOGIN_FAILED", prefix="login failed: "),),
            )
        failed: list[tuple[Any, Issue]] = []
        try:
            try:
                objects, edges = exporter.list_objects(connection, schemas)
            except Exception as exc:  # noqa: BLE001
                diagnosis = adapter.diagnose(exc, settings)
                return Outcome(
                    status=Status.FAILED,
                    target=target,
                    errors=(diagnosis.to_issue("LISTING_FAILED"),),
                )
            ordered, cycles = order_objects(objects, edges)
            writer = DatasetWriter(home, dataset, request.run_id)
            self._writer = writer
            written: list[str] = []
            for obj in ordered:
                try:
                    text = exporter.ddl(connection, obj)
                except Exception as exc:  # noqa: BLE001
                    failed.append((obj, adapter.diagnose(exc, settings).to_issue("DDL_FAILED")))
                    continue
                path = writer.staging / ddl_path(obj)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
                written.append(ddl_path(obj))
        except OSError as exc:
            self._discard()
            raise HandlerError(
                ErrorCategory.EXECUTION,
                "OUTPUT_FAILED",
                f"Could not write the DDL: {type(exc).__name__}",
            ) from exc
        finally:
            self._release(connection)

        warnings = tuple(
            Issue(issue.code, f"{obj}: {issue.message}", issue.category) for obj, issue in failed
        ) + tuple(
            Issue("DEPENDENCY_CYCLE", "Cycle, ordered by type and name: " + ", ".join(map(str, c)))
            for c in cycles
        )
        if failed and not written:
            self._discard()
            categories = {issue.category for _, issue in failed}
            return Outcome(
                status=Status.FAILED,
                target=target,
                warnings=warnings,
                errors=(
                    Issue(
                        "DDL_UNAVAILABLE",
                        f"None of the {len(failed)} objects' DDL could be read; see warnings.",
                        categories.pop() if len(categories) == 1 else ErrorCategory.EXECUTION,
                    ),
                ),
            )
        try:
            (writer.staging / "order.txt").write_text(
                "".join(f"{p}\n" for p in written), encoding="utf-8"
            )
            manifest, final = writer.publish(
                row_count=len(written),
                columns=(),
                fmt="sql",
                tool=self.name,
                tool_version=self.version,
            )
        except OSError as exc:
            self._discard()
            raise HandlerError(
                ErrorCategory.EXECUTION,
                "OUTPUT_FAILED",
                f"Could not publish the DDL: {type(exc).__name__}",
            ) from exc
        finally:
            self._writer = None

        warnings = (*warnings, *self._index(final))
        by_type: dict[str, int] = {}
        for path in written:
            kind = path.split("/")[2]
            by_type[kind] = by_type.get(kind, 0) + 1
        return Outcome(
            status=Status.PARTIAL if failed else Status.SUCCESS,
            target=target,
            metrics={"objects": len(written), "failed": len(failed), "cycles": len(cycles)},
            warnings=warnings,
            artifacts=(
                Artifact("ddl", "sql", f"datasets/{manifest.dataset}/{manifest.version_id}"),
            ),
            report={
                "dataset": manifest.dataset,
                "version": manifest.version,
                "version_id": manifest.version_id,
                "path": str(final),
                "objects": len(written),
                "by_type": by_type,
                "failed": [{"object": str(o), "code": i.code} for o, i in failed],
                "order_file": "order.txt",
            },
        )

    def _discard(self) -> None:
        writer, self._writer = self._writer, None
        if writer is not None:
            writer.discard()


def _strings(params: Mapping[str, Any], key: str) -> list[str]:
    value = params.get(key) or []
    if isinstance(value, str) or not all(isinstance(v, str) for v in value):
        raise HandlerError(
            ErrorCategory.INVALID_INPUT, "INVALID_PARAMS", f"{key} must be a list of strings"
        )
    return list(value)


_BIND_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_$#]*$")
_SCALARS = (str, int, float, bool, type(None))


def _extract_spec(params: Mapping[str, Any]) -> dict[str, Any]:
    """Validate ``db.extract`` params before any connection is opened."""

    def bad(message: str) -> HandlerError:
        return HandlerError(ErrorCategory.INVALID_INPUT, "INVALID_PARAMS", message)

    def text(key: str) -> str | None:
        value = params.get(key)
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise bad(f"{key} must be a non-empty string")
        return value

    def positive(key: str, default: int) -> int:
        value = params.get(key, default)
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise bad(f"{key} must be a positive integer")
        return value

    dataset, table, sql = text("dataset"), text("table"), text("sql")
    if dataset is None:
        raise bad("dataset is required")
    check_dataset_name(dataset)
    if (table is None) == (sql is None):
        raise bad("give exactly one of table or sql")
    where = text("where")
    if where is not None and table is None:
        raise bad("where applies to table extracts; put the condition in the SQL instead")
    binds = params.get("binds") or {}
    if not isinstance(binds, Mapping) or not all(
        isinstance(k, str) and _BIND_NAME.match(k) and isinstance(v, _SCALARS)
        for k, v in binds.items()
    ):
        raise bad("binds must map bind names to strings, numbers, booleans or null")
    dry_run = params.get("dry_run", False)
    if not isinstance(dry_run, bool):
        raise bad("dry_run must be true or false")
    columns = _strings(params, "columns") or None
    for flag in ("reuse", "verify"):
        if not isinstance(params.get(flag, False), bool):
            raise bad(f"{flag} must be true or false")
    ttl = text("ttl")
    return {
        "reuse": params.get("reuse", False),
        "verify": params.get("verify", False),
        "ttl": timedelta(seconds=parse_age(ttl)) if ttl is not None else None,
        "freshness_sql": text("freshness_sql"),
        "dataset": dataset,
        "table": table,
        "sql": sql,
        "where": where,
        "binds": dict(binds),
        "columns": columns,
        "exclude": _strings(params, "exclude_columns"),
        "max_rows": positive("max_rows", 1_000_000),
        "max_bytes": positive("max_bytes", 2 * 1024**3),
        "batch_size": positive("batch_size", 10_000),
        "run_date": text("run_date"),
        "dry_run": dry_run,
        "options": {
            k: params[k] for k in ("number_as", "number_scale", "call_timeout") if k in params
        },
    }


def _plan(reader: Any, connection: Any, spec: Mapping[str, Any]) -> ExtractPlan:
    if spec["table"] is not None:
        return reader.plan_table(
            connection,
            spec["table"],
            columns=spec["columns"],
            exclude=spec["exclude"],
            where=spec["where"],
            binds=spec["binds"],
            limit=spec["max_rows"] + 1,  # one extra row tells a full result from a truncated one
            options=spec["options"],
        )
    if spec["columns"] or spec["exclude"]:
        raise ValueError("columns and exclude_columns apply to table extracts; select in the SQL")
    return reader.plan_query(connection, spec["sql"], binds=spec["binds"], options=spec["options"])


def _check_disk_budget(home: Path, max_bytes: int) -> None:
    existing = home
    while not existing.exists():
        existing = existing.parent
    free = shutil.disk_usage(existing).free
    if free < 2 * max_bytes:
        raise HandlerError(
            ErrorCategory.EXECUTION,
            "DISK_BUDGET",
            f"Only {free // 2**20} MiB free under the debox home; an extract with "
            f"max_bytes={max_bytes} needs twice that. Free space or lower max_bytes.",
        )
