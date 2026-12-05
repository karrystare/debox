"""The database adapter interface and the registry that injects adapters into handlers.

Handlers never import a driver or an engine module. They receive an
``AdapterRegistry`` through their constructor (see ``debox.handlers.build_dispatcher``)
and look up the adapter for a request's platform. Each engine (Oracle first) ships one
``DatabaseAdapter`` subclass plus capability components:

* ``connection_probe``: staged connection test (``ConnectionProbe``).
* ``permissions``: roles, grants and read-only capability probes (``PermissionsInspector``).
* ``catalog``: normalized metadata collection with coverage (``CatalogCollector``).
* ``extract``: bounded, exact-typed reads as Arrow batches (``BatchReader``).
* ``ddl``: object definitions as runnable SQL (``DdlExporter``).

A capability an engine does not provide is ``None``; operations that need it report
``UNSUPPORTED`` (exit code 4). Adapters are stateless: connections are opened and
tracked by the handler that uses them, so the handler's lifecycle closes them.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, ClassVar, Protocol

from debox.contracts import ColumnSchema, ErrorCategory, Issue, Target
from debox.runtime import HandlerError

from .catalog import CatalogCollection
from .diagnostics import Diagnosis
from .reports import ConnectionReport, PermissionRequirements, PermissionsReport

# Capability names, used in operation names (``db.<capability>``) and messages.
CONNECTION_TEST = "connection_test"
PERMISSIONS = "permissions"
CATALOG = "catalog"
EXTRACT = "extract"
DDL = "ddl"
CAPABILITIES = (CONNECTION_TEST, PERMISSIONS, CATALOG, EXTRACT, DDL)


class ConnectionSettings(Protocol):
    """Resolved settings for one engine. Holds the secret but never exposes it in output."""

    user: str
    profile: str | None

    def target(self) -> dict:
        """A description of the target that is safe to persist (no secrets or raw DSNs)."""
        ...

    def result_target(self) -> Target:
        """The execution result's target reference."""
        ...


class ConnectionProbe(Protocol):
    def run(self, settings: Any) -> ConnectionReport:
        """Run every stage. Database errors become failed stages, never exceptions."""
        ...


class PermissionsInspector(Protocol):
    def parse_requirements(
        self, tables: list[str], routines: list[str], privileges: list[str]
    ) -> PermissionRequirements:
        """Validate engine-specific names. Raise ``ValueError`` with a safe message."""
        ...

    def collect(
        self, connection: Any, requirements: PermissionRequirements
    ) -> PermissionsReport: ...


class CatalogCollector(Protocol):
    def parse_schemas(self, schemas: list[str]) -> tuple[str, ...]:
        """Validate and normalize schema names. Raise ``ValueError`` with a safe message."""
        ...

    def collect(self, connection: Any, schemas: tuple[str, ...]) -> CatalogCollection:
        """Collect read-only metadata for ``schemas`` (empty: every visible user schema).

        Each dataset is collected on its own, so a denied source is recorded in
        coverage and collection errors without hiding the other datasets.
        """
        ...


class UnsupportedColumnsError(ValueError):
    """Columns whose engine type cannot be extracted. The message is safe to persist."""

    def __init__(self, columns: dict[str, str]) -> None:
        self.columns = columns
        listed = ", ".join(f"{name} ({native})" for name, native in columns.items())
        super().__init__(f"Unsupported column types: {listed}. Exclude them to extract the rest.")


@dataclass(frozen=True)
class ExtractPlan:
    """What an extract will run, decided before any row is fetched.

    ``columns`` record the mapped and native type of every column (they go into the
    dataset manifest). ``schema`` is the Arrow schema of every batch the reader yields.
    """

    sql: str
    binds: Mapping[str, Any]
    columns: tuple[ColumnSchema, ...]
    schema: Any  # pyarrow.Schema
    fetch_schema: Any = None  # what the driver is asked for, when it differs from schema
    warnings: tuple[Issue, ...] = ()
    limit_pushed_down: bool = False


class BatchReader(Protocol):
    def plan_table(
        self,
        connection: Any,
        table: str,
        *,
        columns: list[str] | None,
        exclude: list[str],
        where: str | None,
        binds: Mapping[str, Any],
        limit: int,
        options: Mapping[str, Any],
    ) -> ExtractPlan:
        """Plan a table extract with the row limit pushed down to the database.

        Raise ``ValueError`` (safe message) for bad names, and
        ``UnsupportedColumnsError`` for columns that cannot be extracted.
        """
        ...

    def plan_query(
        self, connection: Any, sql: str, *, binds: Mapping[str, Any], options: Mapping[str, Any]
    ) -> ExtractPlan:
        """Plan an arbitrary query. The caller enforces limits on the client side."""
        ...

    def batches(self, connection: Any, plan: ExtractPlan, size: int) -> Iterator[Any]:
        """Yield ``pyarrow.Table`` batches matching ``plan.schema``. Close it to stop early."""
        ...

    def cancel(self, connection: Any) -> None:
        """Interrupt a running statement on ``connection`` (best effort)."""
        ...


@dataclass(frozen=True)
class DdlObject:
    """One exportable object. ``rank`` orders objects that have no dependency between them."""

    schema: str
    object_type: str
    name: str
    rank: int = field(default=0, compare=False)

    def __str__(self) -> str:
        return f"{self.schema}.{self.name} ({self.object_type})"


class DdlExporter(Protocol):
    def parse_schemas(self, schemas: list[str]) -> tuple[str, ...]:
        """Normalize schema names; raise ``ValueError`` (safe message) for bad ones."""
        ...

    def list_objects(
        self, connection: Any, schemas: tuple[str, ...]
    ) -> tuple[list[DdlObject], list[tuple[DdlObject, DdlObject]]]:
        """Objects to export (every visible user schema when ``schemas`` is empty) and
        ``(dependent, referenced)`` pairs between them."""
        ...

    def ddl(self, connection: Any, obj: DdlObject) -> str:
        """The object's DDL as runnable SQL, with statement terminators."""
        ...


class DatabaseAdapter(ABC):
    """One database engine. Subclasses set ``platform`` and the capability components."""

    platform: ClassVar[str]
    # Request params the adapter understands for connecting (besides ``platform``).
    connection_params: ClassVar[frozenset[str]]

    connection_probe: ConnectionProbe | None = None
    permissions: PermissionsInspector | None = None
    catalog: CatalogCollector | None = None
    extract: BatchReader | None = None
    ddl: DdlExporter | None = None

    def driver_version(self) -> str | None:
        """The driver's version, part of the extraction cache key. ``None`` if unknown."""
        return None

    @abstractmethod
    def check_driver(self) -> None:
        """Raise ``HandlerError(UNSUPPORTED, "DRIVER_MISSING", ...)`` if the driver is absent."""

    @abstractmethod
    def resolve_settings(
        self, params: Mapping[str, Any], *, secret: str | None = None, prompt: bool = True
    ) -> ConnectionSettings:
        """Build settings from request params and the environment.

        ``secret`` is a password from the vault's keyring; when given, the adapter uses it
        instead of its environment variable or prompt. ``prompt=False`` never prompts.

        Raise ``HandlerError`` with ``INVALID_INPUT`` for bad or missing settings.
        """

    @abstractmethod
    def connect(self, settings: Any) -> Any:
        """Open a DB-API style connection. The caller closes it."""

    @abstractmethod
    def diagnose(self, exc: BaseException, settings: Any | None = None) -> Diagnosis:
        """Classify a driver error, scrubbing any secret held by ``settings``."""

    def capability(self, name: str) -> Any | None:
        return {
            CONNECTION_TEST: self.connection_probe,
            PERMISSIONS: self.permissions,
            CATALOG: self.catalog,
            EXTRACT: self.extract,
            DDL: self.ddl,
        }.get(name)


class AdapterRegistry:
    """Adapters by platform name. Injected into handlers by ``build_dispatcher``."""

    def __init__(self, adapters: Iterable[DatabaseAdapter] = ()) -> None:
        self._adapters: dict[str, DatabaseAdapter] = {}
        for adapter in adapters:
            self.add(adapter)

    def add(self, adapter: DatabaseAdapter) -> None:
        if adapter.platform in self._adapters:
            raise ValueError(f"adapter already registered for platform {adapter.platform!r}")
        self._adapters[adapter.platform] = adapter

    def get(self, platform: str | None) -> DatabaseAdapter:
        if not platform:
            raise HandlerError(
                ErrorCategory.INVALID_INPUT,
                "PLATFORM_REQUIRED",
                f"No platform given. Use one of: {', '.join(self.platforms()) or 'none'}.",
            )
        adapter = self._adapters.get(platform)
        if adapter is None:
            raise HandlerError(
                ErrorCategory.UNSUPPORTED,
                "UNKNOWN_PLATFORM",
                f"No adapter for platform {platform!r}. "
                f"Available: {', '.join(self.platforms()) or 'none'}.",
            )
        return adapter

    def platforms(self) -> list[str]:
        return sorted(self._adapters)

    def __iter__(self) -> Iterator[DatabaseAdapter]:
        return iter(self._adapters[p] for p in self.platforms())

    def __len__(self) -> int:
        return len(self._adapters)
