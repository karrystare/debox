"""Built-in handlers and the registry used by the CLI.

Dependencies are injected here: database handlers receive an ``AdapterRegistry``
and a ``ProfileResolver``, so tests and embedders can pass their own adapters (or fakes) to
``build_dispatcher(adapters=...)``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from debox.connectors import ConnectorRegistry
from debox.datasets import handlers as dataset_handlers
from debox.datasets.registry import DatasetIndexer
from debox.handlers.system import ListOperations
from debox.items import handlers as item_handlers
from debox.lake import handlers as lake_handlers
from debox.mapping import handlers as mapping_handlers
from debox.modules.api import handlers as api_handlers
from debox.modules.database import AdapterRegistry
from debox.modules.database import handlers as database_handlers
from debox.modules.files import FormatRegistry
from debox.modules.files import handlers as file_handlers
from debox.modules.transfer import TransportRegistry
from debox.modules.transfer import handlers as transfer_handlers
from debox.queries import handlers as query_handlers
from debox.registry import handlers as registry_handlers
from debox.runs import handlers as runs_handlers
from debox.runs.store import RunStore
from debox.runtime import Dispatcher
from debox.state import init as state_init
from debox.storage import StorageProvider
from debox.storage import handlers as storage_handlers
from debox.toolkit import handlers as toolkit_handlers
from debox.vault import handlers as vault_handlers
from debox.vault.profiles import VaultResolver
from debox.workbench import handlers as workbench_handlers


def default_adapters() -> AdapterRegistry:
    """Every built-in database adapter. Drivers are only imported when used."""
    from debox.modules.database.types.oracle.adapter import OracleAdapter
    from debox.modules.database.types.postgres.adapter import PostgresAdapter
    from debox.modules.database.types.sqlite.adapter import SqliteAdapter

    return AdapterRegistry([OracleAdapter(), PostgresAdapter(), SqliteAdapter()])


def default_transports() -> TransportRegistry:
    """Every built-in transport. Libraries are only imported when used."""
    from debox.modules.transfer.types.http import HttpTransport
    from debox.modules.transfer.types.local import LocalTransport
    from debox.modules.transfer.types.owa import OwaTransport
    from debox.modules.transfer.types.sftp import SftpTransport

    return TransportRegistry([LocalTransport(), SftpTransport(), OwaTransport(), HttpTransport()])


def default_formats() -> FormatRegistry:
    """Every built-in file format reader."""
    from debox.modules.files.archive import ArchiveReader
    from debox.modules.files.formats.csv import CsvReader
    from debox.modules.files.formats.excel import ExcelReader
    from debox.modules.files.formats.json import JsonReader, NdjsonReader
    from debox.modules.files.formats.parquet import ParquetReader

    return FormatRegistry(
        [
            CsvReader(),
            ParquetReader(),
            JsonReader(),
            NdjsonReader(),
            ExcelReader(),
            ArchiveReader(),
        ]
    )


def build_dispatcher(
    settings: Mapping[str, Any] | None = None,
    *,
    adapters: AdapterRegistry | None = None,
    transports: TransportRegistry | None = None,
    formats: FormatRegistry | None = None,
    profiles: database_handlers.ProfileResolver | None = None,
    storage: StorageProvider | None = None,
    runs: RunStore | None = None,
) -> Dispatcher:
    """``profiles`` resolves ``profile=`` for ``db.*`` (default: the vault); ``storage``
    hands out storage scopes and ``runs`` records run history (defaults: under
    ``DEBOX_HOME``)."""
    registry = adapters if adapters is not None else default_adapters()
    transports = transports if transports is not None else default_transports()
    formats = formats if formats is not None else default_formats()
    storage = storage if storage is not None else StorageProvider()
    profiles = profiles if profiles is not None else VaultResolver()
    run_store = runs if runs is not None else RunStore(settings=settings)
    dispatcher = Dispatcher(settings, run_store=run_store)
    dispatcher.register(ListOperations.name, lambda: ListOperations(dispatcher, registry))
    database_handlers.register(
        dispatcher,
        registry,
        profiles,
        DatasetIndexer(),
    )
    dataset_handlers.register(dispatcher)
    workbench_handlers.register(dispatcher)
    state_init.register(dispatcher)
    vault_handlers.register(dispatcher, ConnectorRegistry(registry, transports))
    registry_handlers.register(dispatcher)
    query_handlers.register(dispatcher)
    mapping_handlers.register(dispatcher)
    runs_handlers.register(dispatcher, run_store)
    storage_handlers.register(dispatcher, storage, profiles)
    item_handlers.register(dispatcher)
    lake_handlers.register(dispatcher)
    transfer_handlers.register(dispatcher, transports, profiles, storage)
    api_handlers.register(dispatcher, transports, profiles, storage)
    file_handlers.register(dispatcher, formats, storage)
    toolkit_handlers.register(dispatcher)
    return dispatcher


__all__ = ["build_dispatcher", "default_adapters", "default_formats", "default_transports"]
