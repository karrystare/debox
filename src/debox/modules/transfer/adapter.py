"""The transport interface: list remote files and fetch them into a storage scope.

A ``TransportAdapter`` mirrors ``DatabaseAdapter``: ``platform``, ``connection_params``,
``check_driver``, ``resolve_settings``, ``connect`` (a session the handler closes) and
``diagnose``, plus capability components:

* ``connection_probe`` (``PROBE``): staged test returning a ``ConnectionReport``;
* ``lister`` (``LIST``): ``list(session, location, pattern) -> [RemoteEntry]``;
* ``fetcher`` (``FETCH``): ``fetch(session, entry, dest, resume)`` writes ``dest``.

Transports only read: pushing or uploading to remotes is out of scope.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, ClassVar, Protocol

from debox.modules.database.adapter import AdapterRegistry
from debox.modules.database.diagnostics import Diagnosis
from debox.modules.database.reports import ConnectionReport

PROBE = "connection_test"
LIST = "list"
FETCH = "fetch"


@dataclass(frozen=True)
class RemoteEntry:
    """A remote file. ``id`` is stable across listings (a path, a message id, ...)."""

    id: str
    name: str  # relative path to save under, '/'-separated
    size: int | None = None
    modified: str | None = None  # ISO-8601 UTC
    kind: str = "file"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Prober(Protocol):
    def run(self, settings: Any) -> ConnectionReport: ...


class Lister(Protocol):
    def list(self, session: Any, location: str | None, pattern: str | None) -> list[RemoteEntry]:
        """Entries under ``location`` whose name matches the glob ``pattern``."""
        ...


class Fetcher(Protocol):
    def fetch(self, session: Any, entry: RemoteEntry, dest: Path, *, resume: bool) -> None:
        """Write the entry's bytes to ``dest``; with ``resume``, append to what is there."""
        ...


class TransportAdapter(ABC):
    platform: ClassVar[str]
    connection_params: ClassVar[frozenset[str]]

    connection_probe: Prober | None = None
    lister: Lister | None = None
    fetcher: Fetcher | None = None

    @abstractmethod
    def check_driver(self) -> None:
        """Raise ``HandlerError(UNSUPPORTED, "DRIVER_MISSING", ...)`` if a library is absent."""

    @abstractmethod
    def resolve_settings(
        self, params: Mapping[str, Any], *, secret: str | None = None, prompt: bool = True
    ) -> Any:
        """Settings with ``target()`` and ``result_target()``, like database settings."""

    @abstractmethod
    def connect(self, settings: Any) -> Any:
        """A session with ``close()``."""

    @abstractmethod
    def diagnose(self, exc: BaseException, settings: Any | None = None) -> Diagnosis:
        """Classify an error, scrubbing any secret held by ``settings``."""

    def capability(self, name: str) -> Any | None:
        return {PROBE: self.connection_probe, LIST: self.lister, FETCH: self.fetcher}.get(name)


class TransportRegistry(AdapterRegistry):
    """Transports by platform; injected like database adapters."""
