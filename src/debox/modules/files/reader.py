"""The format interface: sniff, describe and read a file as Arrow batches.

Readers receive a plain ``Path`` (handed out by a storage scope) and report problems
through ``warn(Issue)`` instead of guessing silently. ``describe`` returns at least
``{"columns": [{"name", "type"}]}`` and may add format facts (sheets, members, row
groups, encoding). ``batches`` yields ``pyarrow.RecordBatch``es of at most ``size``
rows, all with one schema, and at least one (empty when the file has no rows) so the
schema is always known. Containers (zip, tar) add ``members(path)``.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any, Protocol

from debox.contracts import ErrorCategory, Issue
from debox.runtime import HandlerError

Warn = Callable[[Issue], None]


class FormatReader(Protocol):
    name: str  # e.g. "csv"
    extensions: tuple[str, ...]  # e.g. (".csv", ".tsv")
    options: frozenset[str]  # option names the reader accepts

    def sniff(self, path: Path) -> float:
        """Confidence from 0 to 1 that ``path`` is in this format."""
        ...

    def describe(self, path: Path, options: Mapping[str, Any], warn: Warn) -> dict[str, Any]: ...

    def batches(
        self, path: Path, options: Mapping[str, Any], size: int, warn: Warn
    ) -> Iterator[Any]: ...


class FormatRegistry:
    def __init__(self, readers: Iterable[FormatReader] = ()) -> None:
        self._readers = {r.name: r for r in readers}

    def names(self) -> list[str]:
        return sorted(self._readers)

    def pick(self, path: Path, fmt: str | None = None) -> FormatReader:
        """The named reader, else the extension's, else the best sniff above zero."""
        if fmt is not None:
            if fmt not in self._readers:
                raise HandlerError(
                    ErrorCategory.UNSUPPORTED,
                    "UNSUPPORTED_FORMAT",
                    f"No reader {fmt!r}. Available: {', '.join(self.names())}.",
                )
            return self._readers[fmt]
        suffix = path.suffix.lower()
        for reader in self._readers.values():
            if suffix in reader.extensions:
                return reader
        scored = sorted(((r.sniff(path), r.name) for r in self._readers.values()), reverse=True)
        if scored and scored[0][0] > 0:
            return self._readers[scored[0][1]]
        raise HandlerError(
            ErrorCategory.UNSUPPORTED,
            "UNKNOWN_FORMAT",
            f"{path.name}: not a known format; pass format "
            f"({', '.join(self.names()) or 'none installed'}).",
        )
