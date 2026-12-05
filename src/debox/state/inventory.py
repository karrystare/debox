"""Every kind of file debox keeps under ``DEBOX_HOME``, with its protection class.

Each area declares ``STATE_ITEMS``. Backup, ``doctor`` and the hygiene checks share
this one inventory, and a test fails when a file under ``DEBOX_HOME`` matches no item
or more than one.

Globs are matched per path segment, relative to ``DEBOX_HOME``: ``*`` matches within
one segment and, as in a shell, not a leading dot; a final ``**`` matches one or more
segments, hidden ones included. An item of kind ``dir`` covers the directories it
matches and everything inside them.
"""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase

PRIMARY = "primary"  # backed up by default
DATA = "data"  # backed up with --tier data
REBUILDABLE = "rebuildable"  # never backed up; rebuilt or discarded
EXTERNAL = "external"  # outside DEBOX_HOME (keyring); never backed up
CLASSES = frozenset({PRIMARY, DATA, REBUILDABLE, EXTERNAL})
KINDS = frozenset({"sqlite", "file", "dir"})


@dataclass(frozen=True)
class StateItem:
    glob: str
    cls: str
    kind: str
    description: str = ""

    def __post_init__(self) -> None:
        if self.cls not in CLASSES or self.kind not in KINDS:
            raise ValueError(f"bad state item {self.glob!r}: {self.cls}/{self.kind}")

    def matches(self, relative: str) -> bool:
        pattern, parts = self.glob.split("/"), relative.split("/")
        if self.kind == "dir":
            return any(_match(pattern, parts[:i]) for i in range(1, len(parts) + 1))
        return _match(pattern, parts)


def all_items() -> tuple[StateItem, ...]:
    from debox.datasets.publish import STATE_ITEMS as datasets
    from debox.mapping.store import STATE_ITEMS as mappings
    from debox.modules.database.catalog import STATE_ITEMS as catalog
    from debox.queries.handlers import STATE_ITEMS as queries
    from debox.registry.db import STATE_ITEMS as registry
    from debox.runs.store import STATE_ITEMS as runs
    from debox.state.init import STATE_ITEMS as state
    from debox.storage.scope import STATE_ITEMS as storage
    from debox.vault.profiles import STATE_ITEMS as vault
    from debox.workbench.recipes import STATE_ITEMS as recipes
    from debox.workbench.workspace import STATE_ITEMS as workbench

    return (
        state
        + datasets
        + catalog
        + vault
        + registry
        + queries
        + storage
        + runs
        + workbench
        + recipes
        + mappings
    )


def classify(relative: str) -> StateItem | None:
    """The one item covering ``relative`` (a POSIX path under DEBOX_HOME), or None."""
    found = [item for item in all_items() if item.matches(relative)]
    if len(found) > 1:
        raise ValueError(f"{relative} matches more than one state item: {found}")
    return found[0] if found else None


def _match(pattern: list[str], parts: list[str]) -> bool:
    if not pattern:
        return not parts
    head = pattern[0]
    if head == "**":
        return any(_match(pattern[1:], parts[i:]) for i in range(1, len(parts) + 1))
    if not parts or (parts[0].startswith(".") and not head.startswith(".")):
        return False
    return fnmatchcase(parts[0], head) and _match(pattern[1:], parts[1:])
