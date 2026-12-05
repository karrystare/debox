"""Mapping revision contract (``mappings/<project>/revisions/r0003.json``), version 1.

A revision is immutable once written; edits produce a new revision with ``parent``.
Review status lives in the registry, not in the file, so approval never changes it.
"""

from __future__ import annotations

import json
from typing import Any

from debox.contracts._codec import check, check_schema_version, optional, require
from debox.contracts.errors import ContractError

MAPPING_SCHEMA_VERSION = 1
KINDS = ("direct", "expression", "lookup")
ON_MISSING = ("error", "null")
DECISIONS = ("pending", "ignore", "mapped")


def check_revision(data: Any) -> dict[str, Any]:
    """Validate a revision's structure; return it unchanged. Raises ``ContractError``."""
    where = "mapping"
    check(data, dict, where)
    check_schema_version(data, MAPPING_SCHEMA_VERSION, where)
    require(data, "project", str, where)
    if require(data, "rev", int, where) < 1:
        raise ContractError("mapping.rev: must be 1 or more")
    optional(data, "parent", int, where)
    for side in ("source", "target"):
        require(require(data, side, dict, where), "ref", str, side)
    lookups = require(data, "lookups", dict, where)
    for name, lookup in lookups.items():
        at = f"lookups.{name}"
        check(lookup, dict, at)
        key = require(lookup, "key", list, at)
        if not key or not all(isinstance(k, str) for k in key):
            raise ContractError(f"{at}.key: a non-empty list of column names")
        if require(lookup, "on_missing", str, at) not in ON_MISSING:
            raise ContractError(f"{at}.on_missing: one of {', '.join(ON_MISSING)}")
        for n, entry in enumerate(require(lookup, "entries", list, at)):
            check(entry, dict, f"{at}.entries[{n}]")
            source = require(entry, "source", list, f"{at}.entries[{n}]")
            if len(source) != len(key):
                raise ContractError(f"{at}.entries[{n}].source: one value per key column")
            if "target" not in entry:
                raise ContractError(f"{at}.entries[{n}]: missing required field 'target'")
    for n, rule in enumerate(require(data, "fields", list, where)):
        at = f"fields[{n}]"
        check(rule, dict, at)
        require(rule, "target", str, at)
        kind = require(rule, "kind", str, at)
        if kind not in KINDS:
            raise ContractError(f"{at}.kind: one of {', '.join(KINDS)}")
        source = require(rule, "source", list, at)
        if not source or not all(isinstance(s, str) for s in source):
            raise ContractError(f"{at}.source: a non-empty list of column names")
        if kind == "direct" and len(source) != 1:
            raise ContractError(f"{at}: a direct rule has exactly one source column")
        if kind == "expression":
            require(rule, "expr", str, at)
        if kind == "lookup" and require(rule, "lookup", str, at) not in lookups:
            raise ContractError(f"{at}.lookup: no lookup named {rule['lookup']!r}")
    for n, item in enumerate(require(data, "unmapped", list, where)):
        at = f"unmapped[{n}]"
        check(item, dict, at)
        require(item, "source", str, at)
        if require(item, "decision", str, at) not in DECISIONS:
            raise ContractError(f"{at}.decision: one of {', '.join(DECISIONS)}")
        optional(item, "note", str, at)
    return data


def dumps(data: dict[str, Any]) -> bytes:
    """The canonical file bytes of a revision."""
    return (json.dumps(check_revision(data), indent=2, ensure_ascii=False) + "\n").encode()
