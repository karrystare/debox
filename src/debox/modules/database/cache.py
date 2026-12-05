"""Explainable extraction cache for ``db.extract --reuse``. Engine-neutral.

Every extract records ``source.cache = {key, components, truncated[, freshness]}`` in
its manifest; ``key`` is the sha256 of the canonical JSON of ``components``. A reuse
takes the newest version with the same key that is complete, unexpired, inside the
TTL, still intact on disk, has the same column schema now and (with a freshness probe)
the same probe value. Otherwise the miss names its first reason.

Bind values are never stored, only their hashes.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from debox.contracts import ColumnSchema, DatasetManifest
from debox.contracts.manifest import MANIFEST_FILENAME

AUTH = ("profile_id", "user")


def value_hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def components(
    *,
    platform: str,
    profile_id: str | None,
    user: str | None,
    classification: str | None,
    extractor: Mapping[str, str | None],
    sql: str,
    binds: Mapping[str, Any],
    options: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "platform": platform,
        "profile_id": profile_id,
        "user": user.upper() if isinstance(user, str) else user,
        "classification": classification,
        "extractor": dict(extractor),
        "query_hash": hashlib.sha256(sql.encode()).hexdigest(),
        "bind_hashes": {k: value_hash(v) for k, v in sorted(binds.items())},
        "options": dict(sorted(options.items())),
    }


def key_of(parts: Mapping[str, Any]) -> str:
    return value_hash(parts)


def difference(old: Mapping[str, Any], new: Mapping[str, Any]) -> str:
    """The first reason two component sets differ."""
    if any(old.get(k) != new.get(k) for k in AUTH):
        return "AUTH_SCOPE_CHANGED"
    if old.get("classification") != new.get("classification"):
        return "CLASSIFICATION_CHANGED"
    if old.get("extractor") != new.get("extractor"):
        return "EXTRACTOR_CHANGED"
    # options first: a changed max_rows also changes the adapter's own limit bind
    old_opts, new_opts = old.get("options", {}), new.get("options", {})
    for name in sorted(set(old_opts) | set(new_opts)):
        if old_opts.get(name) != new_opts.get(name):
            return f"PARAMS_CHANGED:{name}"
    old_binds, new_binds = old.get("bind_hashes", {}), new.get("bind_hashes", {})
    for name in sorted(set(old_binds) | set(new_binds)):
        if old_binds.get(name) != new_binds.get(name):
            return f"PARAMS_CHANGED:{name}"
    for field in ("platform", "query_hash"):
        if old.get(field) != new.get(field):
            return f"PARAMS_CHANGED:{'query' if field == 'query_hash' else field}"
    return "PARAMS_CHANGED"


def find(
    versions: Sequence[Mapping[str, Any]],
    *,
    key: str,
    parts: Mapping[str, Any],
    ttl: timedelta | None,
    columns: Sequence[ColumnSchema],
    verify: bool,
    now: datetime | None = None,
) -> tuple[DatasetManifest | None, Path | None, str | None]:
    """``(manifest, directory, None)`` for a usable version, else ``(None, None, reason)``.

    Freshness is checked by the caller (it needs the source), on the returned version.
    """
    now = now or datetime.now(UTC)
    same = [v for v in versions if v.get("cache_key") == key]
    if not same:
        previous = next((v for v in versions if v.get("cache_key")), None)
        if previous is None:
            return None, None, "NO_PREVIOUS_VERSION"
        old = _manifest(Path(previous["path"]))
        old_parts = ((old.source.cache or {}) if old else {}).get("components", {})
        return None, None, difference(old_parts, parts)
    newest = same[0]
    if newest.get("expired_at"):
        return None, None, "EXPIRED"
    directory = Path(newest["path"])
    manifest = _manifest(directory)
    if manifest is None:
        return None, None, "INTEGRITY_FAILED"
    if (manifest.source.cache or {}).get("truncated"):
        return None, None, "INCOMPLETE"
    if ttl is not None and now - manifest.extracted_at > ttl:
        return None, None, "EXPIRED"
    problems = manifest.verify(directory) if verify else _quick_check(manifest, directory)
    if problems:
        return None, None, "INTEGRITY_FAILED"
    for old, new in zip(manifest.columns, columns, strict=False):
        if (old.name, old.type) != (new.name, new.type):
            return None, None, f"SCHEMA_CHANGED:{new.name}"
    if len(manifest.columns) != len(columns):
        longer = manifest.columns if len(manifest.columns) > len(columns) else columns
        return None, None, f"SCHEMA_CHANGED:{longer[min(len(manifest.columns), len(columns))].name}"
    return manifest, directory, None


def _manifest(directory: Path) -> DatasetManifest | None:
    try:
        return DatasetManifest.load(directory / MANIFEST_FILENAME)
    except (OSError, ValueError):
        return None


def _quick_check(manifest: DatasetManifest, directory: Path) -> list[str]:
    """Every file present with its recorded size (``verify`` re-hashes instead)."""
    problems = []
    for entry in manifest.files:
        path = directory / entry.path
        if not path.is_file() or path.stat().st_size != entry.bytes:
            problems.append(entry.path)
    return problems
