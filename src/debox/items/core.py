"""Items: one view over profiles, saved queries, storage scopes, datasets and workspaces.

Recents are derived from run history (every operation is recorded there with sanitized
params), so nothing new is logged. Marks (pinned, category, note) live in the registry's
``item_marks`` table. Search asks each store with its own existing search.
"""

from __future__ import annotations

import json
import sqlite3
import tomllib
from collections.abc import Iterator, Mapping
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory
from debox.registry.db import open_registry
from debox.runtime import HandlerError

KINDS = ("profile", "query", "scope", "dataset", "workspace")
HASH_PREFIX = "sha256:"
RUN_SCAN = 5000  # shortcut: recents read the newest 5000 runs; index refs if history grows past
IGNORED_AREAS = ("items.", "runs.")
CATEGORY_MAX = 60
NOTE_MAX = 2000


# -- references in run params -----------------------------------------------------------


def refs(operation: str, params: Mapping[str, Any]) -> list[tuple[str, str]]:
    """The items one run's params name, as (kind, name)."""
    if operation.startswith(IGNORED_AREAS) or not isinstance(params, Mapping):
        return []
    found: list[tuple[str, str]] = []

    def add(kind: str, value: Any) -> None:
        if isinstance(value, str) and value and not value.startswith(HASH_PREFIX):
            if kind == "dataset":
                value = value.split("@", 1)[0]
            found.append((kind, value))

    add("profile", params.get("profile"))
    for name in params.get("secrets") or []:
        add("profile", name)
    add("scope", params.get("scope"))
    for key in ("dataset", "left", "right"):
        add("dataset", params.get(key))
    add("workspace", params.get("workspace"))
    if operation.startswith("query.") or operation == "api.fetch":
        add("query", params.get("name"))
    if operation.startswith("vault."):
        add("profile", params.get("name"))
    if operation == "storage.copy_in" and ":" not in str(params.get("source", ":")):
        add("dataset", params.get("source"))
    return list(dict.fromkeys(found))


@contextmanager
def _registry(home: Path) -> Iterator[sqlite3.Connection | None]:
    if not (Path(home) / "state").is_dir():
        yield None
        return
    con = open_registry(home)
    try:
        yield con
    finally:
        con.close()


def _runs(con: sqlite3.Connection) -> list[sqlite3.Row]:
    return con.execute(
        "SELECT run_id, operation, params_json, started_at, status FROM runs "
        "ORDER BY started_at DESC, rowid DESC LIMIT ?",
        (RUN_SCAN,),
    ).fetchall()


def recent(
    home: Path,
    *,
    kind: str | None = None,
    scope: str | None = None,
    limit: int = 20,
    archived: bool = False,
) -> list[dict[str, Any]]:
    """Items by last use, newest first, with use counts; ``scope``: only runs naming it.
    Old names count toward the current one; archived items only with ``archived``."""
    seen: dict[tuple[str, str], dict[str, Any]] = {}
    with _registry(home) as con:
        if con is None:
            return []
        resolve = _resolver(home, con)
        for row in _runs(con):
            items = _items(row, resolve)
            if scope is not None:
                if ("scope", scope) not in items:
                    continue
                items = [i for i in items if i != ("scope", scope)]
            for item in items:
                if kind is not None and item[0] != kind:
                    continue
                entry = seen.setdefault(
                    item,
                    {
                        "kind": item[0],
                        "name": item[1],
                        "last_used": row["started_at"],
                        "last_operation": row["operation"],
                        "uses": 0,
                    },
                )
                entry["uses"] += 1
        marks = _all_marks(con)
    hidden = set() if archived else _archived(home, marks)
    out = []
    for entry in seen.values():
        entry.update(mark_view(marks.get((entry["kind"], entry["name"]))))
        if (entry["kind"], entry["name"]) not in hidden:
            out.append(entry)
    return out[:limit]


def used_with(home: Path, kind: str, name: str, limit: int = 20) -> list[dict[str, Any]]:
    """Other items named by the same runs as this one, most shared runs first."""
    counts: dict[tuple[str, str], int] = {}
    with _registry(home) as con:
        if con is None:
            return []
        resolve = _resolver(home, con)
        for row in _runs(con):
            items = _items(row, resolve)
            if (kind, name) in items:
                for item in items:
                    if item != (kind, name):
                        counts[item] = counts.get(item, 0) + 1
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
    return [{"kind": k, "name": n, "runs": c} for (k, n), c in ranked]


def last_use(home: Path, kind: str, name: str) -> dict[str, Any]:
    for entry in recent(home, kind=kind, limit=10**9, archived=True):
        if entry["name"] == name:
            return {"last_used": entry["last_used"], "uses": entry["uses"]}
    return {"last_used": None, "uses": 0}


def _items(row: sqlite3.Row, resolve) -> list[tuple[str, str]]:
    when = row["started_at"]
    found = [
        (k, resolve(k, n, when)) for k, n in refs(row["operation"], json.loads(row["params_json"]))
    ]
    return list(dict.fromkeys(found))


def _resolver(home: Path, con: sqlite3.Connection):
    """(kind, name, when) -> the current name: profile aliases, then the renames made after
    ``when`` (chains followed; a renamed scope renames its children too). Only later renames
    apply, so a new item that reuses an old name keeps its own runs."""
    profiles = _profile_names(home)
    renames: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for r in con.execute("SELECT kind, old, new, at FROM item_renames ORDER BY at, rowid"):
        renames.setdefault((r["kind"], r["old"]), []).append((r["at"], r["new"]))

    def step(kind: str, name: str, when: str) -> tuple[str, str] | None:
        for at, new in renames.get((kind, name), []):
            if at >= when:
                return at, new
        return None

    def resolve(kind: str, name: str, when: str) -> str:
        if kind == "profile":
            name = profiles.get(name, name)
        for _ in range(len(renames) + 1):  # bounded, though `at` only grows along a chain
            found = step(kind, name, when)
            if found is None and kind == "scope":
                parts = name.split("/")
                for depth in range(len(parts) - 1, 0, -1):
                    head = step(kind, "/".join(parts[:depth]), when)
                    if head is not None:
                        found = (head[0], "/".join([head[1], *parts[depth:]]))
                        break
            if found is None:
                return name
            when, name = found
        return name

    return resolve


def record_rename(con: sqlite3.Connection, kind: str, old: str, new: str) -> None:
    """Move marks to the new name (a scope's children too) and remember the rename so run
    history under the old name still counts. Call inside the caller's transaction."""
    # the target does not exist, so marks already under its name are stale leftovers
    con.execute(
        "DELETE FROM item_marks WHERE kind = ?1 AND (name = ?2 OR "
        "(?1 = 'scope' AND substr(name, 1, length(?2) + 1) = ?2 || '/'))",
        (kind, new),
    )
    rows = con.execute(
        "SELECT name FROM item_marks WHERE kind = ?1 AND (name = ?2 OR "
        "(?1 = 'scope' AND substr(name, 1, length(?2) + 1) = ?2 || '/'))",
        (kind, old),
    ).fetchall()
    for (name,) in rows:
        con.execute(
            "UPDATE item_marks SET name = ? WHERE kind = ? AND name = ?",
            (new + name[len(old) :], kind, name),
        )
    con.execute(
        "UPDATE item_marks SET superseded_by = ? WHERE kind = ? AND superseded_by = ?",
        (new, kind, old),
    )
    con.execute(
        "INSERT INTO item_renames (kind, old, new, at) VALUES (?, ?, ?, ?)",
        (kind, old, new, datetime.now(UTC).isoformat(timespec="microseconds")),
    )


def renamed_from(home: Path, kind: str, name: str) -> list[str]:
    with _registry(home) as con:
        if con is None:
            return []
        return [
            r[0]
            for r in con.execute(
                "SELECT old FROM item_renames WHERE kind = ? AND new = ? ORDER BY at DESC",
                (kind, name),
            )
        ]


def canonical(home: Path, kind: str, name: str) -> str:
    """A profile alias or id -> the profile's current name; other kinds as given."""
    return _profile_names(home).get(name, name) if kind == "profile" else name


def _archived(home: Path, all_marks: Mapping[tuple[str, str], Mapping]) -> set[tuple[str, str]]:
    """Archived by a mark, by scope status, or in the vault."""
    from debox.storage.scope import all_scopes
    from debox.vault.profiles import VAULT_FILE, ProfileStore

    out = {key for key, mark in all_marks.items() if mark.get("archived_at")}
    out |= {("scope", s.name) for s in all_scopes(home) if s.record().get("status") == "archived"}
    if (Path(home) / VAULT_FILE).exists():
        with ProfileStore.open(Path(home), create=False) as store:
            out |= {
                ("profile", r[0])
                for r in store.con.execute(
                    "SELECT name FROM profiles WHERE archived_at IS NOT NULL"
                )
            }
    return out


def _profile_names(home: Path) -> dict[str, str]:
    """Every alias and id → the profile's current name (empty without a vault)."""
    from debox.vault.profiles import VAULT_FILE, ProfileStore

    if not (Path(home) / VAULT_FILE).exists():
        return {}
    with ProfileStore.open(Path(home), create=False) as store:
        names = {r["id"]: r["name"] for r in store.con.execute("SELECT id, name FROM profiles")}
        out = dict(names)
        for alias, profile_id in store.con.execute("SELECT alias, profile_id FROM profile_aliases"):
            out[alias] = names.get(profile_id, alias)
    return out


# -- marks --------------------------------------------------------------------------------


def set_mark(
    home: Path,
    kind: str,
    name: str,
    *,
    pinned: bool | None = None,
    category: str | None = None,
    note: str | None = None,
    archived: bool | None = None,
    superseded_by: str | None = None,
) -> dict[str, Any]:
    """Change only what is given; an empty string clears category, note or superseded_by."""
    check_kind(kind)
    describe(home, kind, name)  # ITEM_NOT_FOUND before anything is written
    if category is not None:
        category = " ".join(category.lower().split())
        if len(category) > CATEGORY_MAX:
            raise _invalid("INVALID_PARAMS", f"category is at most {CATEGORY_MAX} characters")
    if note is not None and len(note) > NOTE_MAX:
        raise _invalid("INVALID_PARAMS", f"note is at most {NOTE_MAX} characters")
    con = open_registry(home)
    try:
        old = _all_marks(con).get((kind, name)) or {}
        archived_at = old.get("archived_at")
        if archived is not None:
            archived_at = (archived_at or _now()) if archived else None
        row = {
            "pinned": int(pinned) if pinned is not None else old.get("pinned", 0),
            "category": (category or None) if category is not None else old.get("category"),
            "note": (note or None) if note is not None else old.get("note"),
            "archived_at": archived_at,
            "superseded_by": (superseded_by or None)
            if superseded_by is not None
            else old.get("superseded_by"),
        }
        with con:
            con.execute(
                "INSERT INTO item_marks (kind, name, pinned, category, note, archived_at, "
                "superseded_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (kind, name) DO UPDATE SET pinned = excluded.pinned, "
                "category = excluded.category, note = excluded.note, "
                "archived_at = excluded.archived_at, superseded_by = excluded.superseded_by, "
                "updated_at = excluded.updated_at",
                (kind, name, *row.values(), _now()),
            )
    finally:
        con.close()
    return mark_view(row)


def archive(home: Path, kind: str, name: str, *, undo: bool = False) -> dict[str, Any]:
    """Hide an item from recents and search; scopes and profiles are archived natively too.
    Undo also forgets what superseded it."""
    describe(home, kind, name)
    _native_archive(Path(home), kind, name, undo=undo)
    if undo:
        return set_mark(home, kind, name, archived=False, superseded_by="")
    return set_mark(home, kind, name, archived=True)


def supersede(home: Path, kind: str, old: str, new: str) -> dict[str, Any]:
    """Record that ``new`` replaces ``old``, and archive ``old``."""
    if old == new:
        raise _invalid("INVALID_PARAMS", "An item cannot supersede itself.")
    describe(home, kind, new)  # ITEM_NOT_FOUND for the replacement too
    mark = archive(home, kind, old)
    return {**mark, **set_mark(home, kind, old, superseded_by=new)}


def supersedes(home: Path, kind: str, name: str) -> list[str]:
    return sorted(
        n for (k, n), m in marks(home).items() if k == kind and m.get("superseded_by") == name
    )


def _native_archive(home: Path, kind: str, name: str, *, undo: bool) -> None:
    if kind == "scope":
        from debox.storage.scope import Scope

        Scope(home, name).archive(undo=undo)
    elif kind == "profile":
        from debox.vault.profiles import ProfileStore

        with ProfileStore.open(home, create=False) as store:
            (store.unarchive if undo else store.archive)(name)


def marks(home: Path) -> dict[tuple[str, str], dict[str, Any]]:
    with _registry(home) as con:
        return {} if con is None else _all_marks(con)


def _all_marks(con: sqlite3.Connection) -> dict[tuple[str, str], dict[str, Any]]:
    return {
        (r["kind"], r["name"]): dict(r)
        for r in con.execute("SELECT * FROM item_marks ORDER BY kind, name")
    }


def mark_view(row: Mapping[str, Any] | None) -> dict[str, Any]:
    row = row or {}
    return {
        "pinned": bool(row.get("pinned")),
        "category": row.get("category"),
        "note": row.get("note"),
        "archived_at": row.get("archived_at"),
        "superseded_by": row.get("superseded_by"),
    }


# -- describe and search ------------------------------------------------------------------


def check_kind(kind: Any) -> str:
    if kind not in KINDS:
        raise _invalid("INVALID_PARAMS", f"kind must be one of {', '.join(KINDS)}")
    return kind


def describe(home: Path, kind: str, name: str) -> dict[str, Any]:
    """The item's own record, summarised; ``ITEM_NOT_FOUND`` when it doesn't exist."""
    check_kind(kind)
    home = Path(home)
    found: dict[str, Any] | None = None
    if kind == "profile":
        found = _profile(home, name)
    elif kind == "query":
        with _registry(home) as con:
            row = con and con.execute("SELECT * FROM queries WHERE name = ?", (name,)).fetchone()
        if row:
            found = {
                "summary": row["description"],
                "engine": row["engine"],
                "tags": json.loads(row["tags_json"]),
                "revision": row["revision"][:12],
                "updated_at": row["updated_at"],
            }
    elif kind == "scope":
        from debox.storage.scope import Scope, check_scope_name

        with suppress(HandlerError):
            scope = Scope(home, check_scope_name(name))
            record = scope.record()
            if record:
                found = {
                    "summary": record.get("purpose"),
                    "scope_kind": record.get("kind", "folder"),
                    "status": record.get("status", "open"),
                    "classification": scope.classification(),
                    "created_at": record.get("created_at"),
                }
    elif kind == "dataset":
        with _registry(home) as con:
            row = con and con.execute("SELECT * FROM datasets WHERE name = ?", (name,)).fetchone()
            latest = (
                con
                and con.execute(
                    "SELECT max(version), count(*), max(extracted_at) FROM dataset_versions "
                    "WHERE dataset = ?",
                    (name,),
                ).fetchone()
            )
        if row:
            found = {
                "summary": row["purpose"],
                "tags": json.loads(row["tags_json"]),
                "classification": row["classification"],
                "latest": latest[0],
                "versions": latest[1],
                "last_extracted": latest[2],
            }
    else:
        definition = _workspace(home, name)
        if definition is not None:
            found = {
                "summary": definition.get("description"),
                "classification": definition.get("classification"),
                "inputs": sorted(definition.get("inputs", {})),
                "created_at": definition.get("created_at"),
            }
    if found is None:
        raise _invalid("ITEM_NOT_FOUND", f"No {kind} {name!r}.")
    return {"kind": kind, "name": name, **found}


def find(
    home: Path, text: str, *, limit: int = 200, archived: bool = False
) -> list[dict[str, Any]]:
    """Every item whose own record, note or category matches every word of ``text``."""
    words = [w.lower() for w in text.split()]
    if not words:
        raise _invalid("INVALID_PARAMS", "text must not be empty")
    hits: dict[tuple[str, str], str | None] = {}
    home = Path(home)

    def matches(*fields: Any) -> bool:
        blob = " ".join(str(f) for f in fields if f).lower()
        return all(w in blob for w in words)

    from debox.vault.profiles import VAULT_FILE, ProfileStore

    if (home / VAULT_FILE).exists():
        with ProfileStore.open(home, create=False) as store:
            for p in store.find(text=text, include_archived=True):
                hits[("profile", p.name)] = p.environment
    with _registry(home) as con:
        if con is not None:
            for r in con.execute("SELECT name, description, tags_json FROM queries"):
                if matches(r["name"], r["description"], r["tags_json"]):
                    hits[("query", r["name"])] = r["description"]
            for r in con.execute("SELECT name, purpose, tags_json, classification FROM datasets"):
                if matches(r["name"], r["purpose"], r["tags_json"], r["classification"]):
                    hits[("dataset", r["name"])] = r["purpose"]
            all_marks = _all_marks(con)
        else:
            all_marks = {}
    from debox.storage.scope import all_scopes

    for scope in all_scopes(home):
        record = scope.record()
        if matches(scope.name, record.get("purpose")):
            hits[("scope", scope.name)] = record.get("purpose")
    for path in sorted((home / "workspaces").glob("*/workspace.toml")):
        definition = _workspace(home, path.parent.name) or {}
        if matches(path.parent.name, definition.get("description")):
            hits[("workspace", path.parent.name)] = definition.get("description")
    for (kind, name), mark in all_marks.items():
        if matches(mark.get("note"), mark.get("category")):
            hits.setdefault((kind, name), None)
    rows = [
        {"kind": k, "name": n, "summary": s, **mark_view(all_marks.get((k, n)))}
        for (k, n), s in hits.items()
    ]
    hidden = set() if archived else _archived(home, all_marks)
    rows = [r for r in rows if (r["kind"], r["name"]) not in hidden]
    rows.sort(key=lambda r: (not r["pinned"], KINDS.index(r["kind"]), r["name"]))
    return rows[:limit]


def listing(
    home: Path, *, kind: str | None = None, category: str | None = None, pinned: bool = False
) -> list[dict[str, Any]]:
    rows = []
    for (k, n), mark in marks(home).items():
        view = mark_view(mark)
        if kind is not None and k != kind:
            continue
        if category is not None and view["category"] != " ".join(category.lower().split()):
            continue
        if pinned and not view["pinned"]:
            continue
        rows.append({"kind": k, "name": n, **view})
    rows.sort(key=lambda r: (not r["pinned"], KINDS.index(r["kind"]), r["name"]))
    return rows


def _profile(home: Path, name: str) -> dict[str, Any] | None:
    from debox.vault.profiles import VAULT_FILE, ProfileStore

    if not (home / VAULT_FILE).exists():
        return None
    with ProfileStore.open(home, create=False) as store:
        try:
            p = store.get(name)
        except HandlerError:
            return None
    return {
        "summary": p.environment,
        "platform": p.platform,
        "tags": list(p.tags),
        "classification": p.classification,
        "archived": p.archived_at is not None,
    }


def _workspace(home: Path, name: str) -> dict[str, Any] | None:
    from debox.datasets.publish import DATASET_NAME

    if not DATASET_NAME.match(name):  # workspace names; also keeps the path inside home
        return None
    path = home / "workspaces" / name / "workspace.toml"
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return None


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
