"""Connection profiles in ``<home>/vault/credentials.sqlite``.

A profile is a name for an adapter's connection params (host, service, user, ...).
Secrets are never stored here: ``secret_ref`` points at the keyring (task 2.4), and
until it is bound the adapter reads the password from its env var or a prompt.

A profile is found by id, name or alias. Renaming keeps the id and leaves the old name
as an alias, so scripts that used it keep working.
"""

from __future__ import annotations

import json
import re
import sqlite3
import uuid
from collections.abc import Iterable, Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory
from debox.runtime import HandlerError
from debox.state import paths
from debox.state.inventory import PRIMARY, REBUILDABLE, StateItem
from debox.state.sqlite import open_db, transaction

VAULT_FILE = "vault/credentials.sqlite"

STATE_ITEMS = (
    StateItem(VAULT_FILE, PRIMARY, "file", "connection profiles; never secrets"),
    StateItem(VAULT_FILE + "-wal", REBUILDABLE, "file", "SQLite journal of the vault"),
    StateItem(VAULT_FILE + "-shm", REBUILDABLE, "file", "SQLite journal of the vault"),
)

MIGRATIONS = (
    """
    CREATE TABLE profiles (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE,
      platform TEXT NOT NULL, environment TEXT,
      params_json TEXT NOT NULL,  -- adapter connection params only, never secrets
      secret_ref TEXT, classification TEXT NOT NULL DEFAULT 'internal',
      tags_json TEXT NOT NULL DEFAULT '[]', archived_at TEXT,
      created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
    CREATE TABLE profile_aliases (alias TEXT PRIMARY KEY,
      profile_id TEXT NOT NULL REFERENCES profiles(id));
    CREATE TABLE connection_tests (run_id TEXT PRIMARY KEY,
      profile_id TEXT NOT NULL REFERENCES profiles(id),
      status TEXT NOT NULL, error_code TEXT, at TEXT NOT NULL);
    CREATE TABLE access_history (profile_id TEXT NOT NULL REFERENCES profiles(id),
      operation TEXT NOT NULL, run_id TEXT, at TEXT NOT NULL);
    """,
)

PROFILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
SECRET_KEY = re.compile(r"^(password|passwd|pwd|secret.*)$", re.IGNORECASE)
SCALARS = (str, int, float, bool)


@dataclass(frozen=True)
class Profile:
    id: str
    name: str
    platform: str
    environment: str | None
    params: Mapping[str, Any]
    secret_ref: str | None
    classification: str
    tags: tuple[str, ...]
    archived_at: str | None
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {**self.__dict__, "params": dict(self.params), "tags": list(self.tags)}

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> Profile:
        return cls(
            id=row["id"],
            name=row["name"],
            platform=row["platform"],
            environment=row["environment"],
            params=json.loads(row["params_json"]),
            secret_ref=row["secret_ref"],
            classification=row["classification"],
            tags=tuple(json.loads(row["tags_json"])),
            archived_at=row["archived_at"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )


def check_params(params: Mapping[str, Any], allowed: Iterable[str]) -> dict[str, Any]:
    """Connection params a profile may store: known to the adapter, scalar, no secrets."""
    if not isinstance(params, Mapping):
        raise _invalid("INVALID_PARAMS", "params must be a mapping")
    secrets = sorted(k for k in params if SECRET_KEY.match(str(k)))
    if secrets:
        raise HandlerError(
            ErrorCategory.INVALID_INPUT,
            "SECRET_IN_SETTINGS",
            f"Profiles never store secrets ({', '.join(secrets)}); bind them to the keyring "
            "or name an environment variable with password_env.",
        )
    unknown = sorted(set(params) - (set(allowed) - {"profile"}))
    if unknown:
        raise _invalid("UNKNOWN_PARAMS", f"Not a connection param: {', '.join(unknown)}")
    bad = sorted(k for k, v in params.items() if not isinstance(v, SCALARS))
    if bad:
        raise _invalid("INVALID_PARAMS", f"Values must be scalars: {', '.join(bad)}")
    return dict(params)


class ProfileStore:
    def __init__(self, con: sqlite3.Connection) -> None:
        self.con = con

    @classmethod
    @contextmanager
    def open(cls, home: Path, *, create: bool = True) -> Iterator[ProfileStore]:
        path = home / VAULT_FILE
        if not create and not path.exists():
            raise _not_found("the vault is empty")
        con = open_db(path, MIGRATIONS)
        try:
            yield cls(con)
        finally:
            con.close()

    # -- reads ------------------------------------------------------------------------

    def get(self, ref: str) -> Profile:
        row = self.con.execute(
            "SELECT * FROM profiles WHERE id = ?1 OR name = ?1 OR id = "
            "(SELECT profile_id FROM profile_aliases WHERE alias = ?1)",
            (ref,),
        ).fetchone()
        if row is None:
            raise _not_found(f"no profile named {ref!r}")
        return Profile.from_row(row)

    def find(
        self,
        *,
        include_archived: bool = False,
        environment: str | None = None,
        tag: str | None = None,
        text: str | None = None,
    ) -> list[Profile]:
        sql, args = "SELECT * FROM profiles WHERE 1 = 1", []
        if not include_archived:
            sql += " AND archived_at IS NULL"
        if environment is not None:
            sql += " AND environment = ?"
            args.append(environment)
        if tag is not None:
            sql += " AND EXISTS (SELECT 1 FROM json_each(tags_json) WHERE value = ?)"
            args.append(tag)
        for token in (text or "").split():  # every token must match somewhere
            sql += (
                " AND (instr(lower(name || ' ' || platform || ' ' || coalesce(environment, '')"
                " || ' ' || tags_json || ' ' || params_json), lower(?)) > 0"
                " OR id IN (SELECT profile_id FROM profile_aliases"
                " WHERE instr(lower(alias), lower(?)) > 0))"
            )
            args += [token, token]
        rows = self.con.execute(sql + " ORDER BY name", args).fetchall()
        return [Profile.from_row(r) for r in rows]

    def aliases(self, profile_id: str) -> list[str]:
        rows = self.con.execute(
            "SELECT alias FROM profile_aliases WHERE profile_id = ? ORDER BY alias", (profile_id,)
        )
        return [r[0] for r in rows]

    # -- writes -----------------------------------------------------------------------

    def add(
        self,
        name: str,
        platform: str,
        params: Mapping[str, Any],
        *,
        environment: str | None = None,
        classification: str = "internal",
        tags: Iterable[str] = (),
        profile_id: str | None = None,
    ) -> Profile:
        now = _now()
        with self.transaction():
            self._check_free(name)
            profile_id = profile_id or uuid.uuid4().hex
            self.con.execute(
                "INSERT INTO profiles (id, name, platform, environment, params_json, "
                "classification, tags_json, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    profile_id,
                    name,
                    platform,
                    environment,
                    json.dumps(dict(params), sort_keys=True),
                    classification,
                    json.dumps(sorted(set(tags))),
                    now,
                    now,
                ),
            )
        return self.get(profile_id)

    def update(self, ref: str, **fields: Any) -> Profile:
        """Set ``platform``, ``params``, ``environment``, ``classification``, ``tags``,
        ``secret_ref`` or ``archived_at``."""
        columns = {
            "platform": ("platform", lambda v: v),
            "archived_at": ("archived_at", lambda v: v),
            "params": ("params_json", lambda v: json.dumps(dict(v), sort_keys=True)),
            "environment": ("environment", lambda v: v),
            "classification": ("classification", lambda v: v),
            "tags": ("tags_json", lambda v: json.dumps(sorted(set(v)))),
            "secret_ref": ("secret_ref", lambda v: v),
        }
        with self.transaction():
            profile = self.get(ref)
            for key, value in fields.items():
                column, encode = columns[key]
                self.con.execute(
                    f"UPDATE profiles SET {column} = ? WHERE id = ?", (encode(value), profile.id)
                )
            self._touch(profile.id)
        return self.get(profile.id)

    def rename(self, ref: str, new_name: str) -> Profile:
        with self.transaction():
            profile = self.get(ref)
            owner = self.con.execute(
                "SELECT profile_id FROM profile_aliases WHERE alias = ?", (new_name,)
            ).fetchone()
            if owner is not None and owner[0] == profile.id:  # taking an old name back
                self.con.execute("DELETE FROM profile_aliases WHERE alias = ?", (new_name,))
            else:
                self._check_free(new_name)
            self.con.execute("UPDATE profiles SET name = ? WHERE id = ?", (new_name, profile.id))
            self.con.execute(
                "INSERT INTO profile_aliases (alias, profile_id) VALUES (?, ?)",
                (profile.name, profile.id),
            )
            self._touch(profile.id)
        return self.get(profile.id)

    def clone(self, ref: str, new_name: str) -> Profile:
        """A copy with a new id. The secret binding is not copied."""
        source = self.get(ref)
        return self.add(
            new_name,
            source.platform,
            source.params,
            environment=source.environment,
            classification=source.classification,
            tags=source.tags,
        )

    def archive(self, ref: str) -> Profile:
        with self.transaction():
            profile = self.get(ref)
            if profile.archived_at is None:
                self.con.execute(
                    "UPDATE profiles SET archived_at = ? WHERE id = ?", (_now(), profile.id)
                )
                self._touch(profile.id)
        return self.get(profile.id)

    def unarchive(self, ref: str) -> Profile:
        with self.transaction():
            profile = self.get(ref)
            if profile.archived_at is not None:
                self.con.execute(
                    "UPDATE profiles SET archived_at = NULL WHERE id = ?", (profile.id,)
                )
                self._touch(profile.id)
        return self.get(profile.id)

    def lookup(self, ref: str) -> Profile | None:
        try:
            return self.get(ref)
        except HandlerError:
            return None

    def add_alias(self, alias: str, profile_id: str) -> bool:
        """Add ``alias`` if no profile or alias uses it yet."""
        if self.lookup(alias) is not None or not PROFILE_NAME.match(alias):
            return False
        self.con.execute(
            "INSERT INTO profile_aliases (alias, profile_id) VALUES (?, ?)", (alias, profile_id)
        )
        return True

    def record_access(self, profile_id: str, operation: str, run_id: str | None) -> None:
        self.con.execute(
            "INSERT INTO access_history (profile_id, operation, run_id, at) VALUES (?, ?, ?, ?)",
            (profile_id, operation, run_id, _now()),
        )

    def record_test(self, run_id: str, profile_id: str, status: str, error_code: str | None):
        self.con.execute(
            "INSERT INTO connection_tests (run_id, profile_id, status, error_code, at) "
            "VALUES (?, ?, ?, ?, ?)",
            (run_id, profile_id, status, error_code, _now()),
        )

    # -- helpers ----------------------------------------------------------------------

    def transaction(self) -> AbstractContextManager[None]:
        """One write transaction; store methods called inside it join it."""
        return transaction(self.con)

    def _check_free(self, name: str) -> None:
        if not PROFILE_NAME.match(name):
            raise _invalid(
                "BAD_PROFILE_NAME",
                "Profile names are 1-64 characters of letters, digits, '_', '.' or '-', "
                "starting with a letter or digit.",
            )
        taken = self.con.execute(
            "SELECT 1 FROM profiles WHERE name = ?1 OR id = ?1 "
            "UNION SELECT 1 FROM profile_aliases WHERE alias = ?1",
            (name,),
        ).fetchone()
        if taken:
            raise _invalid("PROFILE_EXISTS", f"The name {name!r} is already used by a profile.")

    def _touch(self, profile_id: str) -> None:
        self.con.execute("UPDATE profiles SET updated_at = ? WHERE id = ?", (_now(), profile_id))


class VaultResolver:
    """Resolves ``profile=`` for the database handlers and records each use."""

    def resolve(
        self, settings: Mapping[str, Any], ref: str, *, operation: str, run_id: str | None
    ) -> Profile:
        with ProfileStore.open(paths.home(settings), create=False) as store:
            profile = store.get(ref)
            if profile.archived_at is not None:
                raise _invalid("PROFILE_ARCHIVED", f"Profile {profile.name!r} is archived.")
            store.record_access(profile.id, operation, run_id)
        return profile

    def secret(self, ref: str) -> str:
        from debox.vault import secrets

        return secrets.load(ref)

    def store_secret(self, ref: str, value: str) -> None:
        from debox.vault import secrets

        if not ref.startswith(secrets.PREFIX):
            raise _invalid("INVALID_PARAMS", "unknown secret reference")
        secrets.store(ref.removeprefix(secrets.PREFIX), value)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)


def _not_found(detail: str) -> HandlerError:
    return _invalid("PROFILE_NOT_FOUND", f"Profile not found: {detail}. See `debox vault list`.")
