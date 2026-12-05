"""``state/registry.sqlite``: one SQLite file shared by the registry areas.

Migrations are appended in the order tasks land (lookups first). Never edit a shipped
migration; add a new one.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from debox.state.inventory import PRIMARY, REBUILDABLE, StateItem
from debox.state.sqlite import open_db

REGISTRY_FILE = "state/registry.sqlite"

STATE_ITEMS = (
    StateItem(REGISTRY_FILE, PRIMARY, "file", "lookups, run history and the dataset index"),
    StateItem(REGISTRY_FILE + "-wal", REBUILDABLE, "file", "SQLite journal of the registry"),
    StateItem(REGISTRY_FILE + "-shm", REBUILDABLE, "file", "SQLite journal of the registry"),
)

MIGRATIONS = (
    # 1: lookups (task 2.6). The FTS table stores its own content so rows can be deleted.
    """
    CREATE TABLE lookups (namespace TEXT NOT NULL, key TEXT NOT NULL, value_json TEXT NOT NULL,
      tags_json TEXT NOT NULL DEFAULT '[]', description TEXT, updated_at TEXT NOT NULL,
      PRIMARY KEY (namespace, key));
    CREATE TABLE lookup_history (namespace TEXT NOT NULL, key TEXT NOT NULL, value_json TEXT,
      changed_at TEXT NOT NULL, op TEXT NOT NULL);
    CREATE INDEX lookup_history_key ON lookup_history (namespace, key, changed_at);
    CREATE VIRTUAL TABLE lookups_fts USING fts5(namespace, key, description, tags, value);
    """,
    # 2: run history (task 2.7). params_json is sanitized; result_json is the contract JSON.
    """
    CREATE TABLE runs (run_id TEXT PRIMARY KEY, operation TEXT NOT NULL,
      status TEXT NOT NULL,  -- running | success | partial | failed | abandoned
      attempt_of TEXT REFERENCES runs(run_id), params_json TEXT NOT NULL,
      pid INTEGER, heartbeat_at TEXT, safety_tier TEXT, started_at TEXT NOT NULL,
      duration_ms INTEGER, error_code TEXT, result_json TEXT);
    CREATE INDEX runs_started ON runs (started_at);
    CREATE TABLE run_events (run_id TEXT NOT NULL REFERENCES runs(run_id), at TEXT NOT NULL,
      kind TEXT NOT NULL, detail_json TEXT);  -- progress | cancel
    CREATE INDEX run_events_run ON run_events (run_id, at);
    """,
    # 3: dataset registry (task 2.8). Rebuildable from datasets/*/*/manifest.json.
    """
    CREATE TABLE datasets (name TEXT PRIMARY KEY, tags_json TEXT NOT NULL DEFAULT '[]',
      purpose TEXT, classification TEXT NOT NULL DEFAULT 'internal', retention_days INTEGER);
    CREATE TABLE dataset_versions (version_id TEXT PRIMARY KEY,
      dataset TEXT NOT NULL REFERENCES datasets(name), version INTEGER NOT NULL, run_id TEXT,
      format TEXT, path TEXT NOT NULL UNIQUE, row_count INTEGER, bytes INTEGER,
      manifest_sha256 TEXT NOT NULL, extracted_at TEXT NOT NULL, expired_at TEXT,
      cache_key TEXT, classification TEXT, UNIQUE (dataset, version));
    CREATE TABLE dataset_inputs (version_id TEXT NOT NULL, input_version_id TEXT NOT NULL,
      evidence TEXT NOT NULL DEFAULT 'declared', PRIMARY KEY (version_id, input_version_id));
    CREATE TABLE artifacts (path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, bytes INTEGER,
      run_id TEXT, source_version_id TEXT, kind TEXT, classification TEXT,
      created_at TEXT NOT NULL, retention_days INTEGER);
    """,
    # 4: query registry (task 3.6). The SQL text lives in queries/<engine>/<name>.<rev12>.sql.
    """
    CREATE TABLE queries (name TEXT PRIMARY KEY, engine TEXT NOT NULL, description TEXT,
      tags_json TEXT NOT NULL DEFAULT '[]', revision TEXT NOT NULL, updated_at TEXT NOT NULL);
    CREATE TABLE query_revisions (name TEXT NOT NULL REFERENCES queries(name),
      revision TEXT NOT NULL, path TEXT NOT NULL, binds_json TEXT NOT NULL,
      created_at TEXT NOT NULL, PRIMARY KEY (name, revision));
    CREATE VIRTUAL TABLE queries_fts USING fts5(name, description, tags, sql);
    """,
    # 5: mapping projects (task 3.7). Revision files: mappings/<project>/revisions/r0003.json.
    """
    CREATE TABLE mapping_projects (name TEXT PRIMARY KEY, source_ref TEXT NOT NULL,
      target_ref TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE mapping_revisions (project TEXT NOT NULL REFERENCES mapping_projects(name),
      rev INTEGER NOT NULL, sha256 TEXT NOT NULL, parent INTEGER,
      status TEXT NOT NULL,  -- draft | in_review | approved | rejected | superseded
      note TEXT, created_at TEXT NOT NULL, decided_at TEXT, PRIMARY KEY (project, rev));
    """,
    # 6: item marks (everyday helpers). Primary state: never rebuilt from anything else.
    """
    CREATE TABLE item_marks (kind TEXT NOT NULL, name TEXT NOT NULL,
      pinned INTEGER NOT NULL DEFAULT 0, category TEXT, note TEXT, updated_at TEXT NOT NULL,
      PRIMARY KEY (kind, name));
    CREATE INDEX item_marks_category ON item_marks (category);
    """,
    # 7: evolution. Renames are applied when reading run history, which is never rewritten.
    """
    ALTER TABLE item_marks ADD COLUMN archived_at TEXT;
    ALTER TABLE item_marks ADD COLUMN superseded_by TEXT;
    CREATE TABLE item_renames (kind TEXT NOT NULL, old TEXT NOT NULL, new TEXT NOT NULL,
      at TEXT NOT NULL);
    CREATE INDEX item_renames_new ON item_renames (kind, new);
    """,
)


def open_registry(home: Path) -> sqlite3.Connection:
    return open_db(home / REGISTRY_FILE, MIGRATIONS)
