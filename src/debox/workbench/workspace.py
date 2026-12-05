"""Workspaces: ``<home>/workspaces/<name>/``.

``workspace.toml`` (primary state) pins every input: a dataset version, or a list of
scope files with their sha256. ``workspace.duckdb`` only holds views over those inputs
and results; it is rebuildable, so deleting it loses nothing. ``exports/`` holds files
written by ``ws.export`` (data tier).

DuckDB connections may only read and write under the home's ``datasets``, ``files`` and
the workspace folder. This guards against mistakes, not against a hostile query: the
user's own SQL runs with the user's own rights.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tomllib
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory
from debox.contracts.manifest import MANIFEST_FILENAME
from debox.datasets.publish import DATASET_NAME
from debox.runtime import HandlerError
from debox.state.guard import ensure_outside_worktree
from debox.state.inventory import DATA, PRIMARY, REBUILDABLE, StateItem
from debox.storage.scope import Scope

STATE_ITEMS = (
    StateItem("workspaces/*/workspace.toml", PRIMARY, "file", "workspace definition and pins"),
    StateItem("workspaces/*/notebooks", PRIMARY, "dir", "workspace notebooks"),
    StateItem("workspaces/*/queries", PRIMARY, "dir", "workspace queries"),
    StateItem("workspaces/*/workspace.duckdb", REBUILDABLE, "file", "views; rebuilt by attach"),
    StateItem("workspaces/*/workspace.duckdb.wal", REBUILDABLE, "file", "DuckDB journal"),
    StateItem("workspaces/*/exports", DATA, "dir", "files exported from the workspace"),
)

VIEW_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
FORMATS = {
    ".parquet": "parquet",
    ".csv": "csv",
    ".tsv": "csv",
    ".json": "json",
    ".jsonl": "json",
    ".ndjson": "json",
}
READERS = {"parquet": "read_parquet", "csv": "read_csv", "json": "read_json"}
LEVELS = ("public", "internal", "confidential", "restricted")


class Workspace:
    def __init__(self, home: Path, name: str) -> None:
        if not isinstance(name, str) or not DATASET_NAME.match(name):
            raise _invalid(
                "BAD_WORKSPACE_NAME",
                "Workspace names are 1-100 characters of lowercase a-z, 0-9, '_', '.' or '-'.",
            )
        self.home = ensure_outside_worktree(Path(home)).resolve()
        self.name = name
        self.dir = self.home / "workspaces" / name
        self.definition_path = self.dir / "workspace.toml"
        self.db_path = self.dir / "workspace.duckdb"
        self.exports = self.dir / "exports"

    # -- definition -------------------------------------------------------------------

    def exists(self) -> bool:
        return self.definition_path.is_file()

    def create(self, *, classification: str | None, description: str | None) -> dict[str, Any]:
        if self.exists():
            raise _invalid("WORKSPACE_EXISTS", f"Workspace {self.name!r} already exists.")
        if classification is not None and classification not in LEVELS:
            raise _invalid("INVALID_PARAMS", f"classification must be one of {', '.join(LEVELS)}")
        for sub in ("notebooks", "queries", "exports"):
            (self.dir / sub).mkdir(parents=True, exist_ok=True)
        definition = {
            "name": self.name,
            "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "classification": classification,
            "description": description,
            "inputs": {},
        }
        self.save(definition)
        return definition

    def load(self) -> dict[str, Any]:
        try:
            definition = tomllib.loads(self.definition_path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise _invalid("WORKSPACE_NOT_FOUND", f"No workspace {self.name!r}.") from exc
        definition.setdefault("inputs", {})
        return definition

    def save(self, definition: Mapping[str, Any]) -> None:
        tmp = self.definition_path.with_suffix(".toml.tmp")
        tmp.write_text(to_toml(definition), encoding="utf-8")
        tmp.replace(self.definition_path)

    # -- DuckDB -----------------------------------------------------------------------

    def connect(self, *, read_only: bool = False):
        import duckdb  # the 'data' extra; checked by the handlers

        try:
            if read_only and not self.db_path.exists():  # read-only cannot create the file
                duckdb.connect(str(self.db_path)).close()
            con = duckdb.connect(str(self.db_path), read_only=read_only)
        except (duckdb.IOException, duckdb.ConnectionException) as exc:
            raise HandlerError(
                ErrorCategory.EXECUTION,
                "WORKSPACE_BUSY",
                f"Workspace {self.name!r} is open for writing in another process.",
            ) from exc
        allowed = [str(p) + os.sep for p in (self.home / "datasets", self.home / "files", self.dir)]
        con.execute("SET allowed_directories = " + _sql_list(allowed))
        con.execute("SET enable_external_access = false")
        con.execute("SET lock_configuration = true")
        return con

    def view_sql(self, view: str, spec: Mapping[str, Any]) -> str:
        reader = READERS[spec.get("format", "parquet")]
        files = self.input_files(spec)
        schema, _, name = view.rpartition(".")  # "s.t" from ws.attach --as-schema
        create = f"CREATE SCHEMA IF NOT EXISTS {_ident(schema)}; " if schema else ""
        qualified = f"{_ident(schema)}.{_ident(name)}" if schema else _ident(view)
        return (
            f"{create}CREATE OR REPLACE VIEW {qualified} AS SELECT * FROM {reader}"
            f"({_sql_list(files)})"
        )

    def input_files(self, spec: Mapping[str, Any], *, verify: bool = False) -> list[str]:
        """Absolute paths of an input's pinned files; with ``verify``, check them."""
        if "version_id" in spec:
            directory = self.home / "datasets" / spec["dataset"] / spec["version_id"]
            try:
                manifest = json.loads((directory / MANIFEST_FILENAME).read_text(encoding="utf-8"))
            except FileNotFoundError as exc:
                raise _invalid(
                    "DATASET_MISSING", f"{spec['version_id']} is no longer on disk."
                ) from exc
            return [
                str(directory / f["path"])
                for f in manifest["files"]
                if f["path"].endswith(".parquet")
            ]
        scope = Scope(self.home, spec["scope"])
        files = []
        for pinned in spec["files"]:
            path = scope.path(pinned["path"], parents=False).resolve()
            if verify and (not path.is_file() or sha256(path) != pinned["sha256"]):
                raise _invalid(
                    "SCOPE_INPUT_CHANGED",
                    f"{spec['scope']}/{pinned['path']} changed or is gone since it was attached; "
                    "attach it again to re-pin.",
                )
            files.append(str(path))
        return files

    def classification(self, levels: list[str | None]) -> str:
        known = [lv for lv in [self.load().get("classification"), *levels] if lv in LEVELS]
        return max(known, key=LEVELS.index) if known else "internal"


def to_toml(document: Mapping[str, Any]) -> str:
    """Top-level values, then one ``[table]`` per mapping value (inline tables inside)."""
    lines = [
        f"{k} = {_value(v)}"
        for k, v in document.items()
        if v is not None and not isinstance(v, Mapping)
    ]
    for key, table in document.items():
        if isinstance(table, Mapping):
            lines += ["", f"[{key}]"]
            lines += [f"{_key(k)} = {_value(v)}" for k, v in sorted(table.items()) if v is not None]
    return "\n".join(lines) + "\n"


def _key(key: str) -> str:
    return key if re.fullmatch(r"[A-Za-z0-9_-]+", key) else json.dumps(key, ensure_ascii=False)


def _value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return json.dumps(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)  # JSON strings are TOML basic strings
    if isinstance(value, list | tuple):
        return "[" + ", ".join(_value(v) for v in value) + "]"
    if isinstance(value, Mapping):
        return "{ " + ", ".join(f"{k} = {_value(v)}" for k, v in value.items()) + " }"
    raise TypeError(f"cannot write {type(value).__name__} to TOML")


def format_of(path: str) -> str:
    fmt = FORMATS.get(Path(path).suffix.lower())
    if fmt is None:
        raise _invalid(
            "UNSUPPORTED_FORMAT",
            f"{Path(path).name}: use .parquet, .csv, .tsv, .json, .jsonl or .ndjson.",
        )
    return fmt


def check_view_name(name: Any) -> str:
    if not isinstance(name, str) or not VIEW_NAME.match(name):
        raise _invalid(
            "BAD_VIEW_NAME",
            "View names are 1-63 characters of a-z, 0-9 and '_', not a digit first.",
        )
    return name


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def literal(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"


def _sql_list(items: list[str]) -> str:
    return "[" + ", ".join(literal(i) for i in items) + "]"


def _ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
