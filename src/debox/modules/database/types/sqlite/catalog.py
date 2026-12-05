"""SQLite catalog (``sqlite_schema`` and ``PRAGMA table_xinfo``) and DDL export.

A file has one schema, ``main``. Objects are tables, views, indexes and triggers
(internal ``sqlite_*`` objects are left out); DDL is ``sqlite_schema.sql`` as stored.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from debox.contracts.catalog import COLLECTED, Coverage
from debox.modules.database.adapter import DdlObject
from debox.modules.database.catalog import CatalogCollection

SCHEMA = "main"
RANK = {"table": 0, "view": 1, "index": 2, "trigger": 3}


def parse_schemas(schemas: list[str]) -> tuple[str, ...]:
    if any(s.lower() != SCHEMA for s in schemas):
        raise ValueError("A SQLite file has one schema: main.")
    return (SCHEMA,) if schemas else ()


def _objects(con: sqlite3.Connection) -> list[tuple[str, str, str | None, str | None]]:
    return con.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' "
        "ORDER BY type, name"
    ).fetchall()


def affinity(declared: str) -> str:
    """SQLite's type affinity for a declared column type (section 3.1 of the docs)."""
    t = declared.upper()
    if "INT" in t:
        return "integer"
    if any(k in t for k in ("CHAR", "CLOB", "TEXT")):
        return "text"
    if not t or "BLOB" in t:
        return "blob"
    if any(k in t for k in ("REAL", "FLOA", "DOUB")):
        return "real"
    return "numeric"


class SqliteCatalogCollector:
    def parse_schemas(self, schemas: list[str]) -> tuple[str, ...]:
        return parse_schemas(schemas)

    def collect(self, connection: Any, schemas: tuple[str, ...]) -> CatalogCollection:
        objects = _objects(connection)
        object_rows = [
            {
                "schema": SCHEMA,
                "name": name,
                "object_type": kind,
                "status": "valid",
                "created": None,
                "last_ddl_at": None,
                "comment": None,
                "native": {"table": table} if kind in ("index", "trigger") else {},
            }
            for kind, name, table, _ in objects
        ]
        columns = []
        for kind, name, _, _ in objects:
            if kind not in ("table", "view"):
                continue
            for cid, column, declared, notnull, default, pk, hidden in connection.execute(
                f"PRAGMA main.table_xinfo({_quote(name)})"
            ):
                columns.append(
                    {
                        "schema": SCHEMA,
                        "table": name,
                        "column": column,
                        "position": cid + 1,
                        "data_type": declared,
                        "logical_type": affinity(declared),
                        "length": None,
                        "precision": None,
                        "scale": None,
                        "nullable": not notnull and not pk,
                        "default": default,
                        "comment": None,
                        "native": {
                            "primary_key_position": pk or None,
                            "generated": hidden in (2, 3),
                            "hidden": hidden == 1,
                        },
                    }
                )
        version = connection.execute("SELECT sqlite_version()").fetchone()[0]
        return CatalogCollection(
            scope={"schemas": [SCHEMA], "requested": list(schemas), "default_scope": not schemas},
            system={"platform": "sqlite", "sqlite_version": version},
            rows={
                "schemas": [{"schema": SCHEMA, "created": None, "native": {}}],
                "objects": object_rows,
                "columns": columns,
            },
            coverage=[
                Coverage(
                    n,
                    COLLECTED,
                    ("sqlite_schema",) if n != "columns" else ("pragma table_xinfo",),
                    "all",
                )
                for n in ("schemas", "objects", "columns")
            ],
        )


class SqliteDdlExporter:
    def parse_schemas(self, schemas: list[str]) -> tuple[str, ...]:
        return parse_schemas(schemas)

    def list_objects(self, connection, schemas):
        objects = {
            name: DdlObject(SCHEMA, kind, name, RANK.get(kind, 9))
            for kind, name, _, sql in _objects(connection)
            if sql
        }
        edges = []
        for _kind, name, table, _ in _objects(connection):
            if name in objects and table in objects and table != name:
                edges.append((objects[name], objects[table]))  # index/trigger → its table
        for kind, name, _, _ in _objects(connection):
            if kind != "table" or name not in objects:
                continue
            for row in connection.execute(f"PRAGMA main.foreign_key_list({_quote(name)})"):
                if row[2] in objects and row[2] != name:
                    edges.append((objects[name], objects[row[2]]))
        return list(objects.values()), edges

    def ddl(self, connection, obj: DdlObject) -> str:
        row = connection.execute(
            "SELECT sql FROM sqlite_schema WHERE name = ? AND type = ?",
            (obj.name, obj.object_type),
        ).fetchone()
        if row is None or row[0] is None:
            raise ValueError(f"No DDL for {obj}.")
        return row[0].rstrip().rstrip(";") + ";\n"


def _quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'
