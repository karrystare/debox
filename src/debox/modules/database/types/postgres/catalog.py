"""PostgreSQL catalog collection into the normalized catalog datasets.

Reads ``pg_catalog`` only. Unlike ``information_schema``, which hides objects the account
has no privilege on, ``pg_catalog`` lists every object in the database, so coverage
records ``visibility = "all"``. Each dataset runs on its own: a failed query is recorded
as a collection error and in that dataset's coverage, and the others are still
collected. Nothing here writes to the database. ``source_code`` holds view, function and
trigger definitions; ``dependencies`` holds view-to-relation references.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from typing import Any

from debox.contracts import Issue
from debox.contracts.catalog import COLLECTED, DENIED, PARTIAL, Coverage
from debox.modules.database.catalog import CatalogCollection

from . import errors
from .connection_test import session_identity
from .permissions import ObjectRef, RequirementError

_RELKINDS = {
    "r": "table",
    "p": "table",
    "v": "view",
    "m": "materialized_view",
    "S": "sequence",
    "i": "index",
    "I": "index",
    "f": "foreign_table",
}
_PROKINDS = {"f": "function", "p": "procedure", "a": "aggregate", "w": "function"}
_CONSTRAINT_TYPES = {
    "p": "primary_key",
    "u": "unique",
    "f": "foreign_key",
    "c": "check",
    "x": "exclusion",
}
_FK_RULES = {"a": "NO ACTION", "r": "RESTRICT", "c": "CASCADE", "n": "SET NULL", "d": "SET DEFAULT"}
_PARTITION_STRATEGY = {"r": "range", "l": "list", "h": "hash"}

_INTEGER = {"int2", "int4", "int8", "oid", "smallserial", "serial", "bigserial"}
_STRING = {"varchar", "bpchar", "char", "name", "uuid", "citext", "inet", "cidr", "macaddr"}
_SYSTEM_SCHEMAS = "n.nspname NOT LIKE 'pg\\_%%' AND n.nspname <> 'information_schema'"


def logical_type(type_name: str, precision: int | None, scale: int | None) -> str:
    """Map a PostgreSQL type name (``pg_type.typname``) onto a portable logical type."""
    name = (type_name or "").lower()
    if name.startswith("_"):
        return "array"
    if name in _INTEGER:
        return "integer"
    if name == "numeric":
        return "integer" if scale == 0 and precision is not None else "decimal"
    if name == "money":
        return "decimal"
    if name in ("float4", "float8"):
        return "float"
    if name in _STRING:
        return "string"
    if name == "text":
        return "text"
    if name == "bytea":
        return "binary"
    if name == "date":
        return "date"
    if name == "timestamp":
        return "timestamp"
    if name == "timestamptz":
        return "timestamp_tz"
    if name in ("time", "timetz"):
        return "time"
    if name == "interval":
        return "interval"
    if name == "bool":
        return "boolean"
    if name in ("json", "jsonb"):
        return "json"
    if name == "xml":
        return "xml"
    return "other"


def numeric_modifiers(type_name: str, typmod: int) -> tuple[int | None, int | None, int | None]:
    """(length, precision, scale) from an attribute's type modifier."""
    if typmod is None or typmod < 0:
        return None, None, None
    if type_name in ("varchar", "bpchar"):
        return typmod - 4, None, None
    if type_name == "numeric":
        return None, ((typmod - 4) >> 16) & 0xFFFF, (typmod - 4) & 0xFFFF
    return None, None, None


class PostgresCatalogCollector:
    def parse_schemas(self, schemas: list[str]) -> tuple[str, ...]:
        names = []
        for text in schemas:
            try:
                ref = ObjectRef.parse(text)
            except RequirementError as exc:
                raise ValueError(f"Not a valid schema name: {text!r}.") from exc
            if ref.owner is not None:
                raise ValueError(f"Not a valid schema name: {text!r}.")
            if ref.name not in names:
                names.append(ref.name)
        return tuple(names)

    def collect(self, connection: Any, schemas: tuple[str, ...]) -> CatalogCollection:
        return _Collection(connection, schemas).run()


class _Collection:
    def __init__(self, connection: Any, schemas: tuple[str, ...]) -> None:
        self.connection = connection
        self.requested = schemas
        self.result = CatalogCollection(scope={})
        self.failed: dict[str, list[str]] = defaultdict(list)
        self.sources: dict[str, list[str]] = defaultdict(list)
        self.notes: dict[str, list[str]] = defaultdict(list)

    def query(self, dataset: str, source: str, sql: str) -> list[dict]:
        """Run ``sql`` with ``%(schemas)s`` bound to the scope; rows as dicts."""
        if source not in self.sources[dataset]:
            self.sources[dataset].append(source)
        try:
            with self.connection.cursor() as cur:
                cur.execute(sql, {"schemas": list(getattr(self, "schemas", ()))})
                names = [d[0] for d in cur.description]
                return [dict(zip(names, row, strict=True)) for row in cur.fetchall()]
        except Exception as exc:  # noqa: BLE001 - recorded per dataset
            self.failed[dataset].append(source)
            self.result.collection_errors.append(
                {"dataset": dataset, "source": source, **errors.diagnose(exc).as_dict()}
            )
            return []

    def run(self) -> CatalogCollection:
        try:
            identity = session_identity(self.connection)
        except Exception as exc:  # noqa: BLE001
            identity = {}
            self.result.collection_errors.append(
                {"dataset": "system", "source": "session", **errors.diagnose(exc).as_dict()}
            )
        self.schemas = self.requested or self._default_scope()
        self.result.scope = {
            "schemas": list(self.schemas),
            "requested": list(self.requested),
            "default_scope": not self.requested,
            "session_user": identity.get("session_user"),
        }
        self.result.system = {"platform": "postgres", **identity}

        steps = (
            ("schemas", self._schemas),
            ("objects", self._objects),
            ("columns", self._columns),
            ("constraints", self._constraints),
            ("constraint_columns", self._constraint_columns),
            ("indexes", self._indexes),
            ("index_columns", self._index_columns),
            ("partitions", self._partitions),
            ("statistics", self._statistics),
            ("source_code", self._source_code),
            ("dependencies", self._dependencies),
        )
        for name, step in steps:
            self.result.rows[name] = step() if self.schemas else []
            self.result.coverage.append(self._coverage(name))

        if not self.schemas:
            self.result.warnings.append(
                Issue(
                    "EMPTY_CATALOG_SCOPE",
                    "No user schema with objects was found; nothing was collected.",
                )
            )
        return self.result

    def _coverage(self, dataset: str) -> Coverage:
        sources = tuple(self.sources[dataset])
        failed = self.failed[dataset]
        if not failed:
            status = COLLECTED
        elif len(failed) == len(sources):
            status = DENIED
        else:
            status = PARTIAL
        return Coverage(
            dataset=dataset,
            status=status,
            sources=sources,
            visibility="all",
            notes=tuple(self.notes[dataset]),
        )

    def _default_scope(self) -> tuple[str, ...]:
        rows = self.query(
            "schemas",
            "pg_namespace",
            "SELECT n.nspname FROM pg_namespace n "
            f"WHERE {_SYSTEM_SCHEMAS} "
            "AND (EXISTS (SELECT 1 FROM pg_class c WHERE c.relnamespace = n.oid) "
            "OR EXISTS (SELECT 1 FROM pg_proc p WHERE p.pronamespace = n.oid)) "
            "ORDER BY n.nspname",
        )
        return tuple(r["nspname"] for r in rows)

    # -- datasets ---------------------------------------------------------------------

    def _schemas(self) -> list[dict]:
        rows = self.query(
            "schemas",
            "pg_namespace",
            "SELECT n.nspname, pg_get_userbyid(n.nspowner) AS owner, "
            "obj_description(n.oid, 'pg_namespace') AS comment "
            "FROM pg_namespace n WHERE n.nspname = ANY(%(schemas)s) ORDER BY n.nspname",
        )
        found = {r["nspname"] for r in rows}
        missing = [s for s in self.schemas if s not in found]
        if missing:
            self.notes["schemas"].append(f"not found: {', '.join(missing)}")
        return [
            {"schema": r["nspname"], "created": None, "native": {"owner": r["owner"]}} for r in rows
        ]

    def _objects(self) -> list[dict]:
        out = []
        for r in self.query(
            "objects",
            "pg_class",
            "SELECT n.nspname, c.relname, c.relkind, c.relpersistence, "
            "pg_get_userbyid(c.relowner) AS owner, obj_description(c.oid, 'pg_class') AS comment "
            "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = ANY(%(schemas)s) AND c.relkind IN ('r','p','v','m','S','i','I','f') "
            "AND NOT c.relispartition ORDER BY n.nspname, c.relname",
        ):
            kind = _RELKINDS[r["relkind"]]
            out.append(
                {
                    "schema": r["nspname"],
                    "name": r["relname"],
                    "object_type": kind,
                    "status": "valid",
                    "created": None,
                    "last_ddl_at": None,
                    "comment": r["comment"],
                    "native": {
                        "relkind": r["relkind"],
                        "owner": r["owner"],
                        "temporary": r["relpersistence"] == "t",
                        "unlogged": r["relpersistence"] == "u",
                        "partitioned": r["relkind"] in ("p", "I"),
                    },
                }
            )
        for r in self.query(
            "objects",
            "pg_proc",
            "SELECT n.nspname, p.proname, p.prokind, pg_get_userbyid(p.proowner) AS owner, "
            "pg_get_function_identity_arguments(p.oid) AS arguments, "
            "obj_description(p.oid, 'pg_proc') AS comment "
            "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = ANY(%(schemas)s) ORDER BY n.nspname, p.proname",
        ):
            out.append(
                {
                    "schema": r["nspname"],
                    "name": r["proname"],
                    "object_type": _PROKINDS.get(r["prokind"], "other"),
                    "status": "valid",
                    "created": None,
                    "last_ddl_at": None,
                    "comment": r["comment"],
                    "native": {"owner": r["owner"], "arguments": r["arguments"]},
                }
            )
        for r in self.query(
            "objects",
            "pg_trigger",
            "SELECT n.nspname, t.tgname, c.relname, t.tgenabled "
            "FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = ANY(%(schemas)s) AND NOT t.tgisinternal "
            "ORDER BY n.nspname, t.tgname",
        ):
            out.append(
                {
                    "schema": r["nspname"],
                    "name": r["tgname"],
                    "object_type": "trigger",
                    "status": "disabled" if r["tgenabled"] == "D" else "valid",
                    "created": None,
                    "last_ddl_at": None,
                    "comment": None,
                    "native": {"table": r["relname"]},
                }
            )
        self.notes["objects"].append("PostgreSQL does not record creation or last DDL times")
        return out

    def _columns(self) -> list[dict]:
        rows = self.query(
            "columns",
            "pg_attribute",
            "SELECT n.nspname, c.relname, a.attname, a.attnum, "
            "format_type(a.atttypid, a.atttypmod) AS data_type, a.atttypmod, "
            "CASE WHEN t.typtype = 'd' THEN bt.typname ELSE t.typname END AS typname, "
            "t.typtype, NOT a.attnotnull AS nullable, a.attidentity, a.attgenerated, "
            "pg_get_expr(d.adbin, d.adrelid) AS default_value, "
            "col_description(c.oid, a.attnum) AS comment "
            "FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "JOIN pg_type t ON t.oid = a.atttypid "
            "LEFT JOIN pg_type bt ON bt.oid = t.typbasetype "
            "LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum "
            "WHERE n.nspname = ANY(%(schemas)s) AND c.relkind IN ('r','p','v','m','f') "
            "AND NOT c.relispartition AND a.attnum > 0 AND NOT a.attisdropped "
            "ORDER BY n.nspname, c.relname, a.attnum",
        )
        out = []
        for r in rows:
            typname = r["typname"]
            typmod = r["atttypmod"]
            if r["typtype"] == "d":
                typmod = -1  # a domain's modifier is on its base type
            length, precision, scale = numeric_modifiers(typname, typmod)
            logical = "string" if r["typtype"] == "e" else logical_type(typname, precision, scale)
            out.append(
                {
                    "schema": r["nspname"],
                    "table": r["relname"],
                    "column": r["attname"],
                    "position": r["attnum"],
                    "data_type": r["data_type"],
                    "logical_type": logical,
                    "length": length,
                    "precision": precision,
                    "scale": scale,
                    "nullable": r["nullable"],
                    "default": r["default_value"],
                    "comment": r["comment"],
                    "native": {
                        "type_name": typname,
                        "identity": {"a": "always", "d": "by_default"}.get(r["attidentity"]),
                        "generated": r["attgenerated"] == "s",
                    },
                }
            )
        return out

    def _constraints(self) -> list[dict]:
        rows = self.query(
            "constraints",
            "pg_constraint",
            "SELECT n.nspname, c.relname, k.conname, k.contype, k.condeferrable, "
            "k.condeferred, k.convalidated, k.confdeltype, k.confupdtype, "
            "pg_get_constraintdef(k.oid) AS definition, "
            "rn.nspname AS r_schema, rc.relname AS r_table, "
            "(SELECT p.conname FROM pg_constraint p WHERE p.conrelid = k.confrelid "
            " AND p.conindid = k.conindid AND p.contype IN ('p','u') LIMIT 1) AS r_constraint, "
            "i.relname AS index_name "
            "FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "LEFT JOIN pg_class rc ON rc.oid = k.confrelid "
            "LEFT JOIN pg_namespace rn ON rn.oid = rc.relnamespace "
            "LEFT JOIN pg_class i ON i.oid = k.conindid "
            "WHERE n.nspname = ANY(%(schemas)s) AND NOT c.relispartition "
            "AND k.contype IN ('p','u','f','c','x') "
            "ORDER BY n.nspname, c.relname, k.conname",
        )
        self.notes["constraints"].append("NOT NULL is reported on columns, not as constraints")
        out = []
        for r in rows:
            kind = _CONSTRAINT_TYPES[r["contype"]]
            out.append(
                {
                    "schema": r["nspname"],
                    "table": r["relname"],
                    "constraint": r["conname"],
                    "constraint_type": kind,
                    "enabled": True,
                    "validated": r["convalidated"],
                    "deferrable": r["condeferrable"],
                    "condition": r["definition"] if kind == "check" else None,
                    "referenced_schema": r["r_schema"],
                    "referenced_table": r["r_table"],
                    "referenced_constraint": r["r_constraint"],
                    "delete_rule": _FK_RULES.get(r["confdeltype"])
                    if kind == "foreign_key"
                    else None,
                    "system_named": False,
                    "native": {
                        "contype": r["contype"],
                        "definition": r["definition"],
                        "deferred": r["condeferred"],
                        "update_rule": _FK_RULES.get(r["confupdtype"])
                        if kind == "foreign_key"
                        else None,
                        "index_name": r["index_name"],
                    },
                }
            )
        return out

    def _constraint_columns(self) -> list[dict]:
        rows = self.query(
            "constraint_columns",
            "pg_constraint",
            "SELECT n.nspname, k.conname, c.relname, a.attname, u.position "
            "FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "CROSS JOIN LATERAL unnest(k.conkey) WITH ORDINALITY AS u(attnum, position) "
            "JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = u.attnum "
            "WHERE n.nspname = ANY(%(schemas)s) AND NOT c.relispartition "
            "AND k.contype IN ('p','u','f','c','x') "
            "ORDER BY n.nspname, k.conname, u.position",
        )
        return [
            {
                "schema": r["nspname"],
                "constraint": r["conname"],
                "table": r["relname"],
                "column": r["attname"],
                "position": r["position"],
            }
            for r in rows
        ]

    def _indexes(self) -> list[dict]:
        rows = self.query(
            "indexes",
            "pg_index",
            "SELECT n.nspname, ic.relname AS index_name, tn.nspname AS table_schema, "
            "tc.relname AS table_name, am.amname, x.indisunique, x.indisprimary, x.indisvalid, "
            "ic.relkind, pg_get_indexdef(x.indexrelid) AS definition "
            "FROM pg_index x JOIN pg_class ic ON ic.oid = x.indexrelid "
            "JOIN pg_namespace n ON n.oid = ic.relnamespace "
            "JOIN pg_class tc ON tc.oid = x.indrelid "
            "JOIN pg_namespace tn ON tn.oid = tc.relnamespace "
            "JOIN pg_am am ON am.oid = ic.relam "
            "WHERE n.nspname = ANY(%(schemas)s) AND NOT ic.relispartition "
            "ORDER BY n.nspname, ic.relname",
        )
        return [
            {
                "schema": r["nspname"],
                "index": r["index_name"],
                "table_schema": r["table_schema"],
                "table": r["table_name"],
                "index_type": r["amname"],
                "unique": r["indisunique"],
                "status": "valid" if r["indisvalid"] else "invalid",
                "partitioned": r["relkind"] == "I",
                "system_named": False,
                "native": {"primary": r["indisprimary"], "definition": r["definition"]},
            }
            for r in rows
        ]

    def _index_columns(self) -> list[dict]:
        rows = self.query(
            "index_columns",
            "pg_index",
            "SELECT n.nspname, ic.relname AS index_name, tn.nspname AS table_schema, "
            "tc.relname AS table_name, k.i + 1 AS position, a.attname, "
            "CASE WHEN x.indkey[k.i] = 0 "
            "THEN pg_get_indexdef(x.indexrelid, k.i + 1, true) END AS expression, "
            "(x.indoption[k.i] & 1) = 1 AS descending "
            "FROM pg_index x JOIN pg_class ic ON ic.oid = x.indexrelid "
            "JOIN pg_namespace n ON n.oid = ic.relnamespace "
            "JOIN pg_class tc ON tc.oid = x.indrelid "
            "JOIN pg_namespace tn ON tn.oid = tc.relnamespace "
            "CROSS JOIN LATERAL generate_series(0, x.indnkeyatts - 1) AS k(i) "
            "LEFT JOIN pg_attribute a ON a.attrelid = x.indrelid AND a.attnum = x.indkey[k.i] "
            "WHERE n.nspname = ANY(%(schemas)s) AND NOT ic.relispartition "
            "ORDER BY n.nspname, ic.relname, k.i",
        )
        return [
            {
                "schema": r["nspname"],
                "index": r["index_name"],
                "table_schema": r["table_schema"],
                "table": r["table_name"],
                "position": r["position"],
                "column": r["attname"],
                "expression": r["expression"],
                "descending": r["descending"],
            }
            for r in rows
        ]

    def _partitions(self) -> list[dict]:
        rows = self.query(
            "partitions",
            "pg_inherits",
            "SELECT pn.nspname, pc.relname AS table_name, c.relname AS partition_name, "
            "row_number() OVER (PARTITION BY pc.oid ORDER BY c.relname) AS position, "
            "pt.partstrat, pg_get_partkeydef(pc.oid) AS key_definition, "
            "pg_get_expr(c.relpartbound, c.oid) AS bound, c.reltuples, "
            "(SELECT array_agg(a.attname ORDER BY k.ord) "
            " FROM unnest(pt.partattrs) WITH ORDINALITY AS k(attnum, ord) "
            " JOIN pg_attribute a ON a.attrelid = pc.oid AND a.attnum = k.attnum) AS key_columns "
            "FROM pg_inherits h JOIN pg_class c ON c.oid = h.inhrelid "
            "JOIN pg_class pc ON pc.oid = h.inhparent "
            "JOIN pg_namespace pn ON pn.oid = pc.relnamespace "
            "JOIN pg_partitioned_table pt ON pt.partrelid = pc.oid "
            "WHERE pn.nspname = ANY(%(schemas)s) AND pc.relkind = 'p' "
            "ORDER BY pn.nspname, pc.relname, c.relname",
        )
        return [
            {
                "schema": r["nspname"],
                "table": r["table_name"],
                "partition": r["partition_name"],
                "position": r["position"],
                "partitioning_type": _PARTITION_STRATEGY.get(r["partstrat"]),
                "key_columns": list(r["key_columns"] or []),
                "bound": r["bound"],
                "row_estimate": _estimate(r["reltuples"]),
                "last_analyzed": None,
                "native": {"key_definition": r["key_definition"]},
            }
            for r in rows
        ]

    def _statistics(self) -> list[dict]:
        rows = self.query(
            "statistics",
            "pg_class",
            "SELECT n.nspname, c.relname, c.reltuples, c.relpages, "
            "pg_total_relation_size(c.oid) AS size_bytes, "
            "greatest(s.last_analyze, s.last_autoanalyze) AS last_analyzed, "
            "s.n_mod_since_analyze "
            "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "LEFT JOIN pg_stat_all_tables s ON s.relid = c.oid "
            "WHERE n.nspname = ANY(%(schemas)s) AND c.relkind IN ('r','m') "
            "AND NOT c.relispartition ORDER BY n.nspname, c.relname",
        )
        return [
            {
                "schema": r["nspname"],
                "table": r["relname"],
                "row_estimate": _estimate(r["reltuples"]),
                "size_bytes": r["size_bytes"],
                "last_analyzed": r["last_analyzed"],
                "stale": None,
                "native": {
                    "pages": r["relpages"],
                    "modified_since_analyze": r["n_mod_since_analyze"],
                },
            }
            for r in rows
        ]

    def _source_code(self) -> list[dict]:
        out = []
        for r in self.query(
            "source_code",
            "pg_class",
            "SELECT n.nspname, c.relname, c.relkind, pg_get_viewdef(c.oid) AS text "
            "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = ANY(%(schemas)s) AND c.relkind IN ('v','m') "
            "ORDER BY n.nspname, c.relname",
        ):
            out.append(
                _source(r["nspname"], r["relname"], _RELKINDS[r["relkind"]], "sql", r["text"])
            )
        for r in self.query(
            "source_code",
            "pg_proc",
            "SELECT n.nspname, p.proname, p.prokind, l.lanname, "
            "pg_get_functiondef(p.oid) AS text "
            "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "JOIN pg_language l ON l.oid = p.prolang "
            "WHERE n.nspname = ANY(%(schemas)s) AND p.prokind <> 'a' "
            "ORDER BY n.nspname, p.proname, p.oid",
        ):
            out.append(
                _source(
                    r["nspname"], r["proname"], _PROKINDS[r["prokind"]], r["lanname"], r["text"]
                )
            )
        for r in self.query(
            "source_code",
            "pg_trigger",
            "SELECT n.nspname, t.tgname, pg_get_triggerdef(t.oid) AS text "
            "FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = ANY(%(schemas)s) AND NOT t.tgisinternal "
            "ORDER BY n.nspname, t.tgname",
        ):
            out.append(_source(r["nspname"], r["tgname"], "trigger", "sql", r["text"]))
        return out

    def _dependencies(self) -> list[dict]:
        rows = self.query(
            "dependencies",
            "pg_depend",
            "SELECT DISTINCT n.nspname, v.relname, v.relkind, rn.nspname AS r_schema, "
            "t.relname AS r_name, t.relkind AS r_kind "
            "FROM pg_depend d JOIN pg_rewrite w ON w.oid = d.objid "
            "JOIN pg_class v ON v.oid = w.ev_class "
            "JOIN pg_namespace n ON n.oid = v.relnamespace "
            "JOIN pg_class t ON t.oid = d.refobjid "
            "JOIN pg_namespace rn ON rn.oid = t.relnamespace "
            "WHERE d.classid = 'pg_rewrite'::regclass AND d.refclassid = 'pg_class'::regclass "
            "AND t.oid <> v.oid AND n.nspname = ANY(%(schemas)s) "
            "ORDER BY 1, 2, 4, 5",
        )
        self.notes["dependencies"].append("view and materialized view references only")
        return [
            {
                "schema": r["nspname"],
                "name": r["relname"],
                "object_type": _RELKINDS.get(r["relkind"], "other"),
                "referenced_schema": r["r_schema"],
                "referenced_name": r["r_name"],
                "referenced_type": _RELKINDS.get(r["r_kind"], "other"),
                "referenced_link": None,
                "native": {"dependency": "rewrite_rule"},
            }
            for r in rows
        ]


def _estimate(reltuples: float | None) -> int | None:
    # -1 means the table was never vacuumed or analyzed.
    return None if reltuples is None or reltuples < 0 else int(reltuples)


def _source(schema: str, name: str, object_type: str, language: str, text: str | None) -> dict:
    text = text or ""
    return {
        "schema": schema,
        "name": name,
        "object_type": object_type,
        "language": language,
        "text": text,
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "lines": text.count("\n") + (0 if text.endswith("\n") or not text else 1),
    }
