"""PostgreSQL account permissions report.

Keeps what the account was granted (role memberships, role attributes, database and
object privileges) apart from what it can do now (read-only probes). Each probe runs on
its own (the connection is in autocommit mode), so one failure never hides the others.
Nothing here creates, changes or drops an object.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from debox.modules.database.reports import (
    DENIED,
    SUPPORTED,
    UNSUPPORTED,
    UNVERIFIED,
    Observation,
    PermissionsReport,
)

from . import errors
from .connection_test import session_identity

METADATA_VIEWS = (
    "pg_catalog.pg_namespace",
    "pg_catalog.pg_class",
    "pg_catalog.pg_attribute",
    "pg_catalog.pg_constraint",
    "pg_catalog.pg_index",
    "pg_catalog.pg_proc",
    "pg_catalog.pg_views",
    "pg_catalog.pg_depend",
    "pg_catalog.pg_roles",
    "pg_catalog.pg_authid",
    "pg_catalog.pg_statistic",
    "information_schema.tables",
    "information_schema.columns",
)
MONITORING_VIEWS = (
    "pg_catalog.pg_stat_activity",
    "pg_catalog.pg_stat_database",
    "pg_catalog.pg_stat_all_tables",
    "pg_catalog.pg_settings",
    "pg_catalog.pg_locks",
)

ROLE_ATTRIBUTES = ("SUPERUSER", "CREATEDB", "CREATEROLE", "REPLICATION", "BYPASSRLS")
DATABASE_PRIVILEGES = ("CONNECT", "CREATE", "TEMPORARY")
# Predefined roles whose membership declares a broad read capability.
READ_ALL_DATA = ("pg_read_all_data",)
READ_ALL_STATS = ("pg_read_all_stats", "pg_monitor")

_IDENTIFIER = re.compile(r'^(?:"[^"]+"|[A-Za-z_][A-Za-z0-9_$]*)$')
_PRIVILEGE = re.compile(r"^[A-Z][A-Z ]*[A-Z]$")


class RequirementError(ValueError):
    """A requested table or privilege is malformed."""


@dataclass(frozen=True)
class ObjectRef:
    """``schema.name`` or ``name``, lowercased unless quoted (PostgreSQL folding)."""

    owner: str | None
    name: str

    @classmethod
    def parse(cls, text: str) -> ObjectRef:
        parts = _split_qualified(text.strip())
        if len(parts) not in (1, 2) or not all(_IDENTIFIER.match(p) for p in parts):
            raise RequirementError(f"Not a valid object name: {text!r}. Use SCHEMA.NAME or NAME.")
        normalized = [p[1:-1] if p.startswith('"') else p.lower() for p in parts]
        if len(parts) == 2:
            return cls(owner=normalized[0], name=normalized[1])
        return cls(None, normalized[0])

    def sql(self) -> str:
        quoted = quote(self.name)
        return f"{quote(self.owner)}.{quoted}" if self.owner else quoted

    def __str__(self) -> str:
        return f"{self.owner}.{self.name}" if self.owner else self.name


def quote(name: str | None) -> str:
    return '"' + (name or "").replace('"', '""') + '"'


def _split_qualified(text: str) -> list[str]:
    parts, buf, quoted = [], "", False
    for ch in text:
        if ch == '"':
            quoted = not quoted
        if ch == "." and not quoted:
            parts.append(buf)
            buf = ""
        else:
            buf += ch
    parts.append(buf)
    return parts


def normalize_privilege(text: str) -> str:
    priv = " ".join(text.upper().split())
    if priv == "TEMP":
        priv = "TEMPORARY"
    if not _PRIVILEGE.match(priv) or priv not in ROLE_ATTRIBUTES + DATABASE_PRIVILEGES:
        raise RequirementError(
            f"Not a valid PostgreSQL privilege: {text!r}. Use a role attribute "
            f"({', '.join(ROLE_ATTRIBUTES)}) or a database privilege "
            f"({', '.join(DATABASE_PRIVILEGES)})."
        )
    return priv


def collect_permissions(
    connection,
    *,
    tables: list[ObjectRef] | tuple = (),
    routines: list[ObjectRef] | tuple = (),
    required_privileges: list[str] | tuple = (),
) -> PermissionsReport:
    """Collect declared grants and run read-only capability probes."""
    collection_errors: list[dict] = []

    def query(source: str, sql: str, params: dict | None = None) -> list[tuple]:
        try:
            return connection.execute(sql, params).fetchall()
        except Exception as exc:  # noqa: BLE001
            collection_errors.append({"source": source, **errors.diagnose(exc).as_dict()})
            return []

    identity = session_identity(connection)
    me = identity.get("current_user")
    database = identity.get("database")

    roles = [
        {"role": r, "admin_option": bool(a), "direct": bool(d), "inherited": bool(u)}
        for r, a, d, u in query(
            "pg_roles",
            "SELECT r.rolname, "
            "EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.roleid = r.oid "
            "AND m.member = (SELECT oid FROM pg_roles WHERE rolname = current_user) "
            "AND m.admin_option), "
            "EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.roleid = r.oid "
            "AND m.member = (SELECT oid FROM pg_roles WHERE rolname = current_user)), "
            "pg_has_role(current_user, r.oid, 'USAGE') "
            "FROM pg_roles r WHERE r.rolname <> current_user "
            "AND pg_has_role(current_user, r.oid, 'MEMBER') ORDER BY r.rolname",
        )
    ]
    session_roles = [r["role"] for r in roles if r["inherited"]]

    attributes = query(
        "pg_roles",
        "SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls "
        "FROM pg_roles WHERE rolname = current_user",
    )
    held_attributes = [
        name
        for name, held in zip(ROLE_ATTRIBUTES, attributes[0] if attributes else (), strict=False)
        if held
    ]
    db_privs = query(
        "has_database_privilege",
        "SELECT "
        + ", ".join(
            f"has_database_privilege(current_database(), '{p}')" for p in DATABASE_PRIVILEGES
        ),
    )
    held_db = [
        p
        for p, held in zip(DATABASE_PRIVILEGES, db_privs[0] if db_privs else (), strict=False)
        if held
    ]
    system_privileges = [
        {"privilege": p, "admin_option": False, "source": "role_attribute"} for p in held_attributes
    ] + [{"privilege": p, "admin_option": False, "source": "database"} for p in held_db]
    session_privileges = sorted(held_attributes + held_db)

    object_privileges = [
        {
            "owner": schema,
            "object": name,
            "privilege": priv,
            "grantable": grantable == "YES",
            "source": "direct" if grantee == me else f"role:{grantee}",
        }
        for grantee, schema, name, priv, grantable in query(
            "information_schema.role_table_grants",
            "SELECT grantee, table_schema, table_name, privilege_type, is_grantable "
            "FROM information_schema.role_table_grants "
            "WHERE table_schema NOT IN ('pg_catalog', 'information_schema') "
            "ORDER BY table_schema, table_name, privilege_type, grantee",
        )
    ]
    object_privileges += [
        {
            "owner": schema,
            "object": name,
            "privilege": priv,
            "grantable": grantable == "YES",
            "source": "direct" if grantee == me else f"role:{grantee}",
        }
        for grantee, schema, name, priv, grantable in query(
            "information_schema.role_routine_grants",
            "SELECT grantee, routine_schema, routine_name, privilege_type, is_grantable "
            "FROM information_schema.role_routine_grants "
            "WHERE routine_schema NOT IN ('pg_catalog', 'information_schema') "
            "ORDER BY routine_schema, routine_name, privilege_type, grantee",
        )
    ]

    observations: list[Observation] = []
    for view in METADATA_VIEWS:
        observations.append(_probe_select(connection, "metadata_view", view))
    for view in MONITORING_VIEWS:
        observations.append(_probe_select(connection, "monitoring_view", view))

    superuser = "SUPERUSER" in held_attributes
    role_names = {r["role"] for r in roles if r["inherited"]}
    create_schemas = [
        s
        for (s,) in query(
            "has_schema_privilege",
            "SELECT nspname FROM pg_namespace WHERE nspname NOT LIKE 'pg\\_%' "
            "AND nspname <> 'information_schema' "
            "AND has_schema_privilege(oid, 'CREATE') ORDER BY nspname",
        )
    ]
    declared = {
        "create_objects": (
            bool(create_schemas),
            f"CREATE on schema {', '.join(create_schemas)}",
            "CREATE on no schema",
        ),
        "create_schema": (
            "CREATE" in held_db,
            "CREATE on the database",
            "no CREATE on the database",
        ),
        "read_all_data": (
            superuser or bool(role_names & set(READ_ALL_DATA)),
            "SUPERUSER or pg_read_all_data",
            "neither SUPERUSER nor pg_read_all_data",
        ),
        "read_all_stats": (
            superuser or bool(role_names & set(READ_ALL_STATS)),
            "SUPERUSER, pg_read_all_stats or pg_monitor",
            "none of SUPERUSER, pg_read_all_stats, pg_monitor",
        ),
    }
    for capability, (held, yes, no) in declared.items():
        observations.append(
            Observation(
                capability=capability,
                status=UNVERIFIED if held else DENIED,
                method="declared",
                evidence=f"session holds {yes}; not exercised" if held else f"session holds {no}",
            )
        )
    observations.append(
        Observation(
            "ddl_export",
            UNSUPPORTED,
            method="declared",
            evidence="DDL export is not provided by the PostgreSQL adapter",
        )
    )

    missing: list[dict] = []
    proposed: list[str] = []

    def need_usage(schema: str | None, has_usage: bool | None) -> None:
        grant = f"GRANT USAGE ON SCHEMA {quote(schema)} TO {quote(me)};"
        if schema and has_usage is False and grant not in proposed:
            missing.append({"type": "schema", "privilege": "USAGE", "object": schema})
            proposed.append(grant)

    for table in tables:
        obs, has_usage = _probe_table(connection, table)
        observations.append(obs)
        if obs.status != SUPPORTED:
            need_usage(table.owner, has_usage)
            missing.append({"type": "object", "privilege": "SELECT", "object": str(table)})
            proposed.append(f"GRANT SELECT ON {table.sql()} TO {quote(me)};")
    for routine in routines:
        obs, has_usage = _probe_routine(connection, routine)
        observations.append(obs)
        if obs.status == DENIED:
            need_usage(routine.owner, has_usage)
            missing.append({"type": "object", "privilege": "EXECUTE", "object": str(routine)})
            proposed.append(f"GRANT EXECUTE ON FUNCTION {routine.sql()} TO {quote(me)};")
    for priv in required_privileges:
        if priv not in session_privileges:
            missing.append({"type": "system", "privilege": priv})
            proposed.append(
                f"ALTER ROLE {quote(me)} {priv};"
                if priv in ROLE_ATTRIBUTES
                else f"GRANT {priv} ON DATABASE {quote(database)} TO {quote(me)};"
            )

    return PermissionsReport(
        identity=identity,
        roles=roles,
        session_roles=session_roles,
        system_privileges=system_privileges,
        session_privileges=session_privileges,
        object_privileges=object_privileges,
        observations=observations,
        missing=missing,
        proposed_grants=proposed,
        collection_errors=collection_errors,
    )


def _probe_select(connection, capability: str, view: str) -> Observation:
    # WHERE false checks access without reading any rows.
    try:
        connection.execute(f"SELECT 1 FROM {view} WHERE false").fetchall()
    except Exception as exc:  # noqa: BLE001
        diagnosis = errors.diagnose(exc)
        status = DENIED if diagnosis.category == errors.PERMISSION else UNVERIFIED
        return Observation(capability, status, target=view, error=diagnosis)
    return Observation(
        capability, SUPPORTED, target=view, evidence="SELECT ... WHERE false succeeded"
    )


def _schema_usage(connection, schema: str | None) -> bool | None:
    if schema is None:
        return None
    row = connection.execute(
        "SELECT has_schema_privilege(oid, 'USAGE') FROM pg_namespace WHERE nspname = %s",
        [schema],
    ).fetchone()
    return bool(row and row[0])


def _probe_table(connection, table: ObjectRef) -> tuple[Observation, bool | None]:
    # Looked up by OID: resolving a name fails without USAGE on its schema.
    label = str(table)
    if table.owner:
        where, params = "n.nspname = %s AND c.relname = %s", [table.owner, table.name]
    else:
        where, params = "pg_table_is_visible(c.oid) AND c.relname = %s", [table.name]
    try:
        usage = _schema_usage(connection, table.owner)
        row = connection.execute(
            "SELECT has_table_privilege(c.oid, 'SELECT') FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE " + where,
            params,
        ).fetchone()
    except Exception as exc:  # noqa: BLE001
        diagnosis = errors.diagnose(exc)
        status = DENIED if diagnosis.category == errors.PERMISSION else UNVERIFIED
        return Observation("select_table", status, target=label, error=diagnosis), None
    if row is None:
        return Observation(
            "select_table", DENIED, target=label, evidence="no such table or view"
        ), usage
    if row[0] and usage is not False:
        return Observation(
            "select_table", SUPPORTED, target=label, evidence="has_table_privilege SELECT"
        ), usage
    if not row[0] and usage is False:
        evidence = "no SELECT privilege and no USAGE on the schema"
    else:
        evidence = "no SELECT privilege" if not row[0] else "no USAGE on the schema"
    return Observation("select_table", DENIED, target=label, evidence=evidence), usage


def _probe_routine(connection, routine: ObjectRef) -> tuple[Observation, bool | None]:
    label = str(routine)
    try:
        usage = _schema_usage(connection, routine.owner)
        if routine.owner:
            where, params = "n.nspname = %s AND p.proname = %s", [routine.owner, routine.name]
        else:
            where, params = "pg_function_is_visible(p.oid) AND p.proname = %s", [routine.name]
        rows = connection.execute(
            "SELECT bool_or(has_function_privilege(p.oid, 'EXECUTE')), count(*) "
            "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE " + where,
            params,
        ).fetchone()
    except Exception as exc:  # noqa: BLE001
        diagnosis = errors.diagnose(exc)
        status = DENIED if diagnosis.category == errors.PERMISSION else UNVERIFIED
        return Observation("execute_routine", status, target=label, error=diagnosis), None
    executable, count = rows
    if not count:
        return Observation(
            "execute_routine", DENIED, target=label, evidence="no such routine is visible"
        ), usage
    if executable and usage is not False:
        return Observation(
            "execute_routine",
            SUPPORTED,
            target=label,
            evidence="has_function_privilege EXECUTE; not called",
        ), usage
    return Observation(
        "execute_routine",
        DENIED,
        target=label,
        evidence="no EXECUTE privilege" if not executable else "no USAGE on the schema",
    ), usage
