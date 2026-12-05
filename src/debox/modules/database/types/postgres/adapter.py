"""PostgreSQL implementation of the database adapter interface.

Uses psycopg 3 (``uv sync --extra postgres``), imported only when a request needs it.
Connections are opened in autocommit mode with ``default_transaction_read_only`` on, so
each probe stands alone and nothing can write.

DDL export is not provided (``ddl = None``, so ``db.ddl`` reports ``unsupported``):
PostgreSQL has no server-side DDL generator like ``DBMS_METADATA``, and ``pg_dump`` needs
a matching client version and the password in its environment.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from debox.contracts import ErrorCategory
from debox.modules.database.adapter import DatabaseAdapter
from debox.modules.database.diagnostics import Diagnosis
from debox.modules.database.reports import (
    ConnectionReport,
    PermissionRequirements,
    PermissionsReport,
)
from debox.runtime import HandlerError

from . import errors
from .catalog import PostgresCatalogCollector
from .extract import PostgresBatchReader
from .settings import DEFAULT_PASSWORD_ENV, PostgresSettings, SettingsError, resolve_settings


class PostgresConnectionProbe:
    def run(self, settings: PostgresSettings) -> ConnectionReport:
        from .connection_test import run_connection_test

        return run_connection_test(settings)


class PostgresPermissionsInspector:
    def parse_requirements(
        self, tables: list[str], routines: list[str], privileges: list[str]
    ) -> PermissionRequirements:
        from .permissions import ObjectRef, normalize_privilege

        # RequirementError is a ValueError with a safe message.
        return PermissionRequirements(
            tables=tuple(ObjectRef.parse(t) for t in tables),
            routines=tuple(ObjectRef.parse(r) for r in routines),
            privileges=tuple(normalize_privilege(p) for p in privileges),
        )

    def collect(self, connection: Any, requirements: PermissionRequirements) -> PermissionsReport:
        from .permissions import collect_permissions

        return collect_permissions(
            connection,
            tables=list(requirements.tables),
            routines=list(requirements.routines),
            required_privileges=list(requirements.privileges),
        )


class PostgresAdapter(DatabaseAdapter):
    platform = "postgres"
    connection_params = frozenset(
        {"dsn", "host", "port", "database", "user", "password_env", "timeout", "profile"}
    )

    def __init__(self) -> None:
        self.connection_probe = PostgresConnectionProbe()
        self.permissions = PostgresPermissionsInspector()
        self.catalog = PostgresCatalogCollector()
        self.extract = PostgresBatchReader()
        self.ddl = None

    def driver_version(self) -> str | None:
        try:
            import psycopg
        except ImportError:
            return None
        return f"psycopg {psycopg.__version__}"

    def check_driver(self) -> None:
        try:
            import psycopg  # noqa: F401
        except ImportError as exc:
            raise HandlerError(
                ErrorCategory.UNSUPPORTED,
                "DRIVER_MISSING",
                "psycopg is not installed. Install it with `uv sync --extra postgres`.",
            ) from exc

    def resolve_settings(
        self, params: Mapping[str, Any], *, secret: str | None = None, prompt: bool = True
    ) -> PostgresSettings:
        try:
            port = params.get("port")
            return resolve_settings(
                dsn=params.get("dsn"),
                host=params.get("host"),
                port=int(port) if port is not None else None,
                database=params.get("database"),
                user=params.get("user"),
                password_env=params.get("password_env") or DEFAULT_PASSWORD_ENV,
                connect_timeout=float(params.get("timeout", 10.0)),
                profile=params.get("profile"),
                password=secret,
                prompt=prompt,
            )
        except (SettingsError, ValueError, TypeError) as exc:
            raise HandlerError(ErrorCategory.INVALID_INPUT, "INVALID_SETTINGS", str(exc)) from exc

    def connect(self, settings: PostgresSettings) -> Any:
        import psycopg

        return psycopg.connect(**settings.connect_params())

    def diagnose(self, exc: BaseException, settings: PostgresSettings | None = None) -> Diagnosis:
        return errors.diagnose(exc, password=settings.password if settings else None)
