"""Oracle implementation of the database adapter interface.

Uses the thin python-oracledb driver (no Oracle Client install). The driver is an
optional extra, so it is imported only when a request needs it.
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
from .catalog import OracleCatalogCollector
from .ddl import OracleDdlExporter
from .extract import OracleBatchReader
from .settings import DEFAULT_PASSWORD_ENV, OracleSettings, SettingsError, resolve_settings


class OracleConnectionProbe:
    def run(self, settings: OracleSettings) -> ConnectionReport:
        from .connection_test import run_connection_test

        return run_connection_test(settings)


class OraclePermissionsInspector:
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


class OracleAdapter(DatabaseAdapter):
    platform = "oracle"
    connection_params = frozenset(
        {"dsn", "host", "port", "service_name", "user", "password_env", "timeout", "profile"}
    )

    def __init__(self) -> None:
        self.connection_probe = OracleConnectionProbe()
        self.permissions = OraclePermissionsInspector()
        self.catalog = OracleCatalogCollector()
        self.extract = OracleBatchReader()
        self.ddl = OracleDdlExporter()

    def driver_version(self) -> str | None:
        try:
            import oracledb
        except ImportError:
            return None
        return f"oracledb {oracledb.__version__}"

    def check_driver(self) -> None:
        try:
            import oracledb  # noqa: F401
        except ImportError as exc:
            raise HandlerError(
                ErrorCategory.UNSUPPORTED,
                "DRIVER_MISSING",
                "python-oracledb is not installed. Install it with `uv sync --extra oracle`.",
            ) from exc

    def resolve_settings(
        self, params: Mapping[str, Any], *, secret: str | None = None, prompt: bool = True
    ) -> OracleSettings:
        try:
            port = params.get("port")
            return resolve_settings(
                dsn=params.get("dsn"),
                host=params.get("host"),
                port=int(port) if port is not None else None,
                service_name=params.get("service_name"),
                user=params.get("user"),
                password_env=params.get("password_env") or DEFAULT_PASSWORD_ENV,
                connect_timeout=float(params.get("timeout", 10.0)),
                profile=params.get("profile"),
                password=secret,
                prompt=prompt,
            )
        except (SettingsError, ValueError, TypeError) as exc:
            raise HandlerError(ErrorCategory.INVALID_INPUT, "INVALID_SETTINGS", str(exc)) from exc

    def connect(self, settings: OracleSettings) -> Any:
        import oracledb

        return oracledb.connect(**settings.connect_params())

    def diagnose(self, exc: BaseException, settings: OracleSettings | None = None) -> Diagnosis:
        return errors.diagnose(exc, password=settings.password if settings else None)
