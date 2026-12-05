"""Classify PostgreSQL and psycopg errors into safe, actionable diagnostics.

Server errors carry a SQLSTATE (``exc.sqlstate``). Failures while connecting do not,
so those are recognized by libpq's message and given the matching SQLSTATE as code.
"""

from __future__ import annotations

import re

from debox.modules.database.diagnostics import (
    AUTHENTICATION,
    CONFIGURATION,
    EXECUTION,
    NETWORK,
    PERMISSION,
    Diagnosis,
)

_RULES: dict[str, tuple[str, str]] = {
    "28P01": (AUTHENTICATION, "The user name or password was rejected."),
    "28000": (AUTHENTICATION, "The authorization was rejected (unknown role or pg_hba rule)."),
    "42501": (PERMISSION, "Insufficient privileges."),
    "42P01": (PERMISSION, "The table or view does not exist or is not visible to this account."),
    "3F000": (PERMISSION, "The schema does not exist or is not visible to this account."),
    "42883": (PERMISSION, "The function does not exist or is not visible to this account."),
    "3D000": (CONFIGURATION, "The database does not exist."),
    "42601": (CONFIGURATION, "The SQL has a syntax error."),
    "42703": (CONFIGURATION, "A column does not exist."),
    "57014": (EXECUTION, "The statement exceeded the statement timeout or was cancelled."),
    "25006": (PERMISSION, "The session is read-only; debox never writes."),
}

# libpq connection failures have no SQLSTATE: (message pattern, code), first match wins.
_CONNECT_MESSAGES = tuple(
    (re.compile(pattern), code)
    for pattern, code in (
        (r"password authentication failed|no password supplied", "28P01"),
        (r'role ".*" does not exist|no pg_hba\.conf entry', "28000"),
        (r'database ".*" does not exist', "3D000"),
        (r"permission denied for database", "42501"),
        (
            r"timeout expired|connection refused|could not translate host name"
            r"|failed to resolve host|could not connect",
            "08001",
        ),
        (r"could not receive data|server closed the connection", "08006"),
        (r"connection to server", "08001"),
    )
)

_NETWORK_HINTS = {
    "08001": "The client could not connect to the server.",
    "08006": "The connection to the server was lost.",
}


def first_line(exc: BaseException) -> str:
    text = str(exc).strip()
    return text.splitlines()[0] if text else type(exc).__name__


def sqlstate(exc: BaseException) -> str | None:
    code = getattr(exc, "sqlstate", None)
    if code:
        return code
    text = first_line(exc).lower()
    return next((code for pattern, code in _CONNECT_MESSAGES if pattern.search(text)), None)


def diagnose(exc: BaseException, *, password: str | None = None) -> Diagnosis:
    """Map an exception to a category and hint, scrubbing any password text."""
    code = sqlstate(exc)
    message = first_line(exc)
    if password:
        message = message.replace(password, "***")
    if code in _RULES:
        category, hint = _RULES[code]
        return Diagnosis(code=code, category=category, message=message, hint=hint)
    if code and code.startswith("08"):
        hint = _NETWORK_HINTS.get(code, "The connection failed.")
        return Diagnosis(code=code, category=NETWORK, message=message, hint=hint)
    if isinstance(exc, (TimeoutError, ConnectionError)):
        return Diagnosis(code=None, category=NETWORK, message=message, hint=None)
    return Diagnosis(code=code, category=EXECUTION, message=message, hint=None)


def is_permission_error(exc: BaseException) -> bool:
    return diagnose(exc).category == PERMISSION
