"""Staged PostgreSQL connection test.

Runs configuration, DNS, TCP, TLS, driver, login and session stages in order, like the
Oracle test. Each stage records its outcome and timing; later stages are skipped once
one fails, and the password never appears in a stage result.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import socket
import time
from collections.abc import Callable

from debox.modules.database.reports import FAILED, PASSED, SKIPPED, ConnectionReport, Stage

from . import errors
from .settings import PostgresSettings

UNICODE_PROBE = "debox ✓ Tiếng Việt · 日本語 · Ελληνικά · 🚀"


def _timed(name: str, fn: Callable[[], dict], password: str | None) -> Stage:
    start = time.perf_counter()
    try:
        details = fn() or {}
    except Exception as exc:  # noqa: BLE001 - every failure becomes a stage result
        return Stage(
            name,
            FAILED,
            (time.perf_counter() - start) * 1000,
            error=errors.diagnose(exc, password=password),
        )
    return Stage(name, PASSED, (time.perf_counter() - start) * 1000, details=details)


def run_connection_test(
    settings: PostgresSettings, *, connect: Callable | None = None
) -> ConnectionReport:
    """Run every stage and return the report. Never raises for database errors."""
    try:
        import psycopg
    except ImportError:  # the driver is an optional extra
        psycopg = None
    if connect is None and psycopg is not None:
        connect = psycopg.connect
    password = settings.password
    stages: list[Stage] = []
    blocked = False

    def add(stage: Stage) -> None:
        nonlocal blocked
        stages.append(stage)
        if stage.status == FAILED:
            blocked = True

    def skip(name: str, reason: str) -> None:
        stages.append(Stage(name, SKIPPED, reason=reason))

    add(
        _timed(
            "configuration",
            lambda: {"host": settings.host, "port": settings.port, "database": settings.database},
            password,
        )
    )

    def dns() -> dict:
        infos = socket.getaddrinfo(settings.host, settings.port, type=socket.SOCK_STREAM)
        return {"addresses": sorted({info[4][0] for info in infos})}

    add(_timed("dns", dns, password))

    if blocked:
        skip("tcp", "An earlier stage failed.")
    else:

        def tcp() -> dict:
            with socket.create_connection(
                (settings.host, settings.port), timeout=settings.connect_timeout
            ) as sock:
                peer = sock.getpeername()
            return {"peer": f"{peer[0]}:{peer[1]}"}

        add(_timed("tcp", tcp, password))

    # PostgreSQL negotiates TLS inside its own protocol, so a plain TLS handshake on the
    # port would not work; the session stage reports whether the login used TLS.
    skip("tls", "TLS is negotiated by libpq during login; see the session stage.")

    if psycopg is None:
        add(
            Stage(
                "driver",
                FAILED,
                error=errors.Diagnosis(
                    code=None,
                    category=errors.UNSUPPORTED,
                    message="psycopg is not installed.",
                    hint="Install it with `uv sync --extra postgres`.",
                ),
            )
        )
    else:
        add(
            _timed(
                "driver",
                lambda: {
                    "driver": "psycopg",
                    "version": psycopg.__version__,
                    "libpq": psycopg.pq.version(),
                    "implementation": psycopg.pq.__impl__,
                },
                password,
            )
        )

    connection = None
    if blocked:
        skip("login", "An earlier stage failed.")
    else:

        def login() -> dict:
            nonlocal connection
            connection = connect(**settings.connect_params())
            return {"server_version": connection.info.parameter_status("server_version")}

        add(_timed("login", login, password))

    session_stages = ("session", "round_trip", "timezone", "unicode")
    if connection is None:
        for name in session_stages:
            skip(name, "Login did not succeed.")
        return ConnectionReport(stages)

    try:
        add(_timed("session", lambda: session_identity(connection), password))
        add(_timed("round_trip", lambda: _round_trip(connection), password))
        add(_timed("timezone", lambda: _timezone(connection), password))
        add(_timed("unicode", lambda: _unicode(connection), password))
    finally:
        with contextlib.suppress(Exception):
            connection.close()
    return ConnectionReport(stages)


def session_identity(connection) -> dict:
    row = connection.execute(
        "SELECT session_user, current_user, current_schema(), current_database(), "
        "current_setting('server_version'), "
        "(SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid())"
    ).fetchone()
    keys = (
        "session_user",
        "current_user",
        "current_schema",
        "database",
        "server_version",
        "ssl",
    )
    return {k: v for k, v in zip(keys, row, strict=True) if v is not None}


def _round_trip(connection, samples: int = 3) -> dict:
    timings = []
    for _ in range(samples):
        start = time.perf_counter()
        connection.execute("SELECT 1").fetchone()
        timings.append((time.perf_counter() - start) * 1000)
    return {"samples": samples, "min_ms": round(min(timings), 2), "max_ms": round(max(timings), 2)}


def _timezone(connection) -> dict:
    session_tz, server_now = connection.execute(
        "SELECT current_setting('TimeZone'), clock_timestamp()"
    ).fetchone()
    skew = (server_now - dt.datetime.now(dt.UTC)).total_seconds()
    return {
        "session_time_zone": session_tz,
        "client_time_zone": dt.datetime.now().astimezone().tzname(),
        "server_clock_skew_seconds": round(skew, 1),
    }


def _unicode(connection) -> dict:
    value, server_encoding, client_encoding = connection.execute(
        "SELECT %s::text, current_setting('server_encoding'), current_setting('client_encoding')",
        [UNICODE_PROBE],
    ).fetchone()
    if value != UNICODE_PROBE:
        raise UnicodeError("The text round trip changed the probe text.")
    return {
        "server_encoding": server_encoding,
        "client_encoding": client_encoding,
        "text_round_trip": True,
    }
