"""Fixtures for tests that run against a disposable PostgreSQL database.

Start the database with ``docker compose -f connections/postgres/docker-compose.yml
up -d --wait`` and set ``DEBOX_TEST_POSTGRES_DSN`` (for example ``localhost:5433/debox``).
Without it these tests are skipped. The session fixture reloads
``connections/postgres/fixture/setup.sql`` as the superuser, which drops and recreates
the fixture schema and roles, so never point it at a real database.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

psycopg = pytest.importorskip("psycopg")

from debox.modules.database.types.postgres.settings import (  # noqa: E402
    PostgresSettings,
    parse_dsn,
)

FIXTURE_SQL = Path(__file__).parents[3] / "connections" / "postgres" / "fixture" / "setup.sql"

# Throwaway passwords defined in the fixture script.
ACCOUNTS = {
    "owner": ("debox_owner", "debox_owner_pw"),
    "reader": ("debox_reader", "debox_reader_pw"),
    "minimal": ("debox_minimal", "debox_minimal_pw"),
}


def pytest_collection_modifyitems(items):
    here = Path(__file__).parent
    for item in items:
        if here in Path(item.fspath).parents:
            item.add_marker(pytest.mark.postgres)
            item.add_marker(pytest.mark.integration)


@pytest.fixture(scope="session")
def postgres_dsn() -> str:
    dsn = os.environ.get("DEBOX_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip(
            "DEBOX_TEST_POSTGRES_DSN is not set; start the Docker fixture to run PostgreSQL tests."
        )
    return dsn


@pytest.fixture(scope="session")
def postgres_fixture(postgres_dsn) -> str:
    host, port, database = parse_dsn(postgres_dsn)
    password = os.environ.get("DEBOX_TEST_POSTGRES_SUPERUSER_PASSWORD", "debox_super")
    with psycopg.connect(
        host=host, port=port, dbname=database, user="postgres", password=password, autocommit=True
    ) as conn:
        conn.execute(FIXTURE_SQL.read_text(encoding="utf-8"))
    return postgres_dsn


@pytest.fixture
def account(postgres_fixture):
    def make(name: str, **overrides) -> PostgresSettings:
        user, password = ACCOUNTS[name]
        host, port, database = parse_dsn(postgres_fixture)
        params = {
            "host": host,
            "port": port,
            "database": database,
            "user": user,
            "password": password,
            "connect_timeout": 5.0,
        }
        params.update(overrides)
        return PostgresSettings(**params)

    return make


@pytest.fixture
def connect(account):
    opened = []

    def make(name: str):
        conn = psycopg.connect(**account(name).connect_params())
        opened.append(conn)
        return conn

    yield make
    for conn in opened:
        conn.close()
