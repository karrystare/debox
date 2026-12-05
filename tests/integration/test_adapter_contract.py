"""One contract, every engine: the same assertions against each disposable fixture.

Each case loads its engine's fixture (Oracle: ``DEBOX_TEST_ORACLE_DSN``, PostgreSQL:
``DEBOX_TEST_POSTGRES_DSN``) and is skipped without it. Cases carry their engine's
marker, so ``pytest -m oracle`` / ``-m postgres`` run them in each engine's workflow.
Names are compared case-insensitively (Oracle folds to upper case, PostgreSQL to lower).
"""

from __future__ import annotations

import os
from datetime import UTC, date, datetime
from decimal import Decimal
from pathlib import Path

import pytest

import debox
from debox.contracts import CatalogSnapshot, DatasetManifest, Status

pq = pytest.importorskip("pyarrow.parquet")
ROOT = Path(__file__).parents[2]


def load_oracle(dsn: str) -> None:
    oracledb = pytest.importorskip("oracledb")
    from debox.modules.database.types.oracle.fixture import apply_script

    password = os.environ.get("DEBOX_TEST_ORACLE_SYSTEM_PASSWORD", "debox_system")
    with oracledb.connect(user="system", password=password, dsn=dsn) as conn:
        apply_script(conn, ROOT / "connections" / "oracle" / "fixture" / "setup.sql")


def load_postgres(dsn: str) -> None:
    psycopg = pytest.importorskip("psycopg")
    hostport, database = dsn.split("/", 1)
    host, _, port = hostport.partition(":")
    password = os.environ.get("DEBOX_TEST_POSTGRES_SUPERUSER_PASSWORD", "debox_super")
    with psycopg.connect(
        host=host,
        port=int(port or 5432),
        dbname=database,
        user="postgres",
        password=password,
        autocommit=True,
    ) as conn:
        sql = ROOT / "connections" / "postgres" / "fixture" / "setup.sql"
        conn.execute(sql.read_text(encoding="utf-8"))


def sqlite_fixture(path: Path) -> None:
    """The same customers and accounts as the server fixtures, in one SQLite file."""
    import sqlite3

    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE customers (customer_id INTEGER PRIMARY KEY, full_name VARCHAR(200) NOT NULL,
          country_code CHAR(2), created_at DATETIME NOT NULL);
        CREATE TABLE accounts (account_id INTEGER PRIMARY KEY,
          customer_id INTEGER NOT NULL REFERENCES customers, currency CHAR(3) NOT NULL,
          balance DECIMAL(18, 2) NOT NULL DEFAULT 0, opened_on DATE NOT NULL);
        CREATE INDEX accounts_customer_ix ON accounts (customer_id, opened_on DESC);
        CREATE VIEW customer_balances AS SELECT c.customer_id, c.full_name,
          sum(a.balance) AS total_balance FROM customers c JOIN accounts a USING (customer_id)
          GROUP BY c.customer_id, c.full_name;
        INSERT INTO customers VALUES (1, 'Nguyễn Văn An', 'VN', '2026-01-01 00:00:00'),
          (2, 'Jane Example', 'GB', '2026-01-02 00:00:00'),
          (3, 'Zoë Null-Country', NULL, '2026-03-29T02:30:00+01:00'),
          (4, 'Trần Thị Bình', 'VN', '2026-03-29 00:30:00');
        INSERT INTO accounts VALUES (100, 1, 'VND', 2500000, '2024-01-15'),
          (101, 2, 'GBP', 1200.50, '2024-03-01');
        """
    )
    con.commit()
    con.close()


ENGINES = {
    "oracle": ("DEBOX_TEST_ORACLE_DSN", "DEBOX_ORACLE_PASSWORD", load_oracle),
    "postgres": ("DEBOX_TEST_POSTGRES_DSN", "DEBOX_POSTGRES_PASSWORD", load_postgres),
}
_loaded: set[str] = set()


@pytest.fixture(
    params=[
        pytest.param(name, marks=[getattr(pytest.mark, name), pytest.mark.integration])
        for name in ENGINES
    ]
    + ["sqlite"]  # a file built by the test, so it runs in the default CI
)
def engine(request, monkeypatch, tmp_path):
    name = request.param
    if name == "sqlite":
        sqlite_fixture(tmp_path / "fixture.db")

        def run(operation, **params):  # one schema, main: map the server fixture's owner
            params = {k: _main(v) for k, v in params.items()}
            base = {"platform": "sqlite", "path": str(tmp_path / "fixture.db")}
            return debox.run(operation, {**base, **params}, settings={"home": str(tmp_path / "h")})

        run.engine = name
        return run
    dsn_env, password_env, load = ENGINES[name]
    dsn = os.environ.get(dsn_env)
    if not dsn:
        pytest.skip(f"{dsn_env} is not set")
    if name not in _loaded:  # once per session; each load drops and recreates the fixture
        load(dsn)
        _loaded.add(name)
    monkeypatch.setenv(password_env, "debox_reader_pw")

    def run(operation, **params):
        base = {"platform": name, "dsn": dsn, "user": "debox_reader"}
        return debox.run(operation, {**base, **params}, settings={"home": str(tmp_path / "h")})

    run.engine = name
    return run


def _main(value):
    if isinstance(value, str):
        return value.replace("debox_owner.", "main.").replace("debox_owner", "main")
    if isinstance(value, list):
        return [_main(v) for v in value]
    return value


def lower(row: dict) -> dict:
    return {k.lower(): v for k, v in row.items()}


def extract(run, table: str) -> list[dict]:
    out = run("db.extract", table=f"debox_owner.{table}", dataset=table)
    assert out.result.status is Status.SUCCESS, out.result.errors
    path = Path(out.report["path"])
    assert DatasetManifest.load(path / "manifest.json").verify(path) == []
    return [lower(r) for r in pq.read_table(path / "part-0000.parquet").to_pylist()]


def test_connection_test(engine):
    out = engine("db.connection_test")
    assert out.result.status is Status.SUCCESS, out.result.errors
    stages = {s["name"]: s["status"] for s in out.report["stages"]}
    assert stages["login"] == stages["round_trip"] == stages["unicode"] == "passed"


def test_reader_sees_customers_not_transactions(engine):
    if engine.engine == "sqlite":
        out = engine("db.permissions", tables=["customers"])
        assert out.result.errors[0].code == "UNSUPPORTED_OPERATION"  # a file has no grants
        return
    out = engine("db.permissions", tables=["debox_owner.customers", "debox_owner.transactions"])
    missing = {m["object"].lower() for m in out.report["missing"]}
    assert missing == {"debox_owner.transactions"}
    assert any("transactions" in g.lower() for g in out.report["proposed_grants"])


def test_catalog_coverage(engine, tmp_path):
    out = engine("db.catalog", schemas=["debox_owner"], output=str(tmp_path / "snap"))
    assert out.result.status in (Status.SUCCESS, Status.PARTIAL), out.result.errors
    snapshot = CatalogSnapshot.load(tmp_path / "snap")
    assert snapshot.verify(tmp_path / "snap") == []
    coverage = {c.dataset: c.status for c in snapshot.coverage}
    assert coverage["objects"] == coverage["columns"] == "collected"
    names = {r["name"].lower() for r in snapshot.read_rows(tmp_path / "snap", "objects")}
    assert {"customers", "accounts", "customer_balances"} <= names


def test_extract_exact_round_trips(engine):
    customers = {r["customer_id"]: r for r in extract(engine, "customers")}
    assert len(customers) == 4
    assert customers[1]["full_name"] == "Nguyễn Văn An"
    assert customers[4]["full_name"] == "Trần Thị Bình"
    assert customers[3]["country_code"] is None
    # either side of the Europe/London change from GMT to BST, as UTC
    assert customers[3]["created_at"] == datetime(2026, 3, 29, 1, 30, tzinfo=UTC)
    assert customers[4]["created_at"] == datetime(2026, 3, 29, 0, 30, tzinfo=UTC)

    accounts = {r["account_id"]: r for r in extract(engine, "accounts")}
    assert accounts[100]["balance"] == Decimal("2500000")
    assert accounts[101]["balance"] == Decimal("1200.50")
    opened = accounts[100]["opened_on"]
    assert (opened.date() if isinstance(opened, datetime) else opened) == date(2024, 1, 15)


def test_result_schema_is_engine_neutral(engine):
    out = engine("db.extract", table="debox_owner.customers", dataset="c", max_rows=2)
    assert out.result.status is Status.PARTIAL
    assert set(out.result.to_dict()) == {
        "schema_version",
        "tool",
        "tool_version",
        "run_id",
        "status",
        "started_at",
        "duration_ms",
        "target",
        "safety_tier",
        "metrics",
        "warnings",
        "errors",
        "artifacts",
    }
    assert {"dataset", "version_id", "row_count", "truncated", "columns", "cache"} <= set(
        out.report
    )
    assert [c["name"].lower() for c in out.report["columns"]][:2] == ["customer_id", "full_name"]
