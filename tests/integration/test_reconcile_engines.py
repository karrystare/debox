"""Oracle vs PostgreSQL reconciliation of the same fixture data.

Needs both disposable databases (``DEBOX_TEST_ORACLE_DSN`` and ``DEBOX_TEST_POSTGRES_DSN``),
so no single CI workflow runs it; run it locally with both fixtures up.
"""

from __future__ import annotations

import os

import pytest
from test_adapter_contract import load_oracle, load_postgres  # tests/integration is on sys.path

import debox
from debox.contracts import Status

pytestmark = pytest.mark.integration

ORACLE = os.environ.get("DEBOX_TEST_ORACLE_DSN")
POSTGRES = os.environ.get("DEBOX_TEST_POSTGRES_DSN")


@pytest.fixture
def home(tmp_path, monkeypatch):
    if not (ORACLE and POSTGRES):
        pytest.skip("needs DEBOX_TEST_ORACLE_DSN and DEBOX_TEST_POSTGRES_DSN")
    load_oracle(ORACLE)
    load_postgres(POSTGRES)
    monkeypatch.setenv("DEBOX_ORACLE_PASSWORD", "debox_reader_pw")
    monkeypatch.setenv("DEBOX_POSTGRES_PASSWORD", "debox_reader_pw")
    yield tmp_path / "home"
    load_postgres(POSTGRES)  # undo the balance change


def extract(home, platform, dsn, table, dataset):
    out = debox.run(
        "db.extract",
        {
            "platform": platform,
            "dsn": dsn,
            "user": "debox_reader",
            "table": f"debox_owner.{table}",
            "dataset": dataset,
        },
        settings={"home": str(home)},
    )
    assert out.result.status is Status.SUCCESS, out.result.errors
    return out.report["version_id"]


def reconcile(home, left, right, **params):
    return debox.run(
        "dataset.reconcile", {"left": left, "right": right, **params}, settings={"home": str(home)}
    )


def test_oracle_and_postgres_customers_match_until_one_balance_changes(home):
    ora = extract(home, "oracle", ORACLE, "customers", "ora_customers")
    pg = extract(home, "postgres", POSTGRES, "customers", "pg_customers")
    out = reconcile(home, ora, pg, keys=["customer_id"])
    assert [m["column"] for m in out.report["mismatches"]] == ["created_at", "created_at"]
    # rows 1 and 2 take created_at from each database's clock at load time
    out = reconcile(home, ora, pg, keys=["customer_id"], exclude=["created_at"])
    assert out.result.status is Status.SUCCESS, (out.result.errors, out.report.get("mismatches"))

    ora = extract(home, "oracle", ORACLE, "accounts", "ora_accounts")
    psycopg = pytest.importorskip("psycopg")
    hostport, database = POSTGRES.split("/", 1)
    host, _, port = hostport.partition(":")
    with psycopg.connect(
        host=host,
        port=int(port or 5432),
        dbname=database,
        user="postgres",
        password=os.environ.get("DEBOX_TEST_POSTGRES_SUPERUSER_PASSWORD", "debox_super"),
        autocommit=True,
    ) as conn:
        conn.execute(
            "UPDATE debox_owner.accounts SET balance = balance + 0.01 WHERE account_id = 101"
        )
    pg = extract(home, "postgres", POSTGRES, "accounts", "pg_accounts")
    out = reconcile(home, ora, pg, keys=["account_id"], group_by=["currency"], measures=["balance"])
    assert out.result.status is Status.FAILED
    assert [(m["k"], m["column"]) for m in out.report["mismatches"]] == [('["101"]', "balance")]
    assert [(g["group"], g["difference"]) for g in out.report["groups"]] == [
        ({"currency": "GBP"}, "-0.01")
    ]
