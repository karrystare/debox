"""``db.extract`` end to end through the Dispatcher, as the scoped reader account."""

from datetime import UTC, date, datetime
from decimal import Decimal
from pathlib import Path

import pytest

import debox
from debox.contracts import DatasetManifest, Status
from debox.modules.database import AdapterRegistry
from debox.modules.database.types.postgres.adapter import PostgresAdapter

pa = pytest.importorskip("pyarrow")
pq = pytest.importorskip("pyarrow.parquet")


@pytest.fixture
def home(tmp_path):
    return tmp_path / "home"


@pytest.fixture
def run(monkeypatch, home, postgres_fixture):
    monkeypatch.setenv("DEBOX_POSTGRES_PASSWORD", "debox_reader_pw")
    base = {"platform": "postgres", "dsn": postgres_fixture, "user": "debox_reader"}

    def call(**params):
        return debox.run(
            "db.extract",
            {**base, **params},
            settings={"home": str(home)},
            adapters=AdapterRegistry([PostgresAdapter()]),
        )

    return call


def table(outcome):
    path = Path(outcome.report["path"])
    assert DatasetManifest.load(path / "manifest.json").verify(path) == []
    return pq.read_table(path / "part-0000.parquet")


def rows(outcome, key):
    return {r[key]: r for r in table(outcome).to_pylist()}


def test_exact_types(run):
    out = run(table="debox_owner.accounts", dataset="accounts")
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert out.report["limit_pushed_down"] is True
    assert table(out).schema == pa.schema(
        [
            ("account_id", pa.int64()),
            ("customer_id", pa.int32()),
            ("currency", pa.large_string()),
            ("balance", pa.decimal128(18, 2)),
            ("opened_on", pa.date32()),
        ]
    )
    got = rows(out, "account_id")
    assert got[100]["balance"] == Decimal("2500000.00")
    assert got[101]["balance"] == Decimal("1200.50")
    assert got[100]["opened_on"] == date(2024, 1, 15)


def test_timezone_unicode_and_null_roundtrip(run):
    out = run(table="debox_owner.customers", dataset="customers")
    assert out.result.status is Status.SUCCESS, out.result.errors
    got = rows(out, "customer_id")
    # Either side of the Europe/London change from GMT to BST.
    assert got[3]["created_at"] == datetime(2026, 3, 29, 1, 30, tzinfo=UTC)
    assert got[4]["created_at"] == datetime(2026, 3, 29, 0, 30, tzinfo=UTC)
    assert got[1]["full_name"] == "Nguyễn Văn An"
    assert got[3]["full_name"] == "Zoë Null-Country"
    assert got[3]["country_code"] is None


def test_max_rows_truncates_to_partial(run):
    first = run(table="debox_owner.customers", dataset="customers", max_rows=1)
    second = run(table="debox_owner.customers", dataset="customers")
    assert first.result.status is Status.PARTIAL
    assert first.report["row_count"] == 1
    assert second.result.status is Status.SUCCESS
    assert second.report["version"] == first.report["version"] + 1


def test_binds_in_where_and_no_values_in_the_result(run):
    out = run(
        table="debox_owner.customers",
        where="country_code = %(cc)s",
        binds={"cc": "VN"},
        dataset="vn",
    )
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert sorted(rows(out, "customer_id")) == [1, 4]
    assert '"VN"' not in out.result.to_json()


def test_query_mode_types_and_unconstrained_numeric(run):
    out = run(
        sql="SELECT 1.5::numeric AS total, '{\"a\": 1}'::jsonb AS doc, "
        "ARRAY[1, 2] AS ids, gen_random_uuid() IS NOT NULL AS ok, "
        "'1 day'::interval AS span, '\\x0102'::bytea AS raw",
        dataset="mixed",
    )
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert [w.code for w in out.result.warnings][:1] == ["UNCONSTRAINED_NUMBER"]
    (row,) = table(out).to_pylist()
    assert row == {
        "total": Decimal("1.5000000000"),
        "doc": '{"a": 1}',
        "ids": "{1,2}",
        "ok": True,
        "span": "1 day",
        "raw": b"\x01\x02",
    }


def test_number_scale_overflow_fails_instead_of_rounding(run):
    out = run(sql="SELECT 1.123456789012::numeric AS x", dataset="x")
    assert out.result.status is Status.FAILED
    assert out.result.errors[0].code == "SCHEMA_DRIFT"
    double = run(sql="SELECT 1.123456789012::numeric AS x", dataset="x", number_as="double")
    assert double.result.status is Status.SUCCESS
    assert table(double).column("x").type == pa.float64()


def test_denied_table_fails_with_permission(run):
    out = run(table="debox_owner.transactions", dataset="tx")
    assert out.result.status is Status.FAILED
    assert out.result.errors[0].code == "42501"
    assert int(out.result.exit_code) == 3


def test_statement_timeout_cancels_and_the_next_run_works(run):
    slow = run(sql="SELECT pg_sleep(5) IS NULL AS slept", dataset="slow", call_timeout=1)
    after = run(table="debox_owner.accounts", dataset="accounts")
    assert slow.result.status is Status.FAILED
    assert slow.result.errors[0].code == "57014"
    assert after.result.status is Status.SUCCESS


def test_reuse_hits_on_the_second_run(run):
    first = run(table="debox_owner.accounts", dataset="accounts", reuse=True)
    second = run(table="debox_owner.accounts", dataset="accounts", reuse=True)
    assert first.report["cache"]["hit"] is False
    assert second.report["cache"]["hit"] is True
    assert second.report["version_id"] == first.report["version_id"]


def test_password_never_reaches_the_home(run, home):
    run(table="debox_owner.customers", dataset="customers")
    run(table="debox_owner.transactions", dataset="tx")
    files = [p for p in home.rglob("*") if p.is_file()]
    assert files
    for path in files:
        assert b"debox_reader_pw" not in path.read_bytes(), path
