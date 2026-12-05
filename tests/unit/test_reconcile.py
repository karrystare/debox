"""``dataset.reconcile``: canonical row comparison and exact grouped sums."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal

import pytest

import debox
from debox.contracts import ColumnSchema, ErrorCategory, Status
from debox.datasets.publish import DatasetWriter
from debox.datasets.registry import DatasetIndexer

pa = pytest.importorskip("pyarrow")
pq = pytest.importorskip("pyarrow.parquet")
pytest.importorskip("duckdb")


@pytest.fixture
def home(tmp_path):
    return tmp_path / "home"


def publish(home, dataset, table):
    writer = DatasetWriter(home, dataset, f"{dataset[:4]}xxxxxxxx")
    pq.write_table(table, writer.staging / "part-0000.parquet")
    _, final = writer.publish(
        row_count=table.num_rows,
        columns=[ColumnSchema(f.name, str(f.type)) for f in table.schema],
    )
    DatasetIndexer(home).index(None, final)


def run(home, **params):
    return debox.run("dataset.reconcile", params, settings={"home": str(home)})


def test_canonical_hash(home):
    """Same values in different representations match; NULL is not ''."""
    instant = datetime(2026, 3, 29, 1, 30, tzinfo=UTC)
    publish(
        home,
        "left",
        pa.table(
            {
                "ID": pa.array([1, 2], pa.int32()),  # upper-case names, like Oracle
                "NAME": ["Zoë", "x"],  # NFC
                "AMOUNT": pa.array([Decimal("1.5"), Decimal("2")], pa.decimal128(10, 1)),
                "AT": pa.array([instant, instant], pa.timestamp("us", tz="UTC")),
                "RATIO": [0.3, 1.0],
                "NOTE": ["", "same"],
            }
        ),
    )
    london = timezone(timedelta(hours=1))
    publish(
        home,
        "right",
        pa.table(
            {
                "id": pa.array([1, 2], pa.int64()),
                "name": ["Zoë", "x"],  # NFD
                "amount": pa.array([Decimal("1.50"), Decimal("2.00")], pa.decimal128(12, 2)),
                "at": pa.array([instant.astimezone(london)] * 2, pa.timestamp("us", tz="+01:00")),
                "ratio": [0.1 + 0.2, 1.0],  # within the float tolerance
                "note": [None, "same"],
            }
        ),
    )
    out = run(home, left="left", right="right", keys=["id"])
    assert out.result.status is Status.FAILED
    assert out.result.errors[0].category is ErrorCategory.QUALITY
    assert [
        (m["k"], m["column"], m["left_value"], m["right_value"]) for m in out.report["mismatches"]
    ] == [('["1"]', "note", "", None)]
    assert out.report["summary"]["float_columns"] == "ratio"


def accounts(balances):
    return pa.table(
        {
            "account_id": [1, 2, 3, 4],
            "branch": ["HN", "HN", "SG", "SG"],
            "currency": ["VND", "USD", "VND", "VND"],
            "balance": pa.array([Decimal(b) for b in balances], pa.decimal128(38, 2)),
        }
    )


def test_a_one_cent_change_is_localized_to_key_column_and_group(home):
    publish(home, "a", accounts(["100.00", "5.25", "7.00", "9.99"]))
    publish(home, "b", accounts(["100.00", "5.25", "7.01", "9.99"]))
    out = run(
        home,
        left="a",
        right="b",
        keys=["account_id"],
        group_by=["branch", "currency"],
        measures=["balance"],
    )
    assert out.result.status is Status.FAILED
    assert [
        (m["k"], m["column"], m["left_value"], m["right_value"]) for m in out.report["mismatches"]
    ] == [('["3"]', "balance", "7.00", "7.01")]
    assert [(g["group"], g["difference"]) for g in out.report["groups"]] == [
        ({"branch": "SG", "currency": "VND"}, "-0.01")
    ]
    files = sorted(p.name for p in (home / "datasets" / "reconcile.a.b").glob("*/*.parquet"))
    assert files == ["groups.parquet", "mismatches.parquet", "summary.parquet"]
    shown = debox.run(
        "dataset.show", {"dataset": out.report["version_id"]}, settings={"home": str(home)}
    ).report
    assert len(shown["source"]["input_version_ids"]) == 2


def test_identical_versions_match(home):
    publish(home, "a", accounts(["1", "2", "3", "4"]))
    publish(home, "b", accounts(["1", "2", "3", "4"]))
    out = run(
        home, left="a", right="b", keys=["account_id"], group_by=["branch"], measures=["balance"]
    )
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert out.report["matched"] and out.report["summary"]["matched_keys"] == 4


def test_duplicate_keys_and_key_coverage(home):
    publish(home, "a", pa.table({"id": [1, 1, 2, 3], "v": ["a", "b", "c", "d"]}))
    publish(home, "b", pa.table({"id": [2, 4], "v": ["c", "e"]}))
    summary = run(home, left="a", right="b", keys=["id"]).report["summary"]
    assert (
        summary["left_duplicate_keys"],
        summary["only_left"],
        summary["only_right"],
        summary["matched_keys"],
    ) == (1, 1, 1, 1)


def test_bad_parameters(home):
    publish(home, "a", accounts(["1", "2", "3", "4"]))
    assert run(home, left="a", right="a", keys=["nope"]).result.errors[0].code == "UNKNOWN_COLUMNS"
    assert run(home, left="a", right="a", keys=[]).result.errors[0].code == "MISSING_PARAMS"
    bad = run(
        home, left="a", right="a", keys=["account_id"], group_by=["branch"], measures=["currency"]
    )
    assert bad.result.errors[0].code == "INVALID_PARAMS"
