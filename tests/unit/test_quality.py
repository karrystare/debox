"""``dataset.profile`` and ``dataset.check`` over published versions."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

import debox
from debox.contracts import ColumnSchema, ErrorCategory, ExitCode, Status
from debox.datasets.publish import DatasetWriter
from debox.datasets.registry import DatasetIndexer

pa = pytest.importorskip("pyarrow")
pq = pytest.importorskip("pyarrow.parquet")
pytest.importorskip("duckdb")
NOW = datetime.now(UTC)


def publish(home, dataset, table):
    writer = DatasetWriter(home, dataset, f"{dataset[:4]}run1xxxx")
    pq.write_table(table, writer.staging / "part-0000.parquet")
    columns = [ColumnSchema(f.name, str(f.type)) for f in table.schema]
    _, final = writer.publish(row_count=table.num_rows, columns=columns)
    DatasetIndexer(home).index(None, final)


@pytest.fixture
def run(tmp_path):
    home = tmp_path / "home"
    publish(
        home,
        "customers",
        pa.table(
            {
                "id": [1, 2, 3, 3],
                "country": ["VN", "GB", None, "XX"],
                "amount": [10.5, 20.0, -1.0, 5.0],
                "updated_at": [NOW - timedelta(hours=h) for h in (1, 2, 3, 30)],
            }
        ),
    )
    publish(home, "countries", pa.table({"code": ["VN", "GB"]}))

    def run(operation, **params):
        return debox.run(operation, params, settings={"home": str(home)})

    return run


def test_profile_covers_every_row(run):
    out = run("dataset.profile", dataset="customers")
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert (out.report["mode"], out.report["coverage"]) == ("local", {"rows": 4, "of": 4})
    columns = {c["column_name"]: c for c in out.report["columns"]}
    assert columns["country"]["null_percentage"] == 25
    assert (columns["id"]["min"], columns["id"]["max"]) == ("1", "3")


RULES = [
    ({"type": "not_null", "column": "country"}, 1),
    ({"type": "unique", "columns": ["id"]}, 1),
    ({"type": "accepted_values", "column": "country", "values": ["VN", "GB"]}, 1),
    ({"type": "range", "column": "amount", "min": 0}, 1),
    ({"type": "range", "column": "amount", "min": -5, "max": 100}, 0),
    ({"type": "relationship", "column": "country", "to": "countries", "to_column": "code"}, 1),
    ({"type": "freshness", "column": "updated_at", "max_age": "24h"}, 0),
    ({"type": "freshness", "column": "updated_at", "max_age": "30m"}, 1),
    ({"type": "sql", "sql": "SELECT * FROM data WHERE amount > 15"}, 1),
]


@pytest.mark.parametrize(("rule", "violations"), RULES)
def test_each_rule_type(run, rule, violations):
    out = run("dataset.check", dataset="customers", rules=[rule])
    (result,) = out.report["rules"]
    assert result["violations"] == violations
    assert len(result["sample"]) == violations
    if violations:
        assert out.result.status is Status.FAILED
        assert out.result.errors[0].category is ErrorCategory.QUALITY
        assert out.result.exit_code is ExitCode.QUALITY
    else:
        assert out.result.status is Status.SUCCESS


def test_rules_file_samples_are_bounded(run, tmp_path):
    rules = tmp_path / "rules.toml"
    rules.write_text('[[rules]]\nname = "big"\ntype = "sql"\nsql = "SELECT * FROM range(100)"\n')
    out = run("dataset.check", dataset="customers", rules_file=str(rules))
    (result,) = out.report["rules"]
    assert (result["rule"], result["violations"], len(result["sample"])) == ("big", 100, 20)


@pytest.mark.parametrize(
    ("params", "code"),
    [
        ({}, "MISSING_PARAMS"),
        ({"rules": [{"type": "nope"}]}, "INVALID_RULES"),
        ({"rules": [{"type": "not_null"}]}, "INVALID_RULES"),
        ({"rules": [{"type": "range", "column": "amount"}]}, "INVALID_RULES"),
        ({"rules": [{"type": "not_null", "column": "missing"}]}, "INVALID_RULES"),
        ({"rules_file": "/nonexistent/rules.toml"}, "RULES_UNREADABLE"),
        (
            {"rules": [{"type": "sql", "sql": "SELECT * FROM read_csv('/etc/hosts')"}]},
            "INVALID_RULES",
        ),  # the sandbox only reads the versions involved
    ],
)
def test_bad_rules(run, params, code):
    assert run("dataset.check", dataset="customers", **params).result.errors[0].code == code
