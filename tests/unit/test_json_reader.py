"""JSON and NDJSON readers: exact numbers, record paths, flattening, widening and drift."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

import pytest

from debox.contracts import Status
from debox.handlers import build_dispatcher
from debox.modules.database import AdapterRegistry
from debox.storage import StorageProvider, open_scope

pa = pytest.importorskip("pyarrow")
pq = pytest.importorskip("pyarrow.parquet")


@pytest.fixture
def run(tmp_path):
    home = tmp_path / "home"
    scope = open_scope(home, "inbox", create=True)

    def run(operation, **params):
        with build_dispatcher(
            {"home": str(home)}, adapters=AdapterRegistry([]), storage=StorageProvider(home)
        ) as d:
            return d.dispatch(operation, {"scope": "inbox", **params})

    run.put = lambda name, text: scope.path(name).write_text(text, encoding="utf-8")
    return run


def ingest(run, name, **options):
    out = run("file.ingest", path=name, dataset="data", options=options)
    assert out.result.status is Status.SUCCESS, out.result.errors
    return pq.read_table(Path(out.report["path"]) / "part-0000.parquet"), out


def test_money_and_ids_never_pass_through_float(run):
    run.put(
        "pay.json",
        '{"data": {"items": ['
        '{"id": 123456789012345678901, "amount": 0.10, "who": {"name": "An", "vip": true}},'
        '{"id": 2, "amount": 1234567.89, "who": {"name": "Bo", "vip": false}}]}}',
    )
    table, out = ingest(run, "pay.json", record_path="data.items")
    assert table.column_names == ["id", "amount", "who.name", "who.vip"]
    assert table.column("amount").to_pylist() == [Decimal("0.10"), Decimal("1234567.89")]
    assert table.column("id").to_pylist() == [Decimal("123456789012345678901"), Decimal(2)]
    assert [w.code for w in out.result.warnings] == ["JSON_TYPE_WIDENED:id"]


def test_flatten_modes(run):
    run.put("a.json", '[{"k": 1, "n": {"x": "a"}, "tags": ["p", "q"]}]')
    table, _ = ingest(run, "a.json")
    assert table.to_pylist() == [{"k": 1, "n.x": "a", "tags": '["p", "q"]'}]
    table, _ = ingest(run, "a.json", flatten="struct")
    assert table.to_pylist() == [{"k": 1, "n": {"x": "a"}, "tags": ["p", "q"]}]
    table, _ = ingest(run, "a.json", flatten="none")
    assert table.to_pylist() == [{"json": '{"k": 1, "n": {"x": "a"}, "tags": ["p", "q"]}'}]


def test_ndjson_widening_drift_and_bad_lines(run):
    run.put("w.ndjson", '{"a": 1, "b": "x"}\n{"a": 2.5, "b": 3}\n')
    table, out = ingest(run, "w.ndjson")
    assert table.column("a").to_pylist() == [Decimal("1.0"), Decimal("2.5")]
    assert table.column("b").to_pylist() == ["x", "3"]
    assert sorted(w.code for w in out.result.warnings) == [
        "JSON_TYPE_WIDENED:a",
        "JSON_TYPE_WIDENED:b",
    ]
    run.put("d.ndjson", '{"a": 1}\n{"a": 2, "late": true}\n')
    out = run("file.ingest", path="d.ndjson", dataset="data", options={"sample_rows": 1})
    assert out.result.errors[0].code == "SCHEMA_DRIFT"
    run.put("bad.ndjson", '{"a": 1}\n{"a": secret-value}\n')
    out = run("file.ingest", path="bad.ndjson", dataset="data")
    (error,) = out.result.errors
    assert (error.code, "line 2" in error.message) == ("JSON_BAD_LINE", True)
    assert "secret-value" not in out.result.to_json()


def test_schema_option_and_duplicate_keys(run):
    run.put("s.jsonl", '{"id": "001", "amt": 5, "amt": 6}\n')
    table, out = ingest(run, "s.jsonl", schema={"id": "string", "amt": "decimal128(10, 2)"})
    assert table.to_pylist() == [{"id": "001", "amt": Decimal("6.00")}]
    assert [w.code for w in out.result.warnings] == ["JSON_DUPLICATE_KEY"]
    run.put("x.jsonl", '{"id": "1", "other": 1}\n')
    out = run("file.ingest", path="x.jsonl", dataset="data", options={"schema": {"id": "string"}})
    assert out.result.errors[0].code == "SCHEMA_DRIFT"


def test_inspect_and_record_path_errors(run):
    run.put("p.json", '{"data": {"rows": []}}')
    out = run("file.inspect", path="p.json", options={"record_path": "data.items"})
    assert out.result.errors[0].code == "RECORD_PATH_NOT_FOUND"
    out = run("file.inspect", path="p.json", options={"record_path": "data.rows"})
    assert (out.result.status, out.report["sample"]) == (Status.SUCCESS, [])
