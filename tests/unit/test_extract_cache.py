"""``db.extract --reuse``: the explainable extraction cache, with a fake adapter."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_database_handlers import FakeAdapter, FakeReader  # tests/unit is on sys.path

import debox
from debox.contracts import ColumnSchema, Status
from debox.modules.database import AdapterRegistry

pytest.importorskip("pyarrow")

FRESHNESS = "SELECT max(updated_at) FROM t"


class CacheReader(FakeReader):
    """FakeReader whose column type and freshness value tests can change."""

    def __init__(self):
        super().__init__(batches=2, rows=2)
        self.column_type, self.fresh = "int64", "2026-12-04"

    def _plan(self, sql, binds, pushed):
        plan = super()._plan(sql, binds, pushed)
        column = ColumnSchema("ID", self.column_type, "NUMBER", False)
        return type(plan)(**{**plan.__dict__, "columns": (column,)})

    def batches(self, connection, plan, size):
        import pyarrow as pa

        if plan.sql == FRESHNESS:
            yield pa.table({"V": [self.fresh]})
            return
        yield from super().batches(connection, plan, size)


@pytest.fixture
def setup(tmp_path):
    home = tmp_path / "home"
    adapter = FakeAdapter()
    adapter.extract = CacheReader()

    def extract(**params):
        base = dict(
            platform="fake", user="u", dataset="customers", table="APP.CUSTOMERS", reuse=True
        )
        out = debox.run(
            "db.extract",
            {**base, **params},
            settings={"home": str(home)},
            adapters=AdapterRegistry([adapter]),
        )
        assert out.result.status in (Status.SUCCESS, Status.PARTIAL), out.result.errors
        return out.report

    return home, adapter.extract, extract


def test_first_run_misses_then_the_same_request_hits(setup):
    home, _, extract = setup
    first = extract()
    assert first["cache"] == {
        "requested": True,
        "hit": False,
        "key": first["cache"]["key"],
        "reason": "NO_PREVIOUS_VERSION",
    }
    second = extract()
    assert second["cache"]["hit"] and second["version_id"] == first["version_id"]
    assert len(list((home / "datasets" / "customers").glob("customers-v*"))) == 1
    manifest = json.loads(Path(first["path"], "manifest.json").read_text())
    assert manifest["source"]["cache"]["key"] == first["cache"]["key"]
    assert "secret" not in json.dumps(manifest)


def test_without_reuse_a_new_version_is_made_but_the_key_is_recorded(setup):
    _, _, extract = setup
    first = extract(reuse=False)
    assert first["cache"]["requested"] is False and first["cache"]["reason"] is None
    assert extract()["version_id"] == first["version_id"]


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"binds": {"d": "secret-2"}, "where": "X = :d"}, "PARAMS_CHANGED:d"),
        ({"user": "other"}, "AUTH_SCOPE_CHANGED"),
        ({"max_rows": 10}, "PARAMS_CHANGED:max_rows"),
        ({"number_as": "string"}, "PARAMS_CHANGED:number_as"),
    ],
)
def test_a_miss_names_what_changed(setup, change, reason):
    _, _, extract = setup
    extract(**({"binds": {"d": "secret-1"}, "where": "X = :d"} if "binds" in change else {}))
    out = extract(**change)
    assert (out["cache"]["hit"], out["cache"]["reason"]) == (False, reason)


def test_schema_ttl_integrity_and_expiry_misses(setup):
    _, reader, extract = setup
    extract()
    reader.column_type = "string"
    assert extract()["cache"]["reason"] == "SCHEMA_CHANGED:ID"  # makes a string version
    assert extract()["cache"]["hit"]  # which the same request then reuses

    hit = extract()
    manifest_path = Path(hit["path"], "manifest.json")
    data = json.loads(manifest_path.read_text())
    data["extracted_at"] = "2026-01-01T00:00:00+00:00"
    manifest_path.write_text(json.dumps(data))
    assert extract(ttl="24h")["cache"]["reason"] == "EXPIRED"

    fresh = extract(ttl="24h")
    assert fresh["cache"]["hit"]
    part = Path(fresh["path"], "part-0000.parquet")
    raw = part.read_bytes()
    part.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))  # same size, different bytes
    assert extract()["cache"]["hit"]  # the quick check only compares sizes
    assert extract(verify=True)["cache"]["reason"] == "INTEGRITY_FAILED"


def test_freshness_probe_and_expired_versions(setup):
    home, reader, extract = setup
    extract()
    assert extract(freshness_sql=FRESHNESS)["cache"]["reason"] == "NO_FRESHNESS_RECORDED"
    assert extract(freshness_sql=FRESHNESS)["cache"]["hit"]
    reader.fresh = "2026-12-05"
    changed = extract(freshness_sql=FRESHNESS)
    assert changed["cache"]["reason"] == "SOURCE_CHANGED"
    debox.run("dataset.expire", {"dataset": changed["version_id"]}, settings={"home": str(home)})
    assert extract(freshness_sql=FRESHNESS)["cache"]["reason"] == "EXPIRED"


def test_truncated_versions_are_never_reused(setup):
    _, _, extract = setup
    extract(max_rows=3)
    assert extract(max_rows=3)["cache"]["reason"] == "INCOMPLETE"


def test_profile_classification_and_driver_changes(tmp_path):
    home = tmp_path / "home"
    adapter = FakeAdapter()
    adapter.extract = CacheReader()
    adapters = AdapterRegistry([adapter])
    settings = {"home": str(home)}

    def run(operation, **params):
        return debox.run(operation, params, settings=settings, adapters=adapters)

    added = run("vault.add", name="dev", platform="fake", params={"user": "u"})
    assert added.result.errors == ()

    def extract():
        out = run("db.extract", profile="dev", dataset="c", table="APP.C", reuse=True)
        assert out.result.status is Status.SUCCESS, out.result.errors
        return out.report["cache"]

    extract()
    assert extract()["hit"]
    assert run("vault.edit", name="dev", classification="confidential").result.errors == ()
    assert extract()["reason"] == "CLASSIFICATION_CHANGED"
    adapter.driver_version = lambda: "fakedb 2.0"
    assert extract()["reason"] == "EXTRACTOR_CHANGED"
