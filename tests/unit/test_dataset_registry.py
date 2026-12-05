"""Dataset index (``dataset.*``): indexing, rebuild from manifests, resolve and inspect."""

from __future__ import annotations

import json
import shutil
import sqlite3

import pytest

import debox
from debox.contracts import ColumnSchema, SourceReference, Status
from debox.datasets.publish import DatasetWriter
from debox.datasets.registry import DatasetIndexer
from debox.modules.database import AdapterRegistry

pa = pytest.importorskip("pyarrow")
pq = pytest.importorskip("pyarrow.parquet")

COLUMNS = (ColumnSchema("x", "int64", "NUMBER(10)"),)


@pytest.fixture
def home(tmp_path):
    return tmp_path / "home"


@pytest.fixture
def run(home):
    def run(operation, **params):
        return debox.run(
            operation, params, settings={"home": str(home)}, adapters=AdapterRegistry([])
        )

    return run


def publish(home, dataset="customers", rows=3, run_id=None, index=True, **kwargs):
    run_id = run_id or f"run{publish.n:05d}"
    publish.n += 1
    writer = DatasetWriter(home, dataset, run_id)
    pq.write_table(pa.table({"x": list(range(rows))}), writer.staging / "part-0000.parquet")
    manifest, final = writer.publish(row_count=rows, columns=COLUMNS, **kwargs)
    if index:
        DatasetIndexer(home).index(None, final)
    return manifest, final


publish.n = 1


def code(out):
    return out.result.errors[0].code


def test_rebuild_recovers_the_index_from_manifests(run, home):
    first, _ = publish(home)
    second, _ = publish(home, rows=5)
    for path in (home / "state").glob("registry.sqlite*"):
        path.unlink()
    out = run("dataset.rebuild")
    assert sorted(out.report["indexed"]) == sorted([first.version_id, second.version_id])
    shown = run("dataset.show", dataset="customers@2").report
    assert (shown["version_id"], shown["version"], shown["row_count"]) == (
        second.version_id,
        2,
        5,
    )
    assert shown["columns"] == [c.to_dict() for c in COLUMNS]


def test_rebuild_reports_unreadable_and_missing_versions_and_skips_staging(run, home):
    good, _ = publish(home)
    gone, gone_dir = publish(home)
    bad, bad_dir = publish(home, index=False)
    (bad_dir / "manifest.json").write_text("{not json")
    shutil.rmtree(gone_dir)
    DatasetWriter(home, "customers", "run-left-over")  # leaves a staging dir behind
    out = run("dataset.rebuild")
    assert out.report["indexed"] == [good.version_id]
    assert [f["path"] for f in out.report["failed"]] == [f"datasets/customers/{bad.version_id}"]
    assert out.report["missing"] == [gone.version_id]
    assert {w.code for w in out.result.warnings} == {"MANIFEST_UNREADABLE", "VERSION_MISSING"}


def test_indexing_is_idempotent_and_keeps_expiry_and_inputs(run, home):
    manifest, final = publish(home, source=SourceReference(input_version_ids=("raw-v1-abc",)))
    run("dataset.expire", dataset=manifest.version_id)
    DatasetIndexer(home).index(None, final)
    con = sqlite3.connect(home / "state" / "registry.sqlite")
    rows = con.execute("SELECT expired_at FROM dataset_versions").fetchall()
    inputs = con.execute("SELECT input_version_id FROM dataset_inputs").fetchall()
    con.close()
    assert len(rows) == 1 and rows[0][0] is not None
    assert inputs == [("raw-v1-abc",)]


def test_resolve_by_name_version_and_id_skipping_expired(run, home):
    v1, _ = publish(home)
    v2, _ = publish(home)
    assert run("dataset.show", dataset=v1.version_id).report["version"] == 1
    assert run("dataset.preview", dataset="customers").report["version_id"] == v2.version_id
    run("dataset.expire", dataset="customers@2")
    assert run("dataset.preview", dataset="customers").report["version_id"] == v1.version_id
    # an expired version is still readable when named explicitly
    assert run("dataset.preview", dataset="customers@2").result.status is Status.SUCCESS
    run("dataset.expire", dataset="customers")
    assert code(run("dataset.preview", dataset="customers")) == "DATASET_NOT_FOUND"
    assert code(run("dataset.show", dataset="nope@1")) == "DATASET_NOT_FOUND"


def test_show_a_dataset_lists_its_versions(run, home):
    publish(home)
    publish(home)
    shown = run("dataset.show", dataset="customers").report
    assert [v["version"] for v in shown["versions"]] == [2, 1]
    assert shown["classification"] == "internal"


def test_preview_returns_the_first_rows(run, home):
    publish(home, rows=50)
    out = run("dataset.preview", dataset="customers", limit=5)
    assert out.report["rows"] == [{"x": i} for i in range(5)]
    assert code(run("dataset.preview", dataset="customers", limit=0)) == "INVALID_PARAMS"


def test_validate_finds_changed_files_and_manifests(run, home):
    manifest, final = publish(home)
    assert run("dataset.validate", dataset="customers").result.status is Status.SUCCESS
    data = final / "part-0000.parquet"
    original = data.read_bytes()
    data.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
    out = run("dataset.validate", dataset="customers")
    assert out.result.status is Status.FAILED
    assert out.result.errors[0].code == "INTEGRITY_FAILED"
    data.write_bytes(original)
    text = (final / "manifest.json").read_text()
    (final / "manifest.json").write_text(text + " ")
    problems = run("dataset.validate", dataset="customers").report["problems"]
    assert problems == ["manifest.json: changed since it was indexed"]


def test_annotate_list_and_search(run, home):
    publish(home)
    publish(home, dataset="accounts")
    out = run(
        "dataset.annotate",
        dataset="customers",
        tags=["crm"],
        purpose="Customer master for the ledger",
        classification="confidential",
        retention_days=30,
    )
    assert (out.report["tags"], out.report["retention_days"]) == (["crm"], 30)
    listed = run("dataset.list").report["datasets"]
    assert [(d["name"], d["versions"], d["latest"]) for d in listed] == [
        ("accounts", 1, 1),
        ("customers", 1, 1),
    ]
    assert [d["name"] for d in run("dataset.list", tag="crm").report["datasets"]] == ["customers"]
    found = run("dataset.search", text="LEDGER confidential").report["datasets"]
    assert [d["name"] for d in found] == ["customers"]
    assert code(run("dataset.annotate", dataset="customers", classification="x")) == (
        "INVALID_PARAMS"
    )
    assert code(run("dataset.annotate", dataset="customers")) == "MISSING_PARAMS"
    assert code(run("dataset.annotate", dataset="nope", purpose="x")) == "DATASET_NOT_FOUND"


def test_cli_show_and_preview(home, monkeypatch, capsys):
    from debox.cli import main

    publish(home)
    monkeypatch.setenv("DEBOX_HOME", str(home))
    assert main(["dataset", "preview", "customers", "--limit", "2"]) == 0
    assert json.loads(capsys.readouterr().out)["rows"] == [{"x": 0}, {"x": 1}]


def _age_tree(path, seconds):
    import os
    import time

    then = time.time() - seconds
    for p in [path, *path.rglob("*")]:
        os.utime(p, (then, then))


def test_clean_staging_removes_only_old_abandoned_folders(run, home):
    published, final = publish(home)
    old = DatasetWriter(home, "customers", "oldrun01")
    (old.staging / "part-0000.parquet").write_bytes(b"x" * 10)
    _age_tree(old.staging, 2 * 86400)
    fresh = DatasetWriter(home, "customers", "freshrun")
    live = DatasetWriter(home, "customers", "liverun1")
    _age_tree(live.staging, 2 * 86400)
    con = sqlite3.connect(home / "state" / "registry.sqlite")
    con.execute(
        "INSERT INTO runs (run_id, operation, status, params_json, started_at) "
        "VALUES ('liverun1', 'db.extract', 'running', '{}', '2026-12-05')"
    )
    con.commit()
    con.close()
    claims = sorted(p.name for p in (home / "datasets" / "customers" / ".claims").iterdir())

    preview = run("dataset.clean_staging", dry_run=True).report
    assert preview["removed"] == [old.staging.name] and old.staging.exists()

    out = run("dataset.clean_staging").report
    assert out["removed"] == [old.staging.name] and out["bytes"] == 10
    assert sorted(out["kept"]) == sorted([fresh.staging.name, live.staging.name])
    assert not old.staging.exists() and fresh.staging.exists() and final.is_dir()
    assert sorted(p.name for p in (home / "datasets" / "customers" / ".claims").iterdir()) == (
        claims
    )
    assert run("dataset.clean_staging", older_than="0m").report["removed"] == [
        fresh.staging.name
    ]  # the running run's folder is still kept
    assert code(run("dataset.clean_staging", older_than="soon")) == "INVALID_PARAMS"
