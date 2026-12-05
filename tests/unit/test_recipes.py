"""Recipes (``recipe.*``), the notebook template (``ws.notebook``) and ``nb.reproduce``."""

from __future__ import annotations

import importlib.util
import json
import tomllib
from importlib.resources import files
from pathlib import Path

import pytest

import debox
from debox.contracts import ColumnSchema, DatasetManifest, Status
from debox.datasets.publish import DatasetWriter
from debox.datasets.registry import DatasetIndexer
from debox.modules.database import AdapterRegistry

pa = pytest.importorskip("pyarrow")
pq = pytest.importorskip("pyarrow.parquet")
pytest.importorskip("duckdb")


@pytest.fixture
def home(tmp_path):
    return tmp_path / "home"


@pytest.fixture
def run(home):
    def run(operation, **params):
        out = debox.run(
            operation, params, settings={"home": str(home)}, adapters=AdapterRegistry([])
        )
        return out

    return run


def publish(home, values, dataset="customers"):
    n = len(list((home / "datasets").glob(f"{dataset}/*-v*"))) if home.exists() else 0
    writer = DatasetWriter(home, dataset, f"seed{n:04d}xxxx")
    pq.write_table(pa.table({"x": list(values)}), writer.staging / "part-0000.parquet")
    manifest, final = writer.publish(row_count=len(values), columns=(ColumnSchema("x", "int64"),))
    DatasetIndexer(home).index(None, final)
    return manifest


def ok(out):
    assert out.result.status is Status.SUCCESS, out.result.errors
    return out.report


def code(out):
    return out.result.errors[0].code


@pytest.fixture
def chain(run, home):
    """customers (raw) -> active (filtered by a variable) -> summary (counted)."""
    publish(home, [1, 2, 3])
    ok(run("ws.create", workspace="w"))
    ok(run("ws.attach", workspace="w", dataset="customers"))
    ok(
        run(
            "ws.materialize",
            workspace="w",
            dataset="active",
            sql="SELECT x FROM customers WHERE x > getvariable('min_x')",
            params={"min_x": 1},
        )
    )
    ok(
        run(
            "ws.materialize",
            workspace="w",
            dataset="summary",
            sql="SELECT count(*) AS n, sum(x) AS s FROM active",
        )
    )


def latest_summary(run):
    return ok(run("ws.sql", workspace="w", sql="SELECT n, s FROM summary"))["rows"]


def test_save_walks_the_lineage_into_ordered_steps(run, home, chain):
    report = ok(run("recipe.save", name="daily", **{"from": "summary"}, params={"min_x": 1}))
    assert [s["dataset"] for s in report["steps"]] == ["active", "summary"]
    assert report["inputs"]["customers"]["use"].startswith("pinned:customers-v1-")
    saved = tomllib.loads((home / "recipes" / "daily.toml").read_text(encoding="utf-8"))
    assert saved["steps"][0]["sql"] == "SELECT x FROM customers WHERE x > getvariable('min_x')"
    assert saved["params"] == {"min_x": 1} and saved["workspace"] == "w"
    assert [r["name"] for r in ok(run("recipe.list"))["recipes"]] == ["daily"]


def test_run_with_latest_inputs_and_new_params_records_the_recipe(run, home, chain):
    ok(
        run(
            "recipe.save",
            name="daily",
            **{"from": "summary"},
            latest=["customers"],
            params={"min_x": 1},
        )
    )
    publish(home, [10, 20, 30, 40])  # a newer customers version
    out = ok(run("recipe.run", name="daily", params={"min_x": 15}))
    assert len(out["versions"]) == 2
    assert latest_summary(run) == [{"n": 3, "s": 90}]
    shown = ok(run("dataset.show", dataset=out["versions"][1]))
    manifest = DatasetManifest.load(home / shown["path"] / "manifest.json")
    assert manifest.recipe == {"name": "daily", "sha256": out["sha256"]}


def test_run_with_pinned_inputs_ignores_newer_versions(run, home, chain):
    ok(run("recipe.save", name="daily", **{"from": "summary"}, params={"min_x": 0}))
    publish(home, [100])
    ok(run("recipe.run", name="daily"))
    assert latest_summary(run) == [{"n": 3, "s": 6}]


def test_recipe_errors(run, home, chain):
    assert code(run("recipe.save", name="r", **{"from": "customers"})) == "NOT_MATERIALIZED"
    ok(run("recipe.save", name="r", **{"from": "summary"}))
    assert code(run("recipe.save", name="r", **{"from": "summary"})) == "RECIPE_EXISTS"
    ok(run("recipe.save", name="r", **{"from": "summary"}, replace=True))
    bad_latest = run("recipe.save", name="r2", **{"from": "summary"}, latest=["nope"])
    assert code(bad_latest) == "INVALID_PARAMS"
    assert code(run("recipe.run", name="missing")) == "RECIPE_NOT_FOUND"
    assert code(run("recipe.save", name="Bad Name", **{"from": "summary"})) == "BAD_RECIPE_NAME"
    bad_params = run("ws.sql", workspace="w", sql="SELECT 1", params={"bad-name": 1})
    assert code(bad_params) == "INVALID_PARAMS"


def test_the_template_is_pristine():
    nb = json.loads(files("debox.templates").joinpath("notebook/workspace.ipynb").read_text())
    code_cells = [c for c in nb["cells"] if c["cell_type"] == "code"]
    assert code_cells and all(
        c["outputs"] == [] and c["execution_count"] is None for c in code_cells
    )


def test_notebook_copies_the_template_once(run, home):
    ok(run("ws.create", workspace="w"))
    first = ok(run("ws.notebook", workspace="w", start=False))
    assert first["created"] and first["pid"] is None
    text = (home / "workspaces" / "w" / "notebooks" / "w.ipynb").read_text(encoding="utf-8")
    assert 'workspace = \\"w\\"' in text and "{workspace}" not in text
    assert not ok(run("ws.notebook", workspace="w", start=False))["created"]
    assert code(run("ws.notebook", workspace="nope", start=False)) == "WORKSPACE_NOT_FOUND"


@pytest.mark.skipif(
    importlib.util.find_spec("nbconvert") is None, reason="needs the 'notebook' extra"
)
def test_reproduce_runs_the_notebook_in_a_fresh_kernel(run, home):
    ok(run("ws.create", workspace="w"))
    path = ok(run("ws.notebook", workspace="w", start=False))["path"]
    out = ok(run("nb.reproduce", path=path))
    executed = json.loads(Path(out["output"]).read_text(encoding="utf-8"))
    counts = [c["execution_count"] for c in executed["cells"] if c["cell_type"] == "code"]
    assert counts == list(range(1, len(counts) + 1))

    broken = json.loads(Path(path).read_text(encoding="utf-8"))
    broken["cells"][2]["source"] = ["raise ValueError('boom')\n"]
    bad = home / "workspaces" / "w" / "notebooks" / "bad.ipynb"
    bad.write_text(json.dumps(broken), encoding="utf-8")
    failed = run("nb.reproduce", path=str(bad))
    assert code(failed) == "REPRODUCE_FAILED"
    assert "boom" in failed.result.errors[0].message
