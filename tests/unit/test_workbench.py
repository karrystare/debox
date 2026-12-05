"""DuckDB workbench (``ws.*``): pinned inputs, read-only SQL, materialize, export, rebuild."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys

import pytest

import debox
from debox.contracts import ColumnSchema, Status
from debox.datasets.publish import DatasetWriter
from debox.datasets.registry import DatasetIndexer
from debox.modules.database import AdapterRegistry
from debox.storage.scope import open_scope

pa = pytest.importorskip("pyarrow")
pq = pytest.importorskip("pyarrow.parquet")
pytest.importorskip("duckdb")


@pytest.fixture
def home(tmp_path):
    return tmp_path / "Công Việc" / "it's home"  # non-ASCII and a quote in every path


@pytest.fixture
def run(home):
    def run(operation, **params):
        return debox.run(
            operation, params, settings={"home": str(home)}, adapters=AdapterRegistry([])
        )

    return run


def publish(home, dataset="customers", values=(1, 2, 3)):
    writer = DatasetWriter(home, dataset, f"run{len(list(home.glob('datasets/*/*')))}abcdefgh")
    pq.write_table(pa.table({"x": list(values)}), writer.staging / "part-0000.parquet")
    manifest, final = writer.publish(row_count=len(values), columns=(ColumnSchema("x", "int64"),))
    DatasetIndexer(home).index(None, final)
    return manifest


def code(out):
    return out.result.errors[0].code


def rows(run, sql, ws="w"):
    out = run("ws.sql", workspace=ws, sql=sql)
    assert out.result.status is Status.SUCCESS, out.result.errors
    return out.report["rows"]


@pytest.fixture
def ws(run, home):
    publish(home)
    assert run("ws.create", workspace="w").result.status is Status.SUCCESS
    assert run("ws.attach", workspace="w", dataset="customers").report["view"] == "customers"
    return home / "workspaces" / "w"


def test_attach_pins_the_version_and_sql_reads_it(run, home, ws):
    pinned = run("ws.show", workspace="w").report["inputs"]["customers"]
    publish(home, values=(9,))  # a newer version does not move the pin
    assert pinned["version_id"].startswith("customers-v1-")
    assert rows(run, "SELECT sum(x) AS s FROM customers") == [{"s": 6}]


def test_sql_is_read_only_and_cannot_reach_other_files(run, ws, tmp_path):
    (tmp_path / "secret.csv").write_text("a\n1\n")
    assert code(run("ws.sql", workspace="w", sql="CREATE TABLE t (a INT)")) == "SQL_FAILED"
    escape = f"SELECT * FROM read_csv('{tmp_path / 'secret.csv'}')"
    assert code(run("ws.sql", workspace="w", sql=escape)) == "SQL_FAILED"
    assert code(run("ws.sql", workspace="w", sql="INSTALL excel")) == "SQL_FAILED"


def test_sql_limit_and_truncation(run, ws):
    out = run("ws.sql", workspace="w", sql="SELECT * FROM range(5)", limit=2)
    assert (len(out.report["rows"]), out.report["truncated"]) == (2, True)
    assert code(run("ws.sql", workspace="w", sql="SELECT 1", limit=0)) == "INVALID_PARAMS"


def test_a_writer_in_another_process_makes_the_workspace_busy(run, ws):
    script = (
        "import duckdb, sys, time; c = duckdb.connect(sys.argv[1]); "
        "print('ready', flush=True); time.sleep(30)"
    )
    holder = subprocess.Popen(
        [sys.executable, "-c", script, str(ws / "workspace.duckdb")],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout.readline().strip() == "ready"
        assert code(run("ws.sql", workspace="w", sql="SELECT 1")) == "WORKSPACE_BUSY"
    finally:
        holder.kill()
        holder.wait()


def test_scope_files_are_pinned_and_changes_are_caught(run, home, ws):
    scope = open_scope(home, "inbox", create=True)
    scope.path("a/one.csv").write_text("id,name\n1,An\n")
    scope.path("a/two.csv").write_text("id,name\n2,Bình\n", encoding="utf-8")
    out = run("ws.attach", workspace="w", scope="inbox", pattern="a/*.csv", **{"as": "people"})
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert [f["path"] for f in out.report["input"]["files"]] == ["a/one.csv", "a/two.csv"]
    assert rows(run, "SELECT name FROM people ORDER BY id") == [{"name": "An"}, {"name": "Bình"}]
    scope.path("a/two.csv").write_text("id,name\n2,changed\n")
    assert code(run("ws.attach", workspace="w", all=True)) == "SCOPE_INPUT_CHANGED"
    assert code(run("ws.attach", workspace="w", scope="inbox", pattern="*.txt")) == "NO_FILES"
    scope.path("bad.csv").write_bytes(b"id,name\n1,B\xecnh\n")  # cp1252, not UTF-8
    bad = run("ws.attach", workspace="w", scope="inbox", pattern="bad.csv")
    assert code(bad) == "INPUT_UNREADABLE"


def test_rebuild_from_workspace_toml_gives_the_same_results(run, home, ws):
    scope = open_scope(home, "inbox", create=True)
    scope.path("p.json").write_text('[{"k": 1}, {"k": 2}]')
    run("ws.attach", workspace="w", scope="inbox", pattern="*.json", **{"as": "k"})
    run("ws.materialize", workspace="w", dataset="doubled", sql="SELECT x * 2 AS y FROM customers")
    query = "SELECT (SELECT sum(y) FROM doubled) AS d, (SELECT sum(k) FROM k) AS k"
    before = rows(run, query)
    for path in ws.glob("workspace.duckdb*"):
        path.unlink()
    out = run("ws.attach", workspace="w", all=True)
    assert out.report["views"] == ["customers", "doubled", "k"]
    assert rows(run, query) == before == [{"d": 12, "k": 3}]


def test_materialize_publishes_indexes_and_declares_inputs(run, home, ws):
    out = run(
        "ws.materialize", workspace="w", dataset="big", sql="SELECT * FROM customers WHERE x > 1"
    )
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert out.report["row_count"] == 2
    assert out.report["inputs"] == [
        run("ws.show", workspace="w").report["inputs"]["customers"]["version_id"]
    ]
    shown = run("dataset.show", dataset="big@1").report
    assert shown["source"]["input_version_ids"] == out.report["inputs"]
    assert rows(run, "SELECT count(*) AS n FROM big") == [{"n": 2}]
    bad = run("ws.materialize", workspace="w", dataset="bad", sql="SELECT nope")
    assert code(bad) == "SQL_FAILED"
    assert not list((home / "datasets" / ".staging").iterdir())


def test_load_file_copies_and_attaches(run, home, ws, tmp_path):
    source = tmp_path / "Sales Q1.csv"
    source.write_text("amount\n10\n20\n")
    out = run("ws.load_file", workspace="w", file=str(source))
    assert out.report["view"] == "sales_q1"
    source.unlink()  # the workspace keeps its own copy
    assert rows(run, "SELECT sum(amount) AS s FROM sales_q1") == [{"s": 30}]
    excel = tmp_path / "book.xlsx"
    excel.write_bytes(b"PK")
    assert code(run("ws.load_file", workspace="w", file=str(excel))) == "UNSUPPORTED_FORMAT"


def test_export_writes_types_records_artifact_and_checks_classification(run, home, ws):
    out = run("ws.export", workspace="w", name="cust", sql="SELECT * FROM customers", format="csv")
    assert out.result.status is Status.SUCCESS, out.result.errors
    exported = ws / "exports" / "cust.csv"
    assert exported.read_text().splitlines() == ["x", "1", "2", "3"]
    types = json.loads((ws / "exports" / "cust.csv.types.json").read_text())
    assert types["columns"] == [{"name": "x", "type": "BIGINT"}]
    con = sqlite3.connect(home / "state" / "registry.sqlite")
    ((path, kind, level),) = con.execute("SELECT path, kind, classification FROM artifacts")
    con.close()
    assert (path, kind, level) == ("workspaces/w/exports/cust.csv", "export", "internal")
    assert (
        code(run("ws.export", workspace="w", name="cust", sql="SELECT 1", format="csv"))
        == "FILE_EXISTS"
    )

    run("dataset.annotate", dataset="customers", classification="confidential")
    blocked = run("ws.export", workspace="w", name="c2", sql="SELECT * FROM customers")
    assert code(blocked) == "CLASSIFICATION_BLOCKED"
    allowed = run(
        "ws.export",
        workspace="w",
        name="c2",
        sql="SELECT * FROM customers",
        allow_classification=True,
    )
    assert allowed.report["classification"] == "confidential"


def test_names_and_missing_workspaces(run, home):
    assert code(run("ws.create", workspace="Bad Name")) == "BAD_WORKSPACE_NAME"
    assert code(run("ws.sql", workspace="nope", sql="SELECT 1")) == "WORKSPACE_NOT_FOUND"
    run("ws.create", workspace="w")
    assert code(run("ws.create", workspace="w")) == "WORKSPACE_EXISTS"
    assert code(run("ws.attach", workspace="w")) == "INVALID_PARAMS"
    publish(home)
    bad_view = run("ws.attach", workspace="w", dataset="customers", **{"as": "1x"})
    assert code(bad_view) == "BAD_VIEW_NAME"
    assert [w["name"] for w in run("ws.list").report["workspaces"]] == ["w"]


def test_cli_sql(home, ws, monkeypatch, capsys):
    from debox.cli import main

    monkeypatch.setenv("DEBOX_HOME", str(home))
    capsys.readouterr()
    assert main(["ws", "sql", "w", "SELECT count(*) AS n FROM customers"]) == 0
    assert json.loads(capsys.readouterr().out)["rows"] == [{"n": 3}]
