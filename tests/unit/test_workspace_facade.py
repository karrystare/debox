"""``debox.Workspace``: the docs' worked example, run with a fake database adapter."""

from __future__ import annotations

import pytest
from test_database_handlers import FakeAdapter, FakeReader  # tests/unit is on sys.path

import debox
from debox import OperationError, Workspace
from debox.modules.database import AdapterRegistry

pytest.importorskip("pyarrow")
pytest.importorskip("duckdb")


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("DEBOX_HOME", str(home))
    return home


@pytest.fixture
def adapters():
    adapter = FakeAdapter()
    adapter.extract = FakeReader(batches=2, rows=3)  # IDs 0..5
    return AdapterRegistry([adapter])


def test_worked_example(home, adapters, tmp_path):
    settings = {"home": str(home)}
    added = debox.run(
        "vault.add",
        {"name": "oracle-dw-dev", "platform": "fake", "params": {"user": "u"}},
        settings=settings,
        adapters=adapters,
    )
    assert added.result.errors == ()
    adjustments = tmp_path / "manual_adjustments.csv"
    adjustments.write_text("ID,adjusted_status\n1,closed\n4,open\n")

    with Workspace("customer_reconciliation", settings=settings, adapters=adapters) as ws:
        ws.extract(
            connection="oracle-dw-dev",
            query="SELECT * FROM CUSTOMER WHERE RUNDATE = :run_date",
            params={"run_date": "2026-12-04"},
            name="source_customers",
        )
        ws.load_file(adjustments, name="adjustments")
        sql = (
            "SELECT c.ID, a.adjusted_status FROM source_customers c "
            "LEFT JOIN adjustments a ON c.ID = a.ID"
        )
        made = ws.materialize("customer_reconciliation", query=sql)
        exported = ws.export(dataset="customer_reconciliation", format="csv")

    assert made["row_count"] == 6 and len(made["inputs"]) == 1
    assert exported["path"].endswith("customer_reconciliation.csv")

    # Reopening the notebook: the inputs are pinned and come back without re-extracting.
    with Workspace("customer_reconciliation", settings=settings) as ws:
        assert sorted(ws.show()["inputs"]) == [
            "adjustments",
            "customer_reconciliation",
            "source_customers",
        ]
        rows = ws.sql(
            "SELECT ID, adjusted_status FROM customer_reconciliation "
            "WHERE adjusted_status IS NOT NULL ORDER BY ID"
        )
    assert rows == [{"ID": 1, "adjusted_status": "closed"}, {"ID": 4, "adjusted_status": "open"}]

    history = debox.run("runs.list", {"limit": 50}, settings=settings).report["runs"]
    assert {"db.extract", "ws.attach", "ws.materialize", "ws.export"} <= {
        r["operation"] for r in history
    }  # every facade call went through the Dispatcher


def test_a_failed_operation_raises_with_its_result(home):
    with Workspace("w", settings={"home": str(home)}) as ws, pytest.raises(OperationError) as info:
        ws.sql("SELECT * FROM missing_view")
    assert info.value.result.errors[0].code == "SQL_FAILED"
    assert "SQL_FAILED" in str(info.value)
    with Workspace("w", settings={"home": str(home)}) as ws, pytest.raises(ValueError):
        ws.export(query="SELECT 1")
