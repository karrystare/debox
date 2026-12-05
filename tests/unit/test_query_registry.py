"""``query.*``: saved, revisioned SQL run through ``db.extract``."""

from __future__ import annotations

import pytest
from test_database_handlers import FakeAdapter, FakeReader

from debox.contracts import Status
from debox.handlers import build_dispatcher
from debox.modules.database import AdapterRegistry
from debox.queries.handlers import declared_binds

SQL = "SELECT * FROM app.orders WHERE region = :region AND day >= :day -- ::cast"


class FakeOracle(FakeAdapter):
    platform = "oracle"


@pytest.fixture
def dispatch(tmp_path):
    adapter = FakeOracle()
    adapter.extract = FakeReader()
    with build_dispatcher(
        {"home": str(tmp_path / "home")}, adapters=AdapterRegistry([adapter])
    ) as d:

        def run(operation, **params):
            return d.dispatch(operation, params)

        run.adapter, run.home = adapter, tmp_path / "home"
        yield run


def test_declared_binds_per_engine():
    assert declared_binds("oracle", SQL + " AND x::int = 1") == ["day", "region"]
    assert declared_binds("postgres", "WHERE a = %(a)s AND b = %(b)s AND c LIKE 'x%%'") == [
        "a",
        "b",
    ]


def test_save_is_revisioned_and_immutable(dispatch):
    first = dispatch(
        "query.save",
        name="orders",
        engine="oracle",
        sql=SQL,
        description="orders by region",
        tags=["sales"],
    )
    assert first.result.status is Status.SUCCESS, first.result.errors
    rev = first.report["revision"]
    path = dispatch.home / f"queries/oracle/orders.{rev[:12]}.sql"
    assert path.read_text() == SQL and first.report["binds"] == ["day", "region"]
    assert (
        dispatch("query.save", name="orders", engine="oracle", sql=SQL).report["new_revision"]
        is False
    )
    second = dispatch("query.save", name="orders", engine="oracle", sql=SQL + " AND 1 = 1")
    assert second.report["new_revision"] and path.read_text() == SQL
    shown = dispatch("query.show", name=f"orders@{rev[:8]}").report
    assert (shown["sql"], shown["latest"], len(shown["revisions"])) == (SQL, False, 2)
    assert shown["description"] == "orders by region"
    found = dispatch("query.list", text="region").report["queries"]
    assert [q["name"] for q in found] == ["orders"]
    assert (
        dispatch("query.save", name="orders", engine="postgres", sql="SELECT 1")
        .result.errors[0]
        .code
        == "ENGINE_MISMATCH"
    )


def test_run_dispatches_extract_with_binds(dispatch):
    dispatch("query.save", name="orders", engine="oracle", sql=SQL)
    out = dispatch(
        "query.run", name="orders", user="u", binds={"region": "VN", "day": "2026-12-01"}
    )
    assert out.result.status is Status.SUCCESS, out.result.errors
    plan = dispatch.adapter.extract.planned
    assert (plan.sql, plan.binds) == (SQL, {"region": "VN", "day": "2026-12-01"})
    assert out.report["report"]["dataset"] == "orders"
    assert out.report["extract_run_id"] != out.result.run_id


@pytest.mark.parametrize(
    ("params", "code"),
    [
        ({"binds": {"region": "VN"}}, "BIND_MISMATCH"),
        ({"binds": {"region": "VN", "day": "x", "extra": 1}}, "BIND_MISMATCH"),
        ({"sql": "SELECT 1"}, "UNKNOWN_PARAMS"),
        ({"name": "nope"}, "QUERY_NOT_FOUND"),
    ],
)
def test_run_refuses(dispatch, params, code):
    dispatch("query.save", name="orders", engine="oracle", sql=SQL)
    out = dispatch("query.run", **{"name": "orders", "user": "u", **params})
    assert out.result.errors[0].code == code
