"""``query.run`` against PostgreSQL: values travel only as binds."""

import debox
from debox.contracts import Status
from debox.modules.database import AdapterRegistry
from debox.modules.database.types.postgres.adapter import PostgresAdapter

SQL = "SELECT customer_id FROM debox_owner.customers WHERE full_name = %(name)s"


def test_parameter_binding(tmp_path, monkeypatch, postgres_fixture):
    monkeypatch.setenv("DEBOX_POSTGRES_PASSWORD", "debox_reader_pw")

    def run(operation, **params):
        return debox.run(
            operation,
            params,
            settings={"home": str(tmp_path)},
            adapters=AdapterRegistry([PostgresAdapter()]),
        )

    assert run("query.save", name="by-name", engine="postgres", sql=SQL).report["binds"] == ["name"]
    out = run(
        "query.run",
        name="by-name",
        dsn=postgres_fixture,
        user="debox_reader",
        binds={"name": "x' OR '1'='1"},
    )
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert out.result.metrics["rows"] == 0
    control = run(
        "query.run",
        name="by-name",
        dsn=postgres_fixture,
        user="debox_reader",
        binds={"name": "Jane Example"},
    )
    assert control.result.metrics["rows"] == 1
