"""Catalog collection against the disposable PostgreSQL fixture, through the Dispatcher."""

import debox
from debox.contracts import CatalogSnapshot


def collect(monkeypatch, tmp_path, dsn, user, password, **params):
    monkeypatch.setenv("DEBOX_POSTGRES_PASSWORD", password)
    out = tmp_path / "snapshot"
    result = debox.run(
        "db.catalog",
        {"platform": "postgres", "dsn": dsn, "user": user, "output": str(out), **params},
    )
    return result, out


def rows(out, name):
    return CatalogSnapshot.load(out).read_rows(out, name)


def by(items, *keys):
    return {tuple(i[k] for k in keys): i for i in items}


def test_owner_catalog(monkeypatch, tmp_path, postgres_fixture):
    result, out = collect(monkeypatch, tmp_path, postgres_fixture, "debox_owner", "debox_owner_pw")
    assert result.result.status.value == "success", result.result.errors
    snapshot = CatalogSnapshot.load(out)
    assert snapshot.verify(out) == []
    assert snapshot.scope["schemas"] == ["debox_owner"]
    assert {c.status for c in snapshot.coverage} == {"collected"}
    assert result.result.target.catalog == "debox"

    objects = by(rows(out, "objects"), "name", "object_type")
    for key in [
        ("customers", "table"),
        ("transactions", "table"),
        ("daily_balances", "table"),
        ("customer_balances", "view"),
        ("account_count", "function"),
        ("transaction_seq", "sequence"),
        ("transactions_bi", "trigger"),
        ("accounts_customer_ix", "index"),
    ]:
        assert key in objects, key
    assert ("daily_balances_p2024h1", "table") not in objects  # partitions are listed apart
    assert objects[("customers", "table")]["comment"] == "Synthetic customers for debox fixtures"

    columns = by(rows(out, "columns"), "table", "column")
    balance = columns[("accounts", "balance")]
    assert (balance["data_type"], balance["logical_type"]) == ("numeric(18,2)", "decimal")
    assert (balance["precision"], balance["scale"], balance["nullable"]) == (18, 2, False)
    assert balance["comment"] == "Current balance in the account currency"
    assert columns[("customers", "created_at")]["logical_type"] == "timestamp_tz"
    assert columns[("customers", "full_name")]["length"] == 200
    assert columns[("accounts", "opened_on")]["logical_type"] == "date"
    assert columns[("transactions", "booked_at")]["logical_type"] == "timestamp"
    assert columns[("customer_balances", "total_balance")]["logical_type"] == "decimal"

    constraints = by(rows(out, "constraints"), "table", "constraint_type")
    fk = constraints[("accounts", "foreign_key")]
    assert (fk["referenced_table"], fk["referenced_constraint"]) == (
        "customers",
        "customers_pkey",
    )
    assert "upper" in constraints[("accounts", "check")]["condition"]

    index_columns = by(rows(out, "index_columns"), "index", "position")
    assert index_columns[("accounts_customer_ix", 2)]["descending"] is True
    assert index_columns[("customers_name_ix", 1)]["column"] is None
    assert "upper" in index_columns[("customers_name_ix", 1)]["expression"]

    partitions = rows(out, "partitions")
    assert [p["partition"] for p in partitions] == [
        "daily_balances_p2024h1",
        "daily_balances_p2024h2",
    ]
    assert partitions[0]["key_columns"] == ["as_of"]
    assert partitions[0]["partitioning_type"] == "range"

    sources = by(rows(out, "source_code"), "name", "object_type")
    assert "sum" in sources[("customer_balances", "view")]["text"].lower()
    deps = {(d["name"], d["referenced_name"]) for d in rows(out, "dependencies")}
    assert ("customer_balances", "accounts") in deps


def test_minimal_account_still_sees_the_catalog(monkeypatch, tmp_path, postgres_fixture):
    result, out = collect(
        monkeypatch,
        tmp_path,
        postgres_fixture,
        "debox_minimal",
        "debox_minimal_pw",
        schemas=["debox_owner"],
    )
    assert result.result.status.value == "success", result.result.errors
    assert {r["table"] for r in rows(out, "columns")} >= {"customers", "transactions"}
