"""``db.dump`` against the Oracle fixture: owner dump → attach → counts; reader is partial."""

from __future__ import annotations

import oracledb
import pytest

import debox
from debox.contracts import Status

pytest.importorskip("duckdb")


def run(home, dsn, user, password, monkeypatch, operation, **params):
    monkeypatch.setenv("DEBOX_ORACLE_PASSWORD", password)
    base = {"platform": "oracle", "dsn": dsn, "user": user} if operation == "db.dump" else {}
    return debox.run(operation, {**base, **params}, settings={"home": str(home)})


def test_owner_dump_attaches_with_source_counts(oracle_fixture, tmp_path, monkeypatch):
    out = run(
        tmp_path,
        oracle_fixture,
        "debox_owner",
        "debox_owner_pw",
        monkeypatch,
        "db.dump",
        schema="debox_owner",
        with_ddl=True,
    )
    assert out.result.status is Status.SUCCESS, out.result.errors
    tables = {t["table"]: t["rows"] for t in out.report["tables"]}
    assert {"CUSTOMERS", "ACCOUNTS", "TRANSACTIONS"} <= set(tables)
    with oracledb.connect(
        user="debox_owner", password="debox_owner_pw", dsn=oracle_fixture
    ) as conn:
        for table, rows in tables.items():
            count = conn.cursor().execute(f'SELECT count(*) FROM "{table}"').fetchone()[0]
            assert rows == count, table
    assert (
        run(tmp_path, None, None, "", monkeypatch, "ws.create", workspace="d").result.status
        is Status.SUCCESS
    )
    attached = run(
        tmp_path,
        None,
        None,
        "",
        monkeypatch,
        "ws.attach",
        workspace="d",
        scope=out.report["scope"],
        as_schema="owner",
    )
    assert attached.result.status is Status.SUCCESS, attached.result.errors
    for table, rows in tables.items():
        got = run(
            tmp_path,
            None,
            None,
            "",
            monkeypatch,
            "ws.sql",
            workspace="d",
            sql=f"SELECT count(*) AS n FROM owner.{table.lower()}",
        )
        assert got.report["rows"] == [{"n": rows}], table


def test_reader_dump_is_partial_and_names_denied_tables(oracle_fixture, tmp_path, monkeypatch):
    out = run(
        tmp_path,
        oracle_fixture,
        "debox_reader",
        "debox_reader_pw",
        monkeypatch,
        "db.dump",
        schema="debox_owner",
        include=["CUSTOMERS", "ACCOUNTS", "TRANSACTIONS"],
    )
    assert out.result.status is Status.PARTIAL, out.result.errors
    assert "TRANSACTIONS" in out.report["failed"]
    assert "CUSTOMERS" not in out.report["failed"]
    assert any("TRANSACTIONS" in e.message for e in out.result.errors)
