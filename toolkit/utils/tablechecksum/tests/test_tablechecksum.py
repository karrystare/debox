from __future__ import annotations

import sqlite3
import uuid
from datetime import UTC, date, datetime, timedelta, timezone
from decimal import Decimal

import pytest

from tool_harness import load_util, run_util

tc = load_util("tablechecksum")

ROWS = [(1, "An", 10.5, "2026-01-01"), (2, "Binh", 20.0, None), (3, "Cuong", 30.25, "x")]


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(tc, "DEFAULT_ENV", tmp_path / "none")


def make_db(path, rows, table="orders", extra=""):
    con = sqlite3.connect(path)
    con.execute(f"create table {table} (id integer, name text, amount real, note text{extra})")
    con.executemany(f"insert into {table} (id, name, amount, note) values (?, ?, ?, ?)", rows)
    con.commit()
    con.close()


def env_for(tmp_path, tables="orders:id", **more):
    return {
        "TABLECHECKSUM_SOURCE": f"sqlite:///{tmp_path / 'src.db'}",
        "TABLECHECKSUM_TARGET": f"sqlite:///{tmp_path / 'dst.db'}",
        "TABLECHECKSUM_TABLES": tables,
        **more,
    }


def test_equal_tables_match(tmp_path, capsys):
    make_db(tmp_path / "src.db", ROWS)
    make_db(tmp_path / "dst.db", list(reversed(ROWS)))
    code, data, _ = run_util(tc, [], env_for(tmp_path), capsys=capsys)
    assert code == 0
    (table,) = data["result"]["tables"]
    assert table["match"] is True and table["source_rows"] == table["target_rows"] == 3
    assert table["columns"] == ["amount", "id", "name", "note"]


def test_changed_missing_and_extra_rows_are_named(tmp_path, capsys):
    make_db(tmp_path / "src.db", ROWS)
    make_db(tmp_path / "dst.db", [ROWS[0], (2, "Binh", 20.5, None), (4, "Dung", 1.0, None)])
    code, data, _ = run_util(tc, [], env_for(tmp_path), capsys=capsys)
    assert code == 1 and data["error"]["code"] == "MISMATCH"
    table = data["result"]["tables"][0]
    assert table["match"] is False
    assert table["changed"] == ["id=2"]
    assert table["missing_in_target"] == ["id=3"] and table["extra_in_target"] == ["id=4"]


def test_target_name_mapping_ignore_and_column_warning(tmp_path, capsys):
    make_db(tmp_path / "src.db", ROWS)
    make_db(tmp_path / "dst.db", ROWS, table="orders_v2", extra=", loaded text")
    env = env_for(tmp_path, "orders=orders_v2:id", TABLECHECKSUM_IGNORE="note")
    code, data, _ = run_util(tc, [], env, capsys=capsys)
    assert code == 0
    assert data["result"]["tables"][0]["columns"] == ["amount", "id", "name"]
    assert any("loaded" in w for w in data["warnings"])


def test_no_key_still_detects(tmp_path, capsys):
    make_db(tmp_path / "src.db", ROWS)
    make_db(tmp_path / "dst.db", ROWS[:2])
    code, data, _ = run_util(tc, [], env_for(tmp_path, "orders"), capsys=capsys)
    assert code == 1 and data["result"]["tables"][0]["target_rows"] == 2


@pytest.mark.parametrize(
    ("a", "b"),
    [
        (Decimal("1.50"), 1.5),
        (Decimal("10"), 10),
        (10.0, 10),
        (True, 1),
        (datetime(2026, 1, 2), date(2026, 1, 2)),
        (datetime(2026, 1, 2, 3, 4, 5, 600000), datetime(2026, 1, 2, 3, 4, 5, 600000)),
        (datetime(2026, 1, 2, 10, tzinfo=timezone(timedelta(hours=7))), datetime(2026, 1, 2, 3)),
        (b"\x01\xff", bytearray(b"\x01\xff")),
        (uuid.UUID(int=5), str(uuid.UUID(int=5))),
        (Decimal("-0.0"), 0),
    ],
)
def test_canonical_values_agree_across_engines(a, b):
    options = tc.Options()
    assert tc.canonical(a, options) == tc.canonical(b, options)


def test_canonical_options():
    assert tc.canonical("ab  ", tc.Options(trim=True)) == tc.canonical("ab", tc.Options())
    assert tc.canonical("", tc.Options(empty_is_null=True)) == tc.canonical(None, tc.Options())
    assert tc.canonical("", tc.Options()) != tc.canonical(None, tc.Options())
    assert tc.canonical(datetime(2026, 1, 2, 0, 0, 1), tc.Options()) != tc.canonical(
        date(2026, 1, 2), tc.Options()
    )
    assert tc.canonical(datetime(2026, 1, 1, tzinfo=UTC), tc.Options()) == "2026-01-01"


def test_password_never_printed(tmp_path, capsys):
    env = {
        "TABLECHECKSUM_SOURCE": "postgresql://kit@127.0.0.1:1/db",
        "TABLECHECKSUM_SOURCE_PASSWORD": "S3cret-pw!",
        "TABLECHECKSUM_TARGET": "postgresql://kit:Other-pw9@127.0.0.1:1/db",
        "TABLECHECKSUM_TABLES": "orders:id",
        "TABLECHECKSUM_TIMEOUT": "2",
    }
    code, data, err = run_util(tc, [], env, capsys=capsys)
    assert code in (1, 3)
    text = repr(data) + err
    assert "S3cret-pw!" not in text and "Other-pw9" not in text


@pytest.mark.parametrize(
    ("env", "error"),
    [
        ({}, "MISSING_SETTING"),
        (
            {
                "TABLECHECKSUM_SOURCE": "db2://h/x",
                "TABLECHECKSUM_TARGET": "sqlite:///x",
                "TABLECHECKSUM_TABLES": "t",
            },
            "BAD_URL",
        ),
        (
            {
                "TABLECHECKSUM_SOURCE": "sqlite:///x",
                "TABLECHECKSUM_TARGET": "sqlite:///x",
                "TABLECHECKSUM_TABLES": "t;drop",
            },
            "BAD_TABLE",
        ),
    ],
)
def test_setting_errors(env, error, capsys):
    code, data, _ = run_util(tc, [], env, capsys=capsys)
    assert code == 2 and data["error"]["code"] == error


def test_missing_table_and_key(tmp_path, capsys):
    make_db(tmp_path / "src.db", ROWS)
    make_db(tmp_path / "dst.db", ROWS)
    code, data, _ = run_util(tc, [], env_for(tmp_path, "nope:id"), capsys=capsys)
    assert code == 2 and data["error"]["code"] == "NO_TABLE"
    code, data, _ = run_util(tc, [], env_for(tmp_path, "orders:nope"), capsys=capsys)
    assert code == 2 and data["error"]["code"] == "NO_KEY"


def test_sqlite_file_must_exist(tmp_path, capsys):
    code, data, _ = run_util(tc, [], env_for(tmp_path), capsys=capsys)
    assert code == 2 and data["error"]["code"] == "FILE_NOT_FOUND"
