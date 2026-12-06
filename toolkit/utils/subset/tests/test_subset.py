from __future__ import annotations

import csv
import sqlite3

import pytest

from tool_harness import load_util, run_util

sb = load_util("subset")
SCHEMA = """
CREATE TABLE regions (id INTEGER PRIMARY KEY, name TEXT);
CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT,
                        region_id INTEGER REFERENCES regions(id));
CREATE TABLE products (sku TEXT, variant INTEGER, name TEXT, PRIMARY KEY (sku, variant));
CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER REFERENCES customers(id),
                     placed TEXT);
CREATE TABLE lines (order_id INTEGER REFERENCES orders(id), sku TEXT, variant INTEGER,
                    qty INTEGER, FOREIGN KEY (sku, variant) REFERENCES products(sku, variant));
CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);
"""


def fill(con):
    con.executescript(SCHEMA)
    con.executemany("INSERT INTO regions VALUES (?, ?)", [(1, "Bắc"), (2, "Nam"), (3, "Trung")])
    con.executemany("INSERT INTO customers VALUES (?, ?, ?)",
                    [(i, f"c{i}", 1 + i % 2) for i in range(1, 21)])  # fmt: skip
    con.executemany("INSERT INTO products VALUES (?, ?, ?)",
                    [(f"P{i}", v, f"p{i}{v}") for i in range(1, 6) for v in (1, 2)])  # fmt: skip
    con.executemany(
        "INSERT INTO orders VALUES (?, ?, ?)",
        [(i, 1 + i % 20, f"2026-11-{1 + i % 28:02d}") for i in range(1, 101)],
    )
    con.executemany("INSERT INTO lines VALUES (?, ?, ?, ?)",
                    [(1 + i % 100, f"P{1 + i % 5}", 1 + i % 2, i) for i in range(300)])  # fmt: skip
    con.execute("INSERT INTO notes VALUES (1, 'unrelated')")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(sb, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "src.db"
    with sqlite3.connect(path) as con:
        fill(con)
    return path


def env(source, **extra):
    return {"SUBSET_SOURCE": f"sqlite:///{source.as_posix()}", **extra}


def test_parents_follow_and_order_is_parent_first(source, capsys):
    code, data, _ = run_util(sb, ["--start", "lines", "--where", "order_id <= 2", "--dry-run"],
                             env(source), capsys)  # fmt: skip
    assert code == 0, data["error"]
    result = data["result"]
    assert result["rows"]["lines"] == 6 and result["rows"]["orders"] == 2
    assert set(result["order"]) == {"lines", "orders", "customers", "regions", "products"}
    order = result["order"]
    assert order.index("regions") < order.index("customers") < order.index("orders") < \
        order.index("lines") and order.index("products") < order.index("lines")  # fmt: skip
    assert "notes" not in result["rows"]


def test_children_and_child_limit(source, capsys):
    code, data, _ = run_util(sb, ["--start", "customers", "--where", "id = 3", "--children", "2",
                                  "--dry-run"], env(source), capsys)  # fmt: skip
    rows = data["result"]["rows"]
    assert rows["customers"] == 1 and rows["orders"] == 5 and rows["lines"] == 15
    assert rows["products"] >= 1 and rows["regions"] == 1
    code, data, _ = run_util(
        sb,
        [
            "--start",
            "customers",
            "--where",
            "id = 3",
            "--children",
            "1",
            "--child-limit",
            "2",
            "--dry-run",
        ],
        env(source),
        capsys,
    )
    assert data["result"]["rows"]["orders"] == 2 and "lines" not in data["result"]["rows"]


def test_into_a_target_database_consistently(source, tmp_path, capsys):
    target = tmp_path / "dst.db"
    with sqlite3.connect(target) as con:
        con.executescript(SCHEMA)
    argv = ["--start", "orders", "--limit", "7", "--children", "1"]
    code, data, _ = run_util(sb, argv, env(source, SUBSET_TARGET=f"sqlite:///{target.as_posix()}"),
                             capsys)  # fmt: skip
    assert code == 0, data["error"]
    with sqlite3.connect(target) as con:
        con.execute("PRAGMA foreign_keys = ON")
        assert con.execute("PRAGMA foreign_key_check").fetchall() == []
        assert con.execute("SELECT count(*) FROM orders").fetchone() == (7,)
    code, data, _ = run_util(
        sb,
        [*argv, "--truncate"],
        env(source, SUBSET_TARGET=f"sqlite:///{target.as_posix()}"),
        capsys,
    )
    with sqlite3.connect(target) as con:
        assert con.execute("SELECT count(*) FROM orders").fetchone() == (7,)


def test_csv_folder_in_load_order(source, tmp_path, capsys):
    out = tmp_path / "slice"
    code, data, _ = run_util(sb, ["--start", "orders", "--limit", "3", "--out", str(out)],
                             env(source), capsys)  # fmt: skip
    assert code == 0 and data["result"]["files"] == ["01_regions.csv", "02_customers.csv",
                                                     "03_orders.csv"]  # fmt: skip
    rows = list(csv.reader((out / "03_orders.csv").read_text(encoding="utf-8-sig").splitlines()))
    assert rows[0] == ["id", "customer_id", "placed"] and len(rows) == 4
    code, data, _ = run_util(sb, ["--start", "orders", "--out", str(out)], env(source), capsys)
    assert code == 2 and "not empty" in data["error"]["message"]


def test_failed_target_keeps_nothing(source, tmp_path, capsys):
    target = tmp_path / "dst.db"
    with sqlite3.connect(target) as con:
        con.executescript(SCHEMA.replace("placed TEXT", "placed TEXT, extra TEXT NOT NULL"))
    code, data, _ = run_util(
        sb,
        ["--start", "orders", "--limit", "2"],
        env(source, SUBSET_TARGET=f"sqlite:///{target.as_posix()}"),
        capsys,
    )
    assert code == 1 and data["error"]["code"] == "LOAD_FAILED"
    with sqlite3.connect(target) as con:
        assert con.execute("SELECT count(*) FROM customers").fetchone() == (0,)


def test_max_rows_guard(source, capsys):
    code, data, _ = run_util(sb, ["--start", "regions", "--children", "3", "--dry-run"],
                             env(source, SUBSET_MAX_ROWS="50"), capsys)  # fmt: skip
    assert code == 1 and data["error"]["code"] == "TOO_MANY_ROWS"


def test_load_order_survives_a_cycle():
    keys = [
        sb.ForeignKey("a", ("b_id",), "b", ("id",)),
        sb.ForeignKey("b", ("a_id",), "a", ("id",)),
        sb.ForeignKey("c", ("a_id",), "a", ("id",)),
    ]
    assert sorted(sb.load_order(["c", "a", "b"], keys)) == ["a", "b", "c"]


@pytest.mark.parametrize(("argv", "error"), [
    ([], "BAD_INPUT"), (["--start", "nosuch", "--dry-run"], "BAD_INPUT"),
    (["--start", "orders"], "MISSING_SETTING"),
])  # fmt: skip
def test_bad_input(source, argv, error, capsys):
    code, data, _ = run_util(sb, argv, env(source), capsys)
    assert code == 2 and data["error"]["code"] == error


def test_source_is_read_only(source, capsys):
    run_util(sb, ["--start", "orders", "--limit", "3", "--dry-run"], env(source), capsys)
    with sqlite3.connect(source) as con:
        assert con.execute("SELECT count(*) FROM orders").fetchone() == (100,)
