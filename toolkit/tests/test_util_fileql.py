from __future__ import annotations

import json

import pytest

from tool_harness import load_util, run_util

fq = load_util("fileql")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(fq, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def folder(tmp_path):
    data = tmp_path / "exports"
    data.mkdir()
    (data / "orders.csv").write_text("id,cust,total\n1,a,10\n2,b,5\n3,a,7\n", encoding="utf-8")
    (data / "2024 Customers-v2.json").write_text(
        json.dumps([{"cust": "a", "name": "An"}, {"cust": "b", "name": "Bình"}]), encoding="utf-8"
    )
    (data / "notes.md").write_text("not data", encoding="utf-8")
    return data


SQL = (
    "SELECT c.name, sum(o.total) AS total FROM orders o "
    "JOIN t2024_customers_v2 c USING (cust) GROUP BY 1 ORDER BY 1"
)


def test_views_and_a_join(folder, capsys):
    code, data, err = run_util(fq, [SQL, "--dir", str(folder)], {}, capsys)
    assert code == 0, err
    views = {v["view"]: v["file"] for v in data["result"]["views"]}
    assert views == {"orders": "orders.csv", "t2024_customers_v2": "2024 Customers-v2.json"}
    assert data["result"]["sample"] == [{"name": "An", "total": 17}, {"name": "Bình", "total": 5}]


def test_rows_limit_counts_all(folder, capsys):
    code, data, _ = run_util(
        fq, ["SELECT * FROM orders", "--dir", str(folder), "--rows", "1"], {}, capsys
    )
    assert code == 0 and data["result"]["rows"] == 3 and len(data["result"]["sample"]) == 1


@pytest.mark.parametrize("suffix", [".csv", ".parquet", ".json", ".xlsx"])
def test_out_files(folder, tmp_path, suffix, capsys):
    out = tmp_path / f"result{suffix}"
    code, data, err = run_util(fq, [SQL, "--dir", str(folder), "--out", str(out)], {}, capsys)
    assert code == 0, err
    assert out.is_file() and data["result"]["rows"] == 2
    code, _, _ = run_util(fq, [SQL, "--dir", str(folder), "--out", str(out)], {}, capsys)
    assert code == 2


def test_bad_sql_exits_2_with_duckdb_message(folder, capsys):
    code, data, _ = run_util(fq, ["SELECT nope FROM orders", "--dir", str(folder)], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_SQL" and "nope" in data["error"]["message"]


def test_empty_folder_exits_2(tmp_path, capsys):
    code, data, _ = run_util(fq, ["SELECT 1", "--dir", str(tmp_path)], {}, capsys)
    assert code == 2 and data["error"]["code"] == "NO_FILES"


def test_list_only(folder, capsys):
    code, data, _ = run_util(fq, ["--list", "--dir", str(folder)], {}, capsys)
    assert code == 0 and len(data["result"]["views"]) == 2


def test_view_names_never_clash():
    taken: set[str] = set()
    names = [fq.view_name(fq.Path(n), taken) for n in ("a b.csv", "a-b.parquet", "A_B.json")]
    assert names == ["a_b", "a_b_2", "a_b_3"]
