from __future__ import annotations

import csv

import pytest

from tool_harness import load_util, run_util

dd = load_util("diffdata")
duckdb = pytest.importorskip("duckdb")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(dd, "DEFAULT_ENV", tmp_path / "none")


def write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


@pytest.fixture
def pair(tmp_path):
    left = write(
        tmp_path, "old.csv", "id,name,amount,loaded\n1,An,10.0,a\n2,Binh,20\n3,Cuong,30,c\n"
    )
    right = write(
        tmp_path, "new.csv", "id,name,amount,loaded\n1,An,10.5,x\n3,Cuong,30,y\n4,Dung,40,z\n"
    )
    return left, right


def test_added_removed_changed(pair, capsys):
    code, data, _ = run_util(dd, [*pair, "--key", "id"], capsys=capsys)
    assert code == 1 and data["error"]["code"] == "DIFFERENT"
    r = data["result"]
    assert r["counts"] == {"left": 3, "right": 3, "added": 1, "removed": 1, "changed": 2, "same": 0}
    assert r["changed_columns"] == {"name": 0, "amount": 1, "loaded": 2}
    first = r["changed"][0]
    assert first["key"] == {"id": "1"}
    assert first["columns"] == {"amount": ["10.0", "10.5"], "loaded": ["a", "x"]}


def test_ignore_and_numeric(pair, capsys):
    code, data, _ = run_util(dd, [*pair, "--key", "id", "--ignore", "loaded"], capsys=capsys)
    assert data["result"]["counts"]["changed"] == 1
    env = {"DIFFDATA_NUMERIC": "1"}
    left = pair[0].replace("old", "old")
    code, data, _ = run_util(dd, [left, left, "--key", "id"], env, capsys=capsys)
    assert code == 0 and data["result"]["counts"]["same"] == 3


def test_numeric_treats_10_0_as_10(tmp_path, capsys):
    a = write(tmp_path, "a.csv", "k,v\n1,10.0\n2,007\n")
    b = write(tmp_path, "b.csv", "k,v\n1,10\n2,7\n")
    code, _, _ = run_util(dd, [a, b, "--key", "k"], capsys=capsys)
    assert code == 1
    code, _, _ = run_util(dd, [a, b, "--key", "k", "--numeric"], capsys=capsys)
    assert code == 0


def test_composite_key_parquet_vs_csv(tmp_path, capsys):
    a = tmp_path / "a.parquet"
    duckdb.sql("select * from (values (1, 1, 'x'), (1, 2, 'y')) t(o, l, v)").write_parquet(str(a))
    b = write(tmp_path, "b.csv", "o,l,v\n1,1,x\n1,2,z\n")
    code, data, _ = run_util(dd, [str(a), b, "--key", "o,l"], capsys=capsys)
    assert code == 1 and data["result"]["changed"][0]["key"] == {"o": "1", "l": "2"}


def test_columns_on_one_side_warn(tmp_path, capsys):
    a = write(tmp_path, "a.csv", "k,v,old\n1,x,o\n")
    b = write(tmp_path, "b.csv", "k,v,new\n1,x,n\n")
    code, data, _ = run_util(dd, [a, b, "--key", "k"], capsys=capsys)
    assert code == 0
    assert data["result"]["only_left"] == ["old"] and data["result"]["only_right"] == ["new"]
    assert any("only in" in w for w in data["warnings"])


def test_out_writes_three_files(pair, tmp_path, capsys):
    out = tmp_path / "diff"
    out.mkdir()
    code, data, _ = run_util(dd, [*pair, "--key", "id", "--out", str(out)], capsys=capsys)
    assert code == 1
    with (out / "changed.csv").open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert {(r["id"], r["column"], r["left"], r["right"]) for r in rows} >= {
        ("1", "amount", "10.0", "10.5")
    }
    assert (out / "added.csv").read_text("utf-8").splitlines()[1].startswith("4,Dung")
    assert (out / "removed.csv").read_text("utf-8").splitlines()[1].startswith("2,Binh")
    code, data, _ = run_util(dd, [*pair, "--key", "id", "--out", str(out)], capsys=capsys)
    assert code == 2 and data["error"]["code"] == "EXISTS"


@pytest.mark.parametrize(
    ("extra", "error"),
    [([], "MISSING_KEY"), (["--key", "nope"], "NO_KEY")],
)
def test_key_errors(pair, extra, error, capsys):
    code, data, _ = run_util(dd, [*pair, *extra], capsys=capsys)
    assert code == 2 and data["error"]["code"] == error


def test_duplicate_keys_refused(tmp_path, capsys):
    a = write(tmp_path, "a.csv", "k,v\n1,x\n1,y\n")
    code, data, _ = run_util(dd, [a, a, "--key", "k"], capsys=capsys)
    assert code == 2 and data["error"]["code"] == "DUPLICATE_KEYS"
    assert "2 rows" in data["error"]["message"] or "1 key" in data["error"]["message"]


def test_missing_inputs(tmp_path, capsys):
    code, data, _ = run_util(dd, [], capsys=capsys)
    assert code == 2 and data["error"]["code"] == "MISSING_INPUT"
    code, data, _ = run_util(dd, ["nope.csv", "nope2.csv", "--key", "k"], capsys=capsys)
    assert code == 2 and data["error"]["code"] == "FILE_NOT_FOUND"
