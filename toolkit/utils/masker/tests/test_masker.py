from __future__ import annotations

import csv
import datetime as dt
import json
import sqlite3

import pytest

from tool_harness import load_util, run_util

mk = load_util("masker")
KEY = "k-" + "mask42"
PEOPLE = [
    (1, "Nguyễn Văn An", "an@corp.vn", "0901234567", "079090001234", "1990-05-01", 25000000,
     "0011223344"),
    (2, "Trần Thị Bình", "binh@corp.vn", "0912345678", "001190005678", "1985-12-31", 31000000,
     "9988776655"),
    (3, "Lê Văn Chí", None, "0901234567", "048095009999", "2000-02-29", None, "1234"),
]  # fmt: skip


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(mk, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "src.db"
    with sqlite3.connect(path) as con:
        con.execute("CREATE TABLE customers (id INTEGER, ho_ten TEXT, email TEXT, phone TEXT, "
                    "cccd TEXT, ngay_sinh TEXT, luong INTEGER, so_tai_khoan TEXT)")  # fmt: skip
        con.executemany("INSERT INTO customers VALUES (?,?,?,?,?,?,?,?)", PEOPLE)
    return path


def env(source, **extra):
    return {"MASKER_SOURCE": f"sqlite:///{source.as_posix()}", "MASKER_KEY": KEY, **extra}


def test_auto_plan_and_dry_run_sample(source, capsys):
    code, data, err = run_util(mk, ["--table", "customers", "--auto", "--dry-run"], env(source),
                               capsys)  # fmt: skip
    assert code == 0, data["error"]
    assert data["result"]["rules"] == {
        "id": "keep", "ho_ten": "fake:name", "email": "email", "phone": "fake:phone",
        "cccd": "fake:cccd", "ngay_sinh": "shift:180", "luong": "number:15",
        "so_tai_khoan": "partial:4"}  # fmt: skip
    sample = data["result"]["sample"]
    assert len(sample) == 3 and data["result"]["copied"] == 0
    text = json.dumps(data) + err
    for person in PEOPLE:
        for value in person[1:6]:
            assert value is None or str(value) not in text


def test_masking_is_consistent_and_keeps_shape(source, tmp_path, capsys):
    out = tmp_path / "m.csv"
    code, data, _ = run_util(mk, ["--table", "customers", "--auto", "-o", str(out)], env(source),
                             capsys)  # fmt: skip
    assert code == 0 and data["result"]["copied"] == 3
    rows = list(csv.DictReader(out.read_text(encoding="utf-8-sig").splitlines()))
    assert [r["id"] for r in rows] == ["1", "2", "3"]
    assert rows[0]["phone"] == rows[2]["phone"] != "0901234567"  # same input, same mask
    assert rows[0]["so_tai_khoan"] == "******3344" and rows[2]["so_tai_khoan"] == "1234"
    assert rows[2]["email"] == "" and rows[0]["email"].endswith("@example.com")
    assert len(rows[0]["cccd"]) == 12 and rows[0]["cccd"] != "079090001234"
    moved = dt.date.fromisoformat(rows[0]["ngay_sinh"])
    assert moved != dt.date(1990, 5, 1) and abs((moved - dt.date(1990, 5, 1)).days) <= 180
    assert 25000000 * 0.85 <= int(rows[0]["luong"]) <= 25000000 * 1.15
    again = tmp_path / "again.csv"
    run_util(mk, ["--table", "customers", "--auto", "-o", str(again)], env(source), capsys)
    assert again.read_text(encoding="utf-8-sig") == out.read_text(encoding="utf-8-sig")


def test_into_a_target_table(source, tmp_path, capsys):
    target = tmp_path / "test.db"
    sqlite3.connect(target).close()
    argv = ["--table", "customers", "--rule", "email=hash:8", "--rule", "ho_ten=redact",
            "--target-table", "masked", "--create", "--where", "id < 3"]  # fmt: skip
    extra = {"MASKER_TARGET": f"sqlite:///{target.as_posix()}"}
    code, data, _ = run_util(mk, argv, env(source, **extra), capsys)
    assert code == 0 and data["result"]["copied"] == 2
    with sqlite3.connect(target) as con:
        got = con.execute("SELECT ho_ten, email, phone FROM masked ORDER BY id").fetchall()
    assert got[0][0] == "***" and len(got[0][1]) == 8 and got[0][2] == "0901234567"
    code, data, _ = run_util(mk, [*argv, "--truncate"], env(source, **extra), capsys)
    with sqlite3.connect(target) as con:
        assert con.execute("SELECT count(*) FROM masked").fetchone() == (2,)


def test_source_is_never_changed(source, tmp_path, capsys):
    run_util(mk, ["--table", "customers", "--auto", "-o", str(tmp_path / "x.jsonl")], env(source),
             capsys)  # fmt: skip
    with sqlite3.connect(source) as con:
        assert con.execute("SELECT * FROM customers ORDER BY id").fetchall() == PEOPLE


def test_different_keys_give_different_tokens():
    rule = mk.parse_rule("hash")
    assert mk.Masker(b"a").apply(rule, "x") != mk.Masker(b"b").apply(rule, "x")


def test_missing_key_warns(source, tmp_path, capsys):
    code, data, _ = run_util(
        mk,
        ["--table", "customers", "--dry-run"],
        {"MASKER_SOURCE": f"sqlite:///{source.as_posix()}"},
        capsys,
    )
    assert code == 0 and any("MASKER_KEY is empty" in w for w in data["warnings"])


@pytest.mark.parametrize(("argv", "error"), [
    (["--table", "customers", "--rule", "email=scramble", "--dry-run"], "BAD_RULE"),
    (["--table", "customers", "--rule", "nosuch=null", "--dry-run"], "BAD_RULE"),
    (["--table", "customers", "--rule", "phone=fake:pet", "--dry-run"], "BAD_RULE"),
    (["--table", "customers"], "MISSING_SETTING"),
    (["--table", "bad;name", "--dry-run"], "BAD_INPUT"),
    ([], "BAD_INPUT"),
])  # fmt: skip
def test_bad_input(source, argv, error, capsys):
    code, data, _ = run_util(mk, argv, env(source), capsys)
    assert code == 2 and data["error"]["code"] == error


def test_existing_file_needs_force(source, tmp_path, capsys):
    out = tmp_path / "m.csv"
    out.write_text("old", encoding="utf-8")
    code, data, _ = run_util(mk, ["--table", "customers", "-o", str(out)], env(source), capsys)
    assert code == 2 and "--force" in data["error"]["hint"]


def test_key_and_password_never_printed(source, capsys, monkeypatch):
    secret = "pw-" + "mask7"

    def refuse(target, timeout, write=False):
        raise RuntimeError(f"Login failed for user svc {target.password}")

    monkeypatch.setattr(mk, "connect", refuse)
    code, data, err = run_util(mk, ["--table", "t", "--dry-run"], {
        "MASKER_SOURCE": "mssql://svc@db.example.invalid:1433/crm",
        "MASKER_SOURCE_PASSWORD": secret, "MASKER_KEY": KEY}, capsys)  # fmt: skip
    assert code == 3 and secret not in str(data) + err and KEY not in str(data) + err
