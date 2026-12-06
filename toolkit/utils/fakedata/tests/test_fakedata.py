from __future__ import annotations

import csv
import datetime as dt
import json
import re

import pytest

from tool_harness import load_util, run_util

fd = load_util("fakedata")
PEOPLE = ["--col", "ten=name", "--col", "gt=gender", "--col", "sinh=birthdate:20-30",
          "--col", "cccd=cccd", "--col", "email=email", "--col", "phone=phone"]  # fmt: skip


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(fd, "DEFAULT_ENV", tmp_path / "none")


def rows_of(argv, capsys, env=None):
    code, data, _ = run_util(fd, argv, env or {}, capsys)
    assert code == 0, data["error"]
    return data["result"]["rows"]


def test_people_are_consistent_within_a_row(capsys):
    rows = rows_of([*PEOPLE, "--rows", "200", "--seed", "3"], capsys)
    today = dt.date.today()
    for row in rows:
        birth = dt.date.fromisoformat(row["sinh"])
        assert 20 <= (today - birth).days // 365.25 <= 31
        code = int(row["cccd"][3])
        assert len(row["cccd"]) == 12 and code % 2 == (0 if row["gt"] == "Nam" else 1)
        assert code // 2 == birth.year // 100 - 19 and row["cccd"][4:6] == f"{birth.year % 100:02d}"
        first = fd.strip_accents(row["ten"].split()[-1]).lower()
        assert row["email"].startswith(first + ".") and row["email"].split("@")[1].startswith(
            "example."
        )
        assert re.fullmatch(r"0[35789]\d{8}", row["phone"])


def test_mst_check_digit_is_valid(capsys):
    for row in rows_of(["--col", "m=mst", "--rows", "300"], capsys):
        assert len(row["m"]) == 10 and fd.mst_check(row["m"][:9]) == int(row["m"][9])


def test_seed_repeats_and_ranges_hold(capsys):
    argv = [
        "--col",
        "id=id:100",
        "--col",
        "n=int:5-9",
        "--col",
        "a=amount:10000-20000",
        "--col",
        "f=float:1-2:3",
        "--col",
        "d=date:2025-01-01..2025-01-31",
        "--col",
        "c=choice:x|y",
        "--col",
        "b=bool:1",
        "--rows",
        "50",
        "--seed",
        "11",
    ]
    first, second = rows_of(argv, capsys), rows_of(argv, capsys)
    assert first == second
    assert [r["id"] for r in first[:3]] == [100, 101, 102]
    for row in first:
        assert 5 <= row["n"] <= 9 and row["a"] % 1000 == 0 and 10000 <= row["a"] <= 20000
        assert 1 <= row["f"] <= 2 and len(str(row["f"]).split(".")[1]) <= 3
        assert "2025-01-01" <= row["d"] <= "2025-01-31" and row["c"] in "xy" and row["b"] is True


def test_null_share(capsys):
    rows = rows_of(["--col", "x=int:1-2?1", "--col", "y=int:1-2?0", "--rows", "20"], capsys)
    assert all(r["x"] is None and r["y"] is not None for r in rows)


def test_english_locale(capsys):
    rows = rows_of(["--col", "n=name", "--col", "p=phone", "--locale", "en", "--rows", "5"],
                   capsys)  # fmt: skip
    assert all(r["p"].startswith("+1-555-") and len(r["n"].split()) == 2 for r in rows)


def test_schema_file_and_csv_with_bom(tmp_path, capsys):
    schema = tmp_path / "s.yaml"
    schema.write_text("columns:\n  - {name: id, type: id}\n  - {name: ten, type: name}\n"
                      "  - {name: st, type: choice, args: [new, paid], nulls: 0.5}\n"
                      "  - 'ghi_chu=text:3'\n", encoding="utf-8")  # fmt: skip
    out = tmp_path / "out.csv"
    code, data, _ = run_util(fd, ["--schema", str(schema), "--rows", "7", "-o", str(out)], {},
                             capsys)  # fmt: skip
    assert code == 0 and data["result"]["rows"] == 7
    raw = out.read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")
    rows = list(csv.DictReader(raw.decode("utf-8-sig").splitlines()))
    assert len(rows) == 7 and list(rows[0]) == ["id", "ten", "st", "ghi_chu"]
    code, data, _ = run_util(fd, ["--schema", str(schema), "-o", str(out)], {}, capsys)
    assert code == 2 and data["error"]["code"] == "EXISTS"


@pytest.mark.parametrize("fmt", ["jsonl", "json", "sql"])
def test_file_formats(tmp_path, fmt, capsys):
    out = tmp_path / f"o.{fmt}"
    argv = ["--col", "id=id", "--col", "t=const:it's", "--col", "z=int:1-1?1", "--rows", "3",
            "-o", str(out)]  # fmt: skip
    assert run_util(fd, argv, {}, capsys)[0] == 0
    text = out.read_text(encoding="utf-8")
    if fmt == "jsonl":
        assert [json.loads(line)["id"] for line in text.splitlines()] == [1, 2, 3]
    elif fmt == "json":
        assert json.loads(text)[2] == {"id": 3, "t": "it's", "z": None}
    else:
        assert (
            text.splitlines()[0]
            == 'INSERT INTO fake_rows ("id", "t", "z") VALUES (1, \'it\'\'s\', NULL);'
        )


def test_types_listed(capsys):
    code, data, _ = run_util(fd, ["--types"], {}, capsys)
    assert "cccd" in data["result"]["types"] and "mst" in data["result"]["types"]


@pytest.mark.parametrize("argv", [
    [], ["--col", "x"], ["--col", "x=nosuch"], ["--col", "x=int:9-1"], ["--col", "x=int?2"],
    ["--col", "x=date:2025-13-01..2025-01-01"], ["--col", "x=choice"],
    ["--col", "x=id", "--col", "x=id"], ["--col", "x=id", "--rows", "-1"],
    ["--col", "x=id", "--seed", "abc"], ["--col", "x=id", "--format", "sql", "--table", "a;b"],
])  # fmt: skip
def test_bad_input(argv, capsys):
    code, data, _ = run_util(fd, argv, {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"
