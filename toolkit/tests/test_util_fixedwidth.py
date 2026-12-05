from __future__ import annotations

import csv
from decimal import Decimal

import pytest

from tool_harness import load_util, run_util

fw = load_util("fixedwidth")

LAYOUT = (
    "name,start,length,end,type,scale,format\n"
    "id,1,4,,int,,\nname,5,10,,text,,\namount,15,,22,decimal,2,\nbooked,23,8,,date,,\n"
)


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(fw, "DEFAULT_ENV", tmp_path / "none")


def line(i: str, name: str, amount: str, date: str) -> str:
    return f"{i:>4}{name:<10}{amount:>8}{date:<8}"


def write(tmp_path, lines, encoding="utf-8"):
    (tmp_path / "layout.csv").write_text(LAYOUT, encoding="utf-8")
    data = tmp_path / "in.dat"
    data.write_bytes(("\r\n".join(lines) + "\r\n").encode(encoding))
    return data


def read_rows(path):
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.reader(handle))


def args(tmp_path, data, out="out.csv", *extra):
    return [str(data), "--layout", str(tmp_path / "layout.csv"), "--out", str(tmp_path / out),
            *extra]  # fmt: skip


def test_converts_types_to_csv(tmp_path, capsys):
    data = write(tmp_path, [line("1", "An", "00012345", "20241231"),
                            line("0002", "Bình", "0000100-", "00000000")])  # fmt: skip
    code, result, _ = run_util(fw, args(tmp_path, data), {}, capsys)
    assert code == 0, result
    assert read_rows(tmp_path / "out.csv") == [
        ["id", "name", "amount", "booked"],
        ["1", "An", "123.45", "2024-12-31"],
        ["2", "Bình", "-1.00", ""],
    ]
    assert result["result"]["rows"] == 2 and not (tmp_path / "out.csv.rejects.txt").exists()


def test_rejects_keep_line_numbers(tmp_path, capsys):
    data = write(tmp_path, [line("1", "An", "00012345", "20241231"), "   2short",
                            line("3", "Chi", "00000001", "20241231") + "EXTRA",
                            line("4", "Dung", "00000abc", "20241231"),
                            line("5", "Em", "00000001", "20241331")])  # fmt: skip
    code, result, _ = run_util(fw, args(tmp_path, data), {}, capsys)
    assert code == 1 and result["error"]["code"] == "SOME_REJECTED"
    assert result["result"]["rows"] == 1 and result["result"]["rejected"] == 4
    rejects = (tmp_path / "out.csv.rejects.txt").read_text(encoding="utf-8").splitlines()
    assert [r.split("\t")[0] for r in rejects] == ["2", "3", "4", "5"]
    assert "amount" in rejects[2] and "booked" in rejects[3]


def test_pad_accepts_short_lines(tmp_path, capsys):
    data = write(tmp_path, [line("1", "An", "00000001", "20240101").rstrip()[:-8] + "20240101",
                            "   2Bo"])  # fmt: skip
    code, result, _ = run_util(fw, args(tmp_path, data, "out.csv", "--pad"), {}, capsys)
    assert code == 0, result
    assert read_rows(tmp_path / "out.csv")[2] == ["2", "Bo", "", ""]


def test_cp1258_and_skip(tmp_path, capsys):
    name = "Nẵng"  # cp1258 stores the tone as a combining mark
    data = write(tmp_path, ["HEADER", line("1", name, "00000100", "20240101")], "cp1258")
    code, result, _ = run_util(
        fw, args(tmp_path, data, "out.csv", "--encoding", "cp1258", "--skip", "1"), {}, capsys
    )
    assert code == 0, result
    assert read_rows(tmp_path / "out.csv")[1][1] == "Nẵng"


def test_parquet_output_is_typed(tmp_path, capsys):
    duckdb = pytest.importorskip("duckdb")
    data = write(tmp_path, [line("1", "An", "00012345", "20241231")])
    code, result, _ = run_util(fw, args(tmp_path, data, "out.parquet"), {}, capsys)
    assert code == 0, result
    con = duckdb.connect()
    path = str(tmp_path / "out.parquet")
    types = dict(con.execute(f"SELECT name, type FROM parquet_schema('{path}')").fetchall())
    assert types["id"] == "INT64" and types["booked"] == "INT32"
    assert con.execute(f"SELECT amount FROM '{path}'").fetchone()[0] == Decimal("123.45")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["in.dat", "layout.csv", "out.parquet"]


def test_overlapping_layout_is_refused(tmp_path, capsys):
    data = write(tmp_path, [line("1", "An", "1", "20240101")])
    (tmp_path / "layout.csv").write_text("name,start,length\na,1,5\nb,4,3\n", encoding="utf-8")
    code, result, _ = run_util(fw, args(tmp_path, data), {}, capsys)
    assert code == 2 and result["error"]["code"] == "BAD_LAYOUT"
    assert "overlaps" in result["error"]["message"]


@pytest.mark.parametrize(
    "layout",
    ["name,start,length\n,1,2\n", "name,start,length,type\na,1,2,money\n",
     "name,start,length\na,x,2\n", "name,start,length\na,1,2\na,3,2\n", "name,start\n"],
)  # fmt: skip
def test_bad_layouts(tmp_path, capsys, layout):
    data = write(tmp_path, ["1234"])
    (tmp_path / "layout.csv").write_text(layout, encoding="utf-8")
    code, result, _ = run_util(fw, args(tmp_path, data), {}, capsys)
    assert code == 2 and result["error"]["code"] == "BAD_LAYOUT"


def test_existing_output_needs_force(tmp_path, capsys):
    data = write(tmp_path, [line("1", "An", "00000001", "20240101")])
    (tmp_path / "out.csv").write_text("keep", encoding="utf-8")
    code, result, _ = run_util(fw, args(tmp_path, data), {}, capsys)
    assert code == 2 and result["error"]["code"] == "OUTPUT_EXISTS"
    assert (tmp_path / "out.csv").read_text(encoding="utf-8") == "keep"
    assert run_util(fw, args(tmp_path, data, "out.csv", "--force"), {}, capsys)[0] == 0


def test_missing_and_bad_settings(tmp_path, capsys):
    assert run_util(fw, [], {}, capsys)[1]["error"]["code"] == "MISSING_INPUT"
    data = write(tmp_path, ["x"])
    assert run_util(fw, args(tmp_path, data, "out.xlsx"), {}, capsys)[1]["error"]["code"] == \
        "BAD_SETTING"  # fmt: skip
    bad = args(tmp_path, data, "out.csv", "--encoding", "nope")
    assert run_util(fw, bad, {}, capsys)[1]["error"]["code"] == "BAD_SETTING"
