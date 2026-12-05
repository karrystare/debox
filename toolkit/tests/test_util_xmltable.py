from __future__ import annotations

import csv
import json

import pytest

from tool_harness import load_util, run_util

xt = load_util("xmltable")

STMT = """<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.02">
  <Stmt>
    <Ntry ref="1"><Amt Ccy="VND">150000</Amt><Party role="payer"><Nm>Nguyễn An</Nm></Party>
      <Party role="payee"><Nm>Shop</Nm></Party></Ntry>
    <Ntry ref="2"><Amt Ccy="USD">12.5</Amt><Party role="payer"><Nm>Bình</Nm></Party></Ntry>
  </Stmt>
</Document>
"""


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(xt, "DEFAULT_ENV", tmp_path / "none")


def write(tmp_path, text=STMT):
    path = tmp_path / "stmt.xml"
    path.write_text(text, encoding="utf-8")
    return path


def read_csv(path):
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def test_rules_with_default_namespace(tmp_path, capsys):
    src, out = write(tmp_path), tmp_path / "e.csv"
    argv = [str(src), "--row", "Ntry", "--out", str(out), "--col", "ref=@ref",
            "--col", "amount=Amt", "--col", "ccy=Amt/@Ccy",
            "--col", "payer=Party[@role='payer']/Nm",
            "--col", "payee=Party[@role='payee']/Nm"]  # fmt: skip
    code, data, _ = run_util(xt, argv, {}, capsys)
    assert code == 0, data
    assert read_csv(out) == [
        {"ref": "1", "amount": "150000", "ccy": "VND", "payer": "Nguyễn An", "payee": "Shop"},
        {"ref": "2", "amount": "12.5", "ccy": "USD", "payer": "Bình", "payee": ""},
    ]


def test_automatic_columns_jsonl(tmp_path, capsys):
    src, out = write(tmp_path), tmp_path / "e.jsonl"
    code, data, _ = run_util(xt, [str(src), "--row", "Ntry", "--out", str(out)], {}, capsys)
    assert code == 0, data
    first = json.loads(out.read_text(encoding="utf-8").splitlines()[0])
    assert first == {"@ref": "1", "Amt": "150000", "Amt/@Ccy": "VND"}


def test_processed_rows_are_freed(monkeypatch, tmp_path):
    real = xt.ET.iterparse
    seen = []

    def spy(source, events):
        for event, elem in real(source, events=events):
            if not seen:
                seen.append(elem)
            yield event, elem

    monkeypatch.setattr(xt.ET, "iterparse", spy)
    src = tmp_path / "many.xml"
    src.write_text("<R>" + "".join(f"<X i='{i}'><v>{i}</v></X>" for i in range(50)) + "</R>",
                   encoding="utf-8")  # fmt: skip
    assert [row.get("i") for row in xt.rows(src, "X")] == [str(i) for i in range(50)]
    assert len(seen[0]) == 0  # every row was detached from the root once handled


def test_no_rows_exit_1(tmp_path, capsys):
    src = write(tmp_path)
    code, data, _ = run_util(xt, [str(src), "--row", "Nope", "--out", str(tmp_path / "x.csv")],
                             {}, capsys)  # fmt: skip
    assert code == 1 and data["error"]["code"] == "NO_ROWS"
    assert not (tmp_path / "x.csv").exists()


def test_bad_xml_and_rules(tmp_path, capsys):
    src = write(tmp_path, "<a>\n<b></a>")
    out = str(tmp_path / "x.csv")
    code, data, _ = run_util(xt, [str(src), "--row", "b", "--out", out], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_XML"
    assert data["error"]["message"].startswith("Line 2")
    good = write(tmp_path)
    for rules in (["noequals"], ["x="], ["z=Amt["], ["z=Amt[@x"], ["a=Amt", "a=@ref"]):
        argv = [str(good), "--row", "Ntry", "--out", out]
        argv += [arg for rule in rules for arg in ("--col", rule)]
        code, data, _ = run_util(xt, argv, {}, capsys)
        assert code == 2 and data["error"]["code"] == "BAD_RULE", rules
