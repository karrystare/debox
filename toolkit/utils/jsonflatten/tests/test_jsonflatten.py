from __future__ import annotations

import csv
import json

import pytest

from tool_harness import load_util, run_util

jf = load_util("jsonflatten")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(jf, "DEFAULT_ENV", tmp_path / "none")


def read_csv(path):
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def test_jsonl_union_header(tmp_path, capsys):
    src = tmp_path / "e.jsonl"
    src.write_text('{"id": 1, "user": {"name": "An", "vip": true}}\n\n'
                   '{"id": 2, "tags": ["a", "b"], "user": {"name": "Bình"}}\n',
                   encoding="utf-8")  # fmt: skip
    out = tmp_path / "e.csv"
    code, data, _ = run_util(jf, [str(src), "--out", str(out)], {}, capsys)
    assert code == 0, data
    assert data["result"]["columns"] == ["id", "user.name", "user.vip", "tags"]
    rows = read_csv(out)
    assert rows[0] == {"id": "1", "user.name": "An", "user.vip": "true", "tags": ""}
    assert rows[1]["tags"] == '["a", "b"]' and rows[1]["user.name"] == "Bình"


def test_root_and_explode(tmp_path, capsys):
    doc = {"data": {"orders": [
        {"no": "A1", "customer": {"id": 7}, "lines": [{"sku": "x", "qty": 2}, {"sku": "y"}]},
        {"no": "A2", "customer": {"id": 8}, "lines": []},
    ]}}  # fmt: skip
    src = tmp_path / "o.json"
    src.write_text(json.dumps(doc), encoding="utf-8")
    out = tmp_path / "lines.csv"
    argv = [str(src), "--root", "data.orders", "--explode", "lines", "--out", str(out)]
    code, data, _ = run_util(jf, argv, {}, capsys)
    assert code == 0, data
    assert data["result"]["records"] == 2 and data["result"]["rows"] == 3
    rows = read_csv(out)
    assert [(r["no"], r["customer.id"], r["lines.sku"], r["lines.qty"]) for r in rows] == [
        ("A1", "7", "x", "2"), ("A1", "7", "y", ""), ("A2", "8", "", "")]  # fmt: skip


def test_single_object_document_and_jsonl_output(tmp_path, capsys):
    src = tmp_path / "one.json"
    src.write_text('{\n  "a": {"b": 1},\n  "c": null\n}\n', encoding="utf-8")
    out = tmp_path / "one.jsonl"
    code, data, _ = run_util(jf, [str(src), "--out", str(out), "--sep", "_"], {}, capsys)
    assert code == 0, data
    assert json.loads(out.read_text(encoding="utf-8")) == {"a_b": 1, "c": None}


def test_bad_json_gives_line(tmp_path, capsys):
    src = tmp_path / "bad.jsonl"
    src.write_text('{"a": 1}\n{"a": \n', encoding="utf-8")
    code, data, _ = run_util(jf, [str(src), "--out", str(tmp_path / "x.csv")], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_JSON"
    assert data["error"]["message"].startswith("Line 2")
    assert not (tmp_path / "x.csv").exists() and list(tmp_path.iterdir()) == [src]


def test_bad_root_and_settings(tmp_path, capsys):
    src = tmp_path / "d.json"
    src.write_text('{"data": 5}', encoding="utf-8")
    out = str(tmp_path / "x.csv")
    code, data, _ = run_util(jf, [str(src), "--root", "data", "--out", out], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_ROOT"
    assert run_util(jf, [str(src)], {}, capsys)[1]["error"]["code"] == "MISSING_INPUT"
    bad = [str(src), "--out", str(tmp_path / "x.xlsx")]
    assert run_util(jf, bad, {}, capsys)[1]["error"]["code"] == "BAD_SETTING"
    (tmp_path / "x.csv").write_text("keep", encoding="utf-8")
    assert run_util(jf, [str(src), "--out", out], {}, capsys)[1]["error"]["code"] == \
        "OUTPUT_EXISTS"  # fmt: skip
