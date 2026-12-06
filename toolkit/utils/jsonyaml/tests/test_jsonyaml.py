from __future__ import annotations

import json
import tomllib

import pytest

from tool_harness import load_util, run_util

jy = load_util("jsonyaml")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(jy, "DEFAULT_ENV", tmp_path / "none")


def write(path, text):
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_yaml_to_json(tmp_path, capsys):
    src = write(tmp_path / "c.yaml", "b: 1\na: [x, y]\nname: café\n")
    code, data, _ = run_util(jy, [src, "--to", "json", "--sort-keys"], {}, capsys)
    assert code == 0, data["error"]
    assert json.loads(data["result"]["output"]) == {"a": ["x", "y"], "b": 1, "name": "café"}
    assert data["result"]["output"].index('"a"') < data["result"]["output"].index('"b"')


def test_json_to_toml_file_and_force(tmp_path, capsys):
    src = write(tmp_path / "d.json", '{"tool": {"name": "x", "n": [1, 2]}}')
    out = tmp_path / "d.toml"
    assert run_util(jy, [src, "--to", "toml", "-o", str(out)], {}, capsys)[0] == 0
    assert tomllib.loads(out.read_text(encoding="utf-8")) == {"tool": {"name": "x", "n": [1, 2]}}
    code, data, _ = run_util(jy, [src, "--to", "toml", "-o", str(out)], {}, capsys)
    assert code == 2 and "--force" in data["error"]["hint"]
    assert run_util(jy, [src, "--to", "toml", "-o", str(out), "--force"], {}, capsys)[0] == 0


def test_multi_document_yaml_to_json_list(tmp_path, capsys):
    src = write(tmp_path / "m.yaml", "a: 1\n---\na: 2\n")
    code, data, _ = run_util(jy, [src, "--to", "json", "--compact"], {}, capsys)
    assert code == 0 and data["result"]["output"] == '[{"a":1},{"a":2}]\n'


def test_check_reports_the_line(tmp_path, capsys):
    good = write(tmp_path / "g.json", '{"a": 1}')
    bad = write(tmp_path / "b.json", '{\n  "a": 1,\n  "b": \n}')
    code, data, _ = run_util(jy, [good, bad, "--check"], {}, capsys)
    assert code == 1 and data["error"]["code"] == "INVALID" and "line 4" in data["error"]["message"]
    bad_yaml = write(tmp_path / "b.yaml", "a: 1\n  b: 2\n")
    code, data, _ = run_util(jy, [bad_yaml, "--check"], {}, capsys)
    assert code == 1 and "line 2" in data["error"]["message"]


def test_toml_cannot_hold_lists_or_null(tmp_path, capsys):
    src = write(tmp_path / "l.json", "[1, 2]")
    code, data, _ = run_util(jy, [src, "--to", "toml"], {}, capsys)
    assert code == 1 and data["error"]["code"] == "CANNOT_CONVERT"
    src = write(tmp_path / "n.json", '{"a": null}')
    code, data, _ = run_util(jy, [src, "--to", "toml"], {}, capsys)
    assert code == 1 and data["error"]["code"] == "CANNOT_CONVERT"


def test_yaml_is_read_safely(tmp_path, capsys):
    src = write(tmp_path / "evil.yaml", "a: !!python/object/apply:os.system ['echo hi']\n")
    code, data, _ = run_util(jy, [src, "--check"], {}, capsys)
    assert code == 1 and data["error"]["code"] == "INVALID"


@pytest.mark.parametrize("argv", [[], ["x.unknown"], ["a.json", "b.json"]])
def test_bad_input(tmp_path, argv, capsys):
    code, data, _ = run_util(jy, argv, {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"
