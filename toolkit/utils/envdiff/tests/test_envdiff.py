from __future__ import annotations

import json

import pytest

from tool_harness import load_util, run_util

ed = load_util("envdiff")
SECRET = "pw-" + "env9"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(ed, "DEFAULT_ENV", tmp_path / "none")


def write(path, text):
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_env_files_values_hidden(tmp_path, capsys):
    a = write(tmp_path / ".env.prod", f"HOST=prod.db\nDB_PASSWORD={SECRET}\nONLY_A=1\n")
    b = write(tmp_path / ".env.test", "HOST=test.db\nDB_PASSWORD=other\nexport ONLY_B='2'\n")
    code, data, err = run_util(ed, [a, b], {}, capsys)
    assert code == 1 and data["error"]["code"] == "DIFFERENT"
    result = data["result"]
    assert result["missing"] == ["ONLY_A"] and result["extra"] == ["ONLY_B"]
    assert result["changed"] == ["DB_PASSWORD", "HOST"]
    assert "prod.db" not in str(data) + err and SECRET not in str(data) + err


def test_show_values_still_hides_secrets(tmp_path, capsys):
    a = write(tmp_path / "a.env", f"HOST=prod.db\nAPI_TOKEN={SECRET}\n")
    b = write(tmp_path / "b.env", "HOST=test.db\nAPI_TOKEN=x-other\n")
    code, data, err = run_util(ed, [a, b, "--show-values"], {}, capsys)
    assert data["result"]["values"]["HOST"] == ["prod.db", "test.db"]
    assert data["result"]["values"]["API_TOKEN"] == ["<hidden>", "<hidden>"]
    assert SECRET not in json.dumps(data) + err


def test_yaml_against_properties(tmp_path, capsys):
    a = write(tmp_path / "app.yaml", "server:\n  port: 8080\nspring:\n  profiles: [a, b]\n"
                                     "flag: true\n---\nserver:\n  port: 9090\n")  # fmt: skip
    b = write(tmp_path / "app.properties", "server.port=9090\nspring.profiles[0]=a\n"
                                           "spring.profiles[1]=b\nflag = true\n")  # fmt: skip
    code, data, _ = run_util(ed, [a, b], {}, capsys)
    assert code == 0, data.get("error")
    assert data["result"]["same"] == 4


def test_json_and_toml(tmp_path, capsys):
    a = write(tmp_path / "a.json", '{"db": {"host": "h", "port": 1}}')
    b = write(tmp_path / "b.toml", '[db]\nhost = "h"\nport = 2\n')
    code, data, _ = run_util(ed, [a, b], {}, capsys)
    assert code == 1 and data["result"]["changed"] == ["db.port"]


@pytest.mark.parametrize(("text", "name"), [("{bad", "x.json"), ("a: [", "x.yaml"),
                                            ("= 1", "x.toml")])  # fmt: skip
def test_invalid_files(tmp_path, text, name, capsys):
    a = write(tmp_path / name, text)
    b = write(tmp_path / "ok.env", "A=1\n")
    code, data, _ = run_util(ed, [a, b], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"


def test_needs_two_files(capsys):
    code, data, _ = run_util(ed, ["only-one"], {}, capsys)
    assert code == 2
