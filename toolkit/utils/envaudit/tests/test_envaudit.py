from __future__ import annotations

import json
import os

import pytest

from tool_harness import load_util, run_util

ea = load_util("envaudit")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(ea, "DEFAULT_ENV", tmp_path / "none")


def command(folder, name):
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / (f"{name}.cmd" if os.name == "nt" else name)
    path.write_text("echo hi\n", encoding="utf-8")
    path.chmod(0o755)


def test_secrets_are_hidden(capsys):
    secret = "pw-" + "env1"
    env = {
        "DB_PASSWORD": secret,
        "APP_URL": f"postgresql://app:{secret}x@db/app",
        "MYAPP_CONN": "plain-but-private",
        "ENVAUDIT_HIDE": "conn",
        "HOME_DIR": "/home/me",
        "PATH": "",
    }
    code, data, err = run_util(ea, [], env, capsys)
    assert code == 0, data["error"]
    variables = data["result"]["variables"]
    assert variables["DB_PASSWORD"].startswith("<hidden")
    assert variables["MYAPP_CONN"].startswith("<hidden")
    assert variables["HOME_DIR"] == "/home/me"
    text = json.dumps(data) + err
    assert secret not in text and "plain-but-private" not in text


def test_human_output_hides_secrets(capsys):
    secret = "tok-" + "env2"
    assert ea.main([], {"API_TOKEN": secret, "PATH": ""}) == 0
    assert secret not in capsys.readouterr().out


def test_path_problems(tmp_path, capsys):
    first, second = tmp_path / "first", tmp_path / "second"
    command(first, "tool")
    command(second, "tool")
    path = os.pathsep.join([str(first), str(tmp_path / "missing"), str(second), str(first)])
    code, data, _ = run_util(ea, ["--path-only"], {"PATH": path}, capsys)
    assert code == 0
    report = data["result"]["path"]
    assert report["missing"] == [str(tmp_path / "missing")]
    assert report["duplicates"] == [str(first)]
    assert report["shadowed"]["tool"] == [str(first), str(second)]
    assert data["result"]["variables"] == {}
    assert len(data["warnings"]) == 2


def test_grep_filters_and_bad_pattern(capsys):
    code, data, _ = run_util(ea, ["--grep", "proxy"], {"HTTP_PROXY": "x", "OTHER": "y"}, capsys)
    assert code == 0 and list(data["result"]["variables"]) == ["HTTP_PROXY"]
    code, data, _ = run_util(ea, ["--grep", "("], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"


def test_linked_folder_counts_as_duplicate(tmp_path, capsys):
    real = tmp_path / "real"
    command(real, "tool")
    link = tmp_path / "link"
    try:
        link.symlink_to(real, target_is_directory=True)
    except OSError:
        pytest.skip("symbolic links need extra rights on this Windows machine")
    path = os.pathsep.join([str(real), str(link)])
    code, data, _ = run_util(ea, ["--path-only"], {"PATH": path}, capsys)
    assert code == 0
    assert data["result"]["path"]["duplicates"] == [str(link)]
    assert data["result"]["path"]["shadowed"] == {}
