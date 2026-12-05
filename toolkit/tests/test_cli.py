from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from debox_kit.cli import main

TOOLKIT_DIR = Path(__file__).resolve().parents[1]


def test_list_human_and_json(capsys, monkeypatch):
    monkeypatch.chdir(TOOLKIT_DIR)
    assert main(["list"]) == 0
    assert "oracle" in capsys.readouterr().out
    assert main(["--json", "list"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert "oracle" in [t["name"] for t in data["tools"]] and data["source"]["origin"] == "checkout"


def test_show_lists_env_keys_without_values(capsys):
    assert main(["--json", "show", "oracle"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert "ORACLE_PASSWORD" in [e["key"] for e in data["env"]]
    assert all(set(e) == {"key", "comment"} for e in data["env"])
    assert data["run"]["slim"] == "uv run oracle.py"
    assert data["run"]["package"] == {"linux": "./run.sh", "windows": "run.cmd"}


def test_show_human(capsys):
    assert main(["show", "oracle"]) == 0
    out = capsys.readouterr().out
    assert "Oracle connection check" in out and "ORACLE_USER" in out and "./run.sh" in out


def test_show_file(capsys):
    assert main(["show", "oracle", "--file", "oracle.py"]) == 0
    assert "def main" in capsys.readouterr().out


def test_fetch_slim_into_cwd_dist(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["fetch", "oracle"]) == 0
    assert (tmp_path / "dist" / "oracle-slim.zip").is_file()
    assert "uv run oracle.py" in capsys.readouterr().out


def test_fetch_json(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["--json", "fetch", "oracle", "--out", "out"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["path"] == str(tmp_path / "out" / "oracle-slim.zip") and data["files"] == 3


@pytest.mark.parametrize(
    "argv,code,exit_code",
    [
        (["fetch", "nope"], "UNKNOWN_TOOL", 2),
        (["fetch", "oracle", "--mode", "fat"], "BAD_MODE", 2),
        (["fetch", "oracle", "--target", "mac"], "BAD_TARGET", 2),
        (["show", "oracle", "--file", "x"], "UNKNOWN_FILE", 2),
        (["fetch", "oracle", "--with-client"], "CLIENT_NOT_ALLOWED", 2),
    ],
)
def test_errors_map_to_exit_codes(argv, code, exit_code, capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["--json", *argv]) == exit_code
    assert json.loads(capsys.readouterr().out)["error"]["code"] == code


def test_human_error_on_stderr(capsys, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["fetch", "nope"]) == 2
    assert "kit: error: UNKNOWN_TOOL" in capsys.readouterr().err


def test_fetch_twice_without_force_exit_2(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["fetch", "oracle"]) == 0
    assert main(["fetch", "oracle"]) == 2
    assert main(["fetch", "oracle", "--force"]) == 0


def test_tools_dir_override(make_tool, tmp_path, capsys):
    make_tool(name="demo")
    assert main(["--json", "--tools-dir", str(tmp_path / "tools"), "list"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert [t["name"] for t in data["tools"]] == ["demo"]
    assert data["source"]["origin"] == "override"


def test_no_command_prints_help_exit_2(capsys):
    assert main([]) == 2


def test_installed_entry_point_runs():
    out = subprocess.run(
        ["uv", "run", "-q", "kit", "--json", "list"],
        cwd=TOOLKIT_DIR,
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(out.stdout)["tools"]


def test_list_reports_broken_tools_without_failing(make_tool, tmp_path, capsys):
    make_tool(name="good")
    make_tool(name="bad", files={"notes.txt": "x"})
    assert main(["--json", "--tools-dir", str(tmp_path / "tools"), "list"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert [t["name"] for t in data["tools"]] == ["good"]
    assert data["problems"][0]["code"] == "BAD_TOOL"
    assert main(["--tools-dir", str(tmp_path / "tools"), "list"]) == 0
    assert "warning: BAD_TOOL" in capsys.readouterr().err


def test_show_reports_provenance(capsys):
    assert main(["--json", "show", "oracle"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert set(data["provenance"]) == {"commit", "dirty"}
    assert main(["show", "oracle"]) == 0
    assert "from: " in capsys.readouterr().out
