from __future__ import annotations

import shutil
import sys
import zipfile

import pytest

from debox_kit.bundle import build, default_target, git_state
from debox_kit.catalog import ToolsSource, get_tool
from debox_kit.errors import InvalidInput


def load(path):
    return get_tool(ToolsSource(path.parent, "override"), path.name)


def test_slim_zip_has_four_files_under_tool_folder(oracle_tool, tmp_path):
    r = build(oracle_tool, out_dir=tmp_path)
    assert r.path == tmp_path / "oracle-slim.zip"
    assert r.files == 4 and r.run_command == "uv run oracle.py"
    assert sorted(zipfile.ZipFile(r.path).namelist()) == [
        "oracle/.env",
        "oracle/README.md",
        "oracle/oracle.py",
        "oracle/pyproject.toml",
    ]


def test_out_dir_is_created_relative_to_cwd(oracle_tool, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    r = build(oracle_tool)
    assert r.path == tmp_path / "dist" / "oracle-slim.zip"


def test_build_refuses_existing_without_force(oracle_tool, tmp_path):
    build(oracle_tool, out_dir=tmp_path)
    with pytest.raises(InvalidInput) as e:
        build(oracle_tool, out_dir=tmp_path)
    assert e.value.code == "EXISTS"
    build(oracle_tool, out_dir=tmp_path, force=True)


def test_build_refuses_real_values(make_tool, tmp_path):
    tool = load(make_tool(files={".env": "DB_USER=scott\nDB_PASSWORD=tiger\nOK=\n"}))
    with pytest.raises(InvalidInput) as e:
        build(tool, out_dir=tmp_path / "out")
    assert e.value.code == "ENV_NOT_PLACEHOLDER"
    assert "DB_USER" in e.value.message
    assert "tiger" not in e.value.message and "scott" not in e.value.message
    assert not (tmp_path / "out").exists()


def test_zip_comment_records_git_state(oracle_tool, tmp_path):
    r = build(oracle_tool, out_dir=tmp_path)
    comment = zipfile.ZipFile(r.path).comment.decode()
    assert comment.startswith("kit:oracle mode=slim")
    assert f"commit={r.commit or '-'}" in comment
    assert f"dirty={str(r.dirty).lower()}" in comment


def test_dirty_tool_warns(make_tool_in_git_repo, tmp_path):
    tool = make_tool_in_git_repo()
    (tool.path / "demo.py").write_text("# changed\n")
    r = build(tool, out_dir=tmp_path / "out")
    assert r.commit and r.dirty and any("uncommitted" in w for w in r.warnings)


def test_clean_tool_has_commit_and_no_warning(make_tool_in_git_repo, tmp_path):
    tool = make_tool_in_git_repo()
    r = build(tool, out_dir=tmp_path / "out")
    assert r.commit and len(r.commit) == 64 and not r.dirty and r.warnings == ()


def test_git_state_without_git(monkeypatch, tmp_path):
    monkeypatch.setattr(shutil, "which", lambda _: None)
    assert git_state(tmp_path) == (None, False)


def test_default_target_on_unsupported_os(oracle_tool, tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    assert default_target() is None
    assert build(oracle_tool, out_dir=tmp_path).target is None  # slim needs no target


def test_with_client_requires_package_mode(oracle_tool, tmp_path):
    with pytest.raises(InvalidInput) as e:
        build(oracle_tool, out_dir=tmp_path, with_client=True)
    assert e.value.code == "CLIENT_NOT_ALLOWED"


def test_to_dict_is_json_ready(oracle_tool, tmp_path):
    d = build(oracle_tool, out_dir=tmp_path).to_dict()
    assert d["path"] == str(tmp_path / "oracle-slim.zip") and d["mode"] == "slim"
    assert isinstance(d["warnings"], list)


def test_tests_folder_is_allowed_and_never_bundled(make_tool, tmp_path):
    path = make_tool()
    (path / "tests").mkdir()
    (path / "tests" / "test_demo.py").write_text("def test_x():\n    pass\n", encoding="utf-8")
    r = build(load(path), out_dir=tmp_path / "out")
    names = zipfile.ZipFile(r.path).namelist()
    assert names and not [n for n in names if "/tests/" in n or n.endswith("test_demo.py")]


def test_declared_data_file_is_bundled(make_tool, tmp_path):
    path = make_tool(files={"rules.toml": "x = 1\n"}, kit={"data": ["rules.toml"]})
    r = build(load(path), out_dir=tmp_path / "out")
    names = zipfile.ZipFile(r.path).namelist()
    assert any(n.endswith("/rules.toml") or n == "rules.toml" for n in names)
