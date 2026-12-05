"""Checks every committed tool against the toolkit's rules."""

from __future__ import annotations

import ast
import subprocess
import sys
import tomllib

import pytest

from tool_harness import TOOLKIT_DIR, TOOLS_DIR

sys.path.insert(0, str(TOOLKIT_DIR / "template"))
import sync_common  # noqa: E402

TOOLS = sorted(p.name for p in TOOLS_DIR.iterdir() if (p / "pyproject.toml").is_file())


def _meta(tool: str) -> dict:
    return tomllib.loads((TOOLS_DIR / tool / "pyproject.toml").read_text(encoding="utf-8"))


def test_common_block_in_sync():
    assert sync_common.sync(check=True) == [], "run: uv run python toolkit/template/sync_common.py"


@pytest.mark.parametrize("tool", TOOLS)
def test_metadata_complete(tool):
    meta = _meta(tool)
    kit = meta["tool"]["kit"]
    assert meta["project"]["name"] == f"kit-{tool}"
    assert meta["project"]["requires-python"] == ">=3.12,<3.13"
    assert meta["tool"]["uv"]["package"] is False
    assert kit["script"] == f"{tool}.py"
    assert kit["title"] and kit["summary"] and kit["engine"] and kit["tags"]


@pytest.mark.parametrize("tool", TOOLS)
def test_script_imports_no_debox_and_no_driver_at_top(tool):
    tree = ast.parse((TOOLS_DIR / tool / f"{tool}.py").read_text(encoding="utf-8"))
    stdlib = set(sys.stdlib_module_names) | {"__future__"}
    for node in tree.body:  # top-level only: drivers are imported lazily
        names = []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""]
        for name in names:
            assert name.split(".")[0] in stdlib, f"{tool}: top-level import of {name}"
    text = (TOOLS_DIR / tool / f"{tool}.py").read_text(encoding="utf-8")
    assert "import debox" not in text and "from debox" not in text


@pytest.mark.parametrize("tool", TOOLS)
def test_env_keys_share_one_prefix(tool):
    keys = []
    for line in (TOOLS_DIR / tool / ".env").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            keys.append(line.split("=", 1)[0].strip())
    prefixes = {k.split("_", 1)[0] for k in keys if not k.startswith("SHOW_")}
    assert len(prefixes) == 1, f"{tool}: several prefixes {sorted(prefixes)}"
    assert {"SHOW_INFO", "SHOW_PERMISSIONS"} <= set(keys)


@pytest.mark.parametrize("tool", TOOLS)
def test_help_runs_with_plain_python(tool):
    result = subprocess.run(
        [sys.executable, str(TOOLS_DIR / tool / f"{tool}.py"), "--help"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert "--perms" in result.stdout and "--json" in result.stdout


@pytest.mark.parametrize("tool", TOOLS)
def test_placeholder_env_exits_2_without_driver(tool, tmp_path):
    """The shipped .env stops at settings (exit 2) before any driver is needed."""
    result = subprocess.run(
        [sys.executable, str(TOOLS_DIR / tool / f"{tool}.py"), "--json"],
        capture_output=True,
        text=True,
        timeout=60,
        env={"PATH": "", "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", "")},
    )
    assert result.returncode == 2, result.stdout + result.stderr
