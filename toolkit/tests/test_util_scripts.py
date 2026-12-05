"""Checks every committed utility (toolkit/utils) against the toolkit's rules."""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
import tomllib

import pytest

from tool_harness import TOOLKIT_DIR, TOOLS_DIR, UTILS_DIR

UTILS = sorted(p.name for p in UTILS_DIR.iterdir() if (p / "pyproject.toml").is_file())
TOOLS = {p.name for p in TOOLS_DIR.iterdir() if p.is_dir()}
pytestmark = pytest.mark.skipif(not UTILS, reason="no utilities yet")


def _meta(name: str) -> dict:
    return tomllib.loads((UTILS_DIR / name / "pyproject.toml").read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", UTILS)
def test_metadata_complete(name):
    meta = _meta(name)
    kit = meta["tool"]["kit"]
    assert meta["project"]["name"] == f"kit-{name}"
    assert meta["project"]["requires-python"] == ">=3.12,<3.13"
    assert meta["tool"]["uv"]["package"] is False
    assert kit["script"] == f"{name}.py" and kit["kind"] == "utility"
    assert kit["shape"] in ("check", "oneshot", "server")
    assert kit["title"] and kit["summary"] and kit["engine"] and kit["tags"]
    assert re.fullmatch(r"[a-z0-9]+", name) and name not in TOOLS
    for dep in meta["project"]["dependencies"]:
        assert ">=" in dep and "<" in dep, f"{name}: {dep} needs a floor and a cap"


@pytest.mark.parametrize("name", UTILS)
def test_no_top_level_third_party_imports(name):
    text = (UTILS_DIR / name / f"{name}.py").read_text(encoding="utf-8")
    stdlib = set(sys.stdlib_module_names) | {"__future__"}
    for node in ast.parse(text).body:
        names = []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""]
        for module in names:
            assert module.split(".")[0] in stdlib, f"{name}: top-level import of {module}"
    assert "import debox" not in text and "from debox" not in text
    assert "# --- kit util: begin" in text and "# --- kit common: begin" not in text


@pytest.mark.parametrize("name", UTILS)
def test_env_keys_share_one_prefix_and_are_empty(name):
    keys = []
    for line in (UTILS_DIR / name / ".env").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            keys.append(key.strip())
            assert value.strip() == "" or re.fullmatch(r"<[^<>]+>", value.strip()), key
    assert len({k.split("_", 1)[0] for k in keys}) <= 1, f"{name}: several prefixes"


@pytest.mark.parametrize("name", UTILS)
def test_help_runs_with_plain_python(name):
    result = subprocess.run(
        [sys.executable, str(UTILS_DIR / name / f"{name}.py"), "--help"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert "--json" in result.stdout and "--self-test" in result.stdout


@pytest.mark.parametrize("name", UTILS)
def test_listed_in_toolkit_readme(name):
    text = (TOOLKIT_DIR / "README.md").read_text(encoding="utf-8")
    assert f"| `{name}` |" in text, f"add {name} to the utilities table in toolkit/README.md"


@pytest.mark.parametrize("name", UTILS)
def test_readme_sections(name):
    text = (UTILS_DIR / name / "README.md").read_text(encoding="utf-8")
    for heading in ("## How to use it", "## Settings", "## Troubleshooting", "## Notes and FAQ"):
        assert heading in text, f"{name}: {heading} missing"
    assert "(none yet)" not in text, f"{name}: add notes in template/readme_notes.py"


@pytest.mark.parametrize("name", UTILS)
def test_errors_table_shape(name):
    sys.path.insert(0, str(TOOLKIT_DIR / "tests"))
    from tool_harness import load_util  # noqa: PLC0415

    module = load_util(name)
    for row in getattr(module, "ERRORS", ()):
        code, exit_code, meaning, hint = row
        assert re.fullmatch(r"[A-Z_]+", code) and exit_code in (1, 2, 3, 4) and meaning
    assert callable(module.main)
    assert os.environ is not None
