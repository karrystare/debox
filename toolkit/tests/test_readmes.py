"""Tool READMEs: every tool has one, it matches the generator, and its notes name real keys."""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

import pytest

TOOLKIT = Path(__file__).resolve().parents[1]
TOOLS = TOOLKIT / "tools"
TEMPLATE = TOOLKIT / "template"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(f"_kit_{name}", TEMPLATE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(TEMPLATE))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(TEMPLATE))
    return module


gen = _load("gen_readmes")
notes = _load("readme_notes")
TOOL_NAMES = gen.tools()


def _env_keys(tool: str) -> set[str]:
    text = (TOOLS / tool / ".env").read_text(encoding="utf-8-sig")
    return set(re.findall(r"^#?\s*([A-Z][A-Z0-9_]*)=", text, re.MULTILINE))


def test_every_tool_has_a_readme_and_notes():
    assert TOOL_NAMES, "no tools found"
    missing = [t for t in TOOL_NAMES if not (TOOLS / t / "README.md").is_file()]
    assert not missing, f"run template/gen_readmes.py: {missing}"
    assert sorted(notes.NOTES) == TOOL_NAMES


def test_readmes_match_the_generator():
    assert gen.sync(check=True) == [], "run `uv run python template/gen_readmes.py`"


@pytest.mark.parametrize("tool", TOOL_NAMES)
def test_hand_written_notes_name_only_real_settings(tool):
    keys = _env_keys(tool)
    common = {"SHOW_INFO", "SHOW_PERMISSIONS"}
    prefixes = {k.split("_", 1)[0] + "_" for k in keys if k not in common}
    text = (TOOLS / tool / "README.md").read_text(encoding="utf-8")
    text = text.split(gen.NOTES_BEGIN, 1)[1].split(gen.NOTES_END, 1)[0]
    named = set(re.findall(r"`([A-Z][A-Z0-9]*_[A-Z0-9_]+)(?:=[^`]*)?`", text))
    unknown = sorted(k for k in named if k.split("_", 1)[0] + "_" in prefixes and k not in keys)
    assert not unknown, f"{tool}/README.md names settings its .env lacks: {unknown}"


@pytest.mark.parametrize("tool", TOOL_NAMES)
def test_readme_sections(tool):
    text = (TOOLS / tool / "README.md").read_text(encoding="utf-8")
    for heading in ("## How to use it", "## Settings", "## Troubleshooting", "## Common questions"):
        assert heading in text, f"{tool}: {heading} missing"
