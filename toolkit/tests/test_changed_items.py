from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

PATH = Path(__file__).resolve().parents[1] / "template" / "changed_items.py"
_spec = importlib.util.spec_from_file_location("changed_items", PATH)
ci = importlib.util.module_from_spec(_spec)
sys.modules["changed_items"] = ci
_spec.loader.exec_module(ci)

EXISTING = {"tools/postgres", "tools/kafka", "utils/kafkalag", "utils/sqlrun"}


def pick(*paths):
    return ci.select(list(paths), EXISTING)


def test_item_changes_select_only_those_items():
    got = pick(
        "toolkit/tools/postgres/postgres.py",
        "toolkit/utils/kafkalag/tests/test_kafkalag.py",
        "toolkit/utils/kafkalag/README.md",
    )
    assert (got.everything, got.framework) == (False, False)
    assert got.items == ["tools/postgres", "utils/kafkalag"]
    assert got.test_paths() == ["tools/postgres/tests", "utils/kafkalag/tests"]
    assert got.names() == ["postgres", "kafkalag"]


def test_changes_outside_the_toolkit_select_nothing():
    got = pick("src/debox/cli.py", "README.md", "docs/plans/x.md")
    assert not got.runs() and got.items == []


@pytest.mark.parametrize(
    "path",
    ["toolkit/src/debox_kit/bundle.py", "toolkit/tests/tool_harness.py", "toolkit/conftest.py",
     "toolkit/pyproject.toml", "toolkit/uv.lock", ".github/workflows/toolkit.yml",
     "toolkit/template/changed_items.py"],
)  # fmt: skip
def test_shared_kit_code_selects_everything(path):
    got = pick(path)
    assert got.everything and got.framework
    assert got.items == sorted(EXISTING)
    assert got.test_paths() == ["tests", "tools", "utils"]


def test_shared_blocks_select_their_side():
    assert pick("toolkit/template/kit_util.py").items == ["utils/kafkalag", "utils/sqlrun"]
    assert pick("toolkit/template/kit_common.py").items == ["tools/kafka", "tools/postgres"]


def test_readme_generation_and_docs_select_no_tests():
    got = pick("toolkit/template/readme_notes.py", "toolkit/README.md", "toolkit/utils/README.md")
    assert got.runs() and got.items == [] and not got.framework


def test_deleted_item_is_skipped():
    assert pick("toolkit/utils/gone/gone.py").items == []


def test_github_output_lines():
    lines = pick("toolkit/utils/sqlrun/sqlrun.py").github_output()
    assert lines == ["run=true", "everything=false", "framework=false", "items=utils/sqlrun",
                     "names=sqlrun", "tests=utils/sqlrun/tests"]  # fmt: skip


def test_unknown_base_falls_back_to_everything(tmp_path, capsys):
    out = tmp_path / "github_output"
    assert ci.main(["--base", "0" * 64, "--github-output", str(out)]) == 0
    lines = out.read_text(encoding="utf-8").splitlines()
    assert "everything=true" in lines and "run=true" in lines
    assert "everything=true" in capsys.readouterr().out
