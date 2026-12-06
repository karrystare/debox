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


def test_test_helper_selects_the_items_that_import_it():
    facts = ci.Facts(helper_users={"toolkit/tests/s3_fixtures.py": {"utils/sqlrun", "utils/gone"}})
    got = ci.select(["toolkit/tests/s3_fixtures.py"], EXISTING, facts)
    assert not got.everything and got.framework and got.items == ["utils/sqlrun"]
    other = ci.select(["toolkit/tests/test_cli.py"], EXISTING, facts)
    assert other.framework and other.items == [] and not other.everything


def test_lock_change_selects_items_whose_packages_changed():
    facts = ci.Facts(lock_items={"utils/kafkalag"}, pyproject_deps_only=True)
    got = ci.select(["toolkit/uv.lock", "toolkit/pyproject.toml"], EXISTING, facts)
    assert not got.everything and got.items == ["utils/kafkalag"]


def test_pyproject_change_outside_dependency_groups_selects_everything():
    facts = ci.Facts(lock_items=set(), pyproject_deps_only=False)
    assert ci.select(["toolkit/pyproject.toml"], EXISTING, facts).everything


LOCK_OLD = """
[[package]]
name = "kit"
version = "0.1.0"
dependencies = [{ name = "confluent-kafka" }, { name = "psycopg" }]

[[package]]
name = "confluent-kafka"
version = "2.6.0"

[[package]]
name = "psycopg"
version = "3.2.0"
dependencies = [{ name = "typing-extensions" }]

[[package]]
name = "typing-extensions"
version = "4.12.0"
"""


def test_lock_changes_follow_the_packages_that_depend_on_them():
    new = LOCK_OLD.replace('version = "4.12.0"', 'version = "4.13.0"') + (
        '\n[[package]]\nname = "Google_Cloud.Storage"\nversion = "3.0.0"\n')  # fmt: skip
    changed = ci.lock_changes(LOCK_OLD, new)
    assert changed == {"typing-extensions", "psycopg", "kit", "google-cloud-storage"}
    deps = {"utils/sqlrun": {"psycopg"}, "utils/kafkalag": {"confluent-kafka"},
            "utils/presign": {"google-cloud-storage"}}  # fmt: skip
    assert ci.lock_items(LOCK_OLD, new, deps) == {"utils/sqlrun", "utils/presign"}


def test_dependency_group_only_change():
    old = '[project]\nname = "kit"\n\n[dependency-groups]\nutils = ["boto3>=1.35,<2"]\n'
    assert ci.deps_only(old, old.replace('"]', '", "tzdata>=2024.1,<2100"]'))
    assert not ci.deps_only(old, old.replace('name = "kit"', 'name = "kit2"'))


def test_item_dependencies_and_helper_users(tmp_path):
    item = tmp_path / "utils" / "s3du"
    (item / "tests").mkdir(parents=True)
    (tmp_path / "tools").mkdir()
    (tmp_path / "tests").mkdir()
    (item / "pyproject.toml").write_text('[project]\ndependencies = ["Boto3>=1.35,<2"]\n')
    (item / "tests" / "test_s3du.py").write_text("from s3_fixtures import ENV, s3\n")
    for name in ("s3_fixtures.py", "sql_checks.py", "test_cli.py"):
        (tmp_path / "tests" / name).write_text("")
    assert ci.item_dependencies(tmp_path) == {"utils/s3du": {"boto3"}}
    assert ci.helper_users(tmp_path) == {"toolkit/tests/s3_fixtures.py": {"utils/s3du"}}


WORKFLOW = """name: live
on: push
jobs:
  changes:
    name: pick
    steps: []
  sql:
    name: SQL
    needs: changes
    steps:
      - run: bash "$RUNNER_TEMP/live.sh" sqlrun 0
  messaging:
    name: Messaging
    needs: changes
    steps:
      - run: |
          live="$RUNNER_TEMP/live.sh"
          bash "$live" kafkalag 0
"""


def test_live_jobs_for_selected_items_only():
    selection = pick("toolkit/utils/kafkalag/kafkalag.py")
    assert ci.pick_live(selection, WORKFLOW, WORKFLOW) == ["messaging"]
    assert ci.pick_live(pick("toolkit/README.md"), WORKFLOW, WORKFLOW) == []


def test_live_jobs_whose_steps_changed():
    new = WORKFLOW.replace("sqlrun 0", "sqlrun 0 --all")
    assert ci.pick_live(pick("toolkit/README.md"), new, WORKFLOW) == ["sql"]


@pytest.mark.parametrize("change", ["on: push", "name: pick"])
def test_live_jobs_all_when_triggers_or_picker_change(change):
    new = WORKFLOW.replace(change, change + "ed")
    assert ci.pick_live(pick("toolkit/README.md"), new, WORKFLOW) == ["messaging", "sql"]


def test_live_jobs_all_when_unsure():
    assert ci.pick_live(pick("toolkit/README.md"), WORKFLOW, None) == ["messaging", "sql"]
    shared = pick("toolkit/src/debox_kit/x.py")
    assert ci.pick_live(shared, WORKFLOW, WORKFLOW) == ["messaging", "sql"]


def test_github_output_names_live_jobs_between_spaces():
    selection = pick("toolkit/utils/sqlrun/sqlrun.py")
    selection.live = ["files", "sql"]
    assert selection.github_output()[-1] == "live= files sql "
