from __future__ import annotations

from pathlib import Path

import pytest

from debox_kit.catalog import (
    EnvEntry,
    ToolsSource,
    env_entries,
    find_tools_dir,
    get_tool,
    is_placeholder,
    list_tools,
)
from debox_kit.errors import InvalidInput


def test_list_tools_reads_tool_kit_metadata(make_tool, tmp_path):
    make_tool(
        kit={"title": "Demo", "summary": "S", "engine": "demo", "script": "demo.py", "tags": ["x"]}
    )
    tools = list_tools(ToolsSource(tmp_path / "tools", "override"))
    assert [(t.name, t.title, t.script, t.tags) for t in tools] == [
        ("demo", "Demo", "demo.py", ("x",))
    ]


def test_get_tool_unknown_raises_invalid_input(tmp_path):
    with pytest.raises(InvalidInput) as e:
        get_tool(ToolsSource(tmp_path, "override"), "nope")
    assert e.value.code == "UNKNOWN_TOOL" and e.value.exit_code == 2


def test_tool_with_extra_file_is_rejected(make_tool, tmp_path):
    make_tool(files={"notes.txt": "x"})
    with pytest.raises(InvalidInput) as e:
        list_tools(ToolsSource(tmp_path / "tools", "override"))
    assert e.value.code == "BAD_TOOL" and "notes.txt" in e.value.message


def test_ignored_dirs_do_not_count(make_tool, tmp_path):
    p = make_tool()
    (p / "__pycache__").mkdir()
    (p / ".venv").mkdir()
    assert len(list_tools(ToolsSource(tmp_path / "tools", "override"))) == 1


def test_env_entries_keep_comments(make_tool, tmp_path):
    make_tool(files={".env": "# Database user\n# (case-sensitive)\nDB_USER=<user>\nEMPTY=\n"})
    t = get_tool(ToolsSource(tmp_path / "tools", "override"), "demo")
    assert env_entries(t) == [
        EnvEntry("DB_USER", "<user>", "Database user (case-sensitive)"),
        EnvEntry("EMPTY", "", ""),
    ]


@pytest.mark.parametrize(
    "value,ok",
    [
        ("", True),
        ("<user>", True),
        ("<a b>", True),
        ("scott", False),
        ("<a<b>", False),
        ("tiger>", False),
    ],
)
def test_is_placeholder(value, ok):
    assert is_placeholder(value) is ok


def test_find_tools_dir_prefers_override_then_checkout(tmp_path):
    repo = tmp_path / "repo"
    (repo / "toolkit" / "tools").mkdir(parents=True)
    (repo / "toolkit" / "pyproject.toml").write_text('[project]\nname = "debox-kit"\n')
    assert find_tools_dir(cwd=repo / "toolkit" / "tools").origin == "checkout"
    assert find_tools_dir(override=tmp_path, cwd=repo).origin == "override"


def test_find_tools_dir_falls_back_to_installed(tmp_path):
    src = find_tools_dir(cwd=tmp_path)
    assert src.origin == "installed" and (src.path / "oracle").is_dir()


def test_committed_tools_have_placeholder_env_only():
    src = find_tools_dir(cwd=Path(__file__).parent)
    for tool in list_tools(src):
        bad = [e.key for e in env_entries(tool) if not is_placeholder(e.value)]
        assert bad == [], f"{tool.name}: real values in .env for {bad}"


def test_tool_run_in_place_still_lists(make_tool, tmp_path):
    p = make_tool()
    (p / "uv.lock").write_text("version = 1\n")  # `uv run` in place creates it
    assert [t.name for t in list_tools(ToolsSource(tmp_path / "tools", "override"))] == ["demo"]


def test_one_bad_tool_does_not_hide_the_others(make_tool, tmp_path):
    make_tool(name="good")
    make_tool(name="bad", files={"notes.txt": "x"})
    problems: list = []
    tools = list_tools(ToolsSource(tmp_path / "tools", "override"), problems=problems)
    assert [t.name for t in tools] == ["good"]
    assert [p.code for p in problems] == ["BAD_TOOL"] and "notes.txt" in problems[0].message


def test_glibc_floor_is_read_and_checked(tmp_path):
    from debox_kit.catalog import ToolsSource, get_tool
    from debox_kit.errors import InvalidInput

    tool = get_tool(ToolsSource(Path(__file__).parents[1] / "tools", "override"), "kafka")
    assert tool.glibc == "2.28"
    folder = tmp_path / "bad"
    folder.mkdir()
    (folder / ".env").write_text("")
    (folder / "bad.py").write_text("")
    (folder / "pyproject.toml").write_text(
        '[project]\nname = "x"\n[tool.kit]\nscript = "bad.py"\nglibc = "2.x"\n'
    )
    with pytest.raises(InvalidInput):
        get_tool(ToolsSource(tmp_path, "override"), "bad")


def _make_util(root: Path, name: str, *, shape: str | None = "oneshot", kind="utility") -> Path:
    path = root / name
    path.mkdir(parents=True)
    extra = f'shape = "{shape}"\n' if shape else ""
    (path / "pyproject.toml").write_text(
        f'[project]\nname = "kit-{name}"\n[tool.kit]\ntitle = "U"\nsummary = "S"\n'
        f'engine = "dev"\nscript = "{name}.py"\nkind = "{kind}"\n{extra}'
    )
    (path / ".env").write_text("")
    (path / f"{name}.py").write_text("")
    return path


def test_utils_folder_is_listed_with_kind_and_shape(make_tool, tmp_path):
    make_tool()
    _make_util(tmp_path / "utils", "uuidulid")
    src = ToolsSource(tmp_path / "tools", "checkout", tmp_path / "utils")
    tools = {t.name: t for t in list_tools(src)}
    assert (tools["demo"].kind, tools["demo"].shape) == ("tool", None)
    assert (tools["uuidulid"].kind, tools["uuidulid"].shape) == ("utility", "oneshot")
    assert get_tool(src, "uuidulid").path == tmp_path / "utils" / "uuidulid"


def test_duplicate_name_across_tools_and_utils_is_a_problem(make_tool, tmp_path):
    make_tool(name="same")
    _make_util(tmp_path / "utils", "same")
    src = ToolsSource(tmp_path / "tools", "checkout", tmp_path / "utils")
    problems: list = []
    assert [t.name for t in list_tools(src, problems=problems)] == ["same"]
    assert problems[0].code == "BAD_TOOL" and "tools/ and utils/" in problems[0].message
    with pytest.raises(InvalidInput) as e:
        get_tool(src, "same")
    assert e.value.code == "BAD_TOOL"


def test_utility_in_tools_folder_is_rejected(tmp_path):
    _make_util(tmp_path / "tools", "stray")
    src = ToolsSource(tmp_path / "tools", "checkout", tmp_path / "utils")
    with pytest.raises(InvalidInput) as e:
        list_tools(src)
    assert "cannot live in tools/" in e.value.message


@pytest.mark.parametrize("shape", [None, "daemon"])
def test_bad_shape_is_rejected(tmp_path, shape):
    _make_util(tmp_path / "utils", "u", shape=shape)
    with pytest.raises(InvalidInput) as e:
        list_tools(ToolsSource(tmp_path / "utils", "override"))
    assert "shape" in e.value.message


def test_override_reads_kind_from_pyproject(make_tool, tmp_path):
    _make_util(tmp_path / "tools", "u")
    make_tool()
    kinds = {t.name: t.kind for t in list_tools(ToolsSource(tmp_path / "tools", "override"))}
    assert kinds == {"demo": "tool", "u": "utility"}


def test_checkout_source_includes_utils(tmp_path):
    repo = tmp_path / "repo"
    (repo / "toolkit" / "tools").mkdir(parents=True)
    (repo / "toolkit" / "pyproject.toml").write_text('[project]\nname = "debox-kit"\n')
    assert find_tools_dir(cwd=repo).utils == repo / "toolkit" / "utils"


def test_declared_data_file_is_accepted_and_listed(make_tool, tmp_path):
    make_tool(files={"rules.toml": "x = 1\n", "README.md": "# r\n"}, kit={"data": ["rules.toml"]})
    (tool,) = list_tools(ToolsSource(tmp_path / "tools", "override"))
    assert tool.extras == ("README.md", "rules.toml")


def test_declared_data_file_that_is_missing_is_rejected(make_tool, tmp_path):
    make_tool(kit={"data": ["rules.toml"]})
    with pytest.raises(InvalidInput) as e:
        list_tools(ToolsSource(tmp_path / "tools", "override"))
    assert e.value.code == "BAD_TOOL" and "rules.toml" in e.value.message


@pytest.mark.parametrize("name", ["sub/rules.toml", "..", ".env", "demo.py", "pyproject.toml"])
def test_data_file_names_are_checked(make_tool, tmp_path, name):
    make_tool(kit={"data": [name]})
    with pytest.raises(InvalidInput) as e:
        list_tools(ToolsSource(tmp_path / "tools", "override"))
    assert e.value.code == "BAD_TOOL"
