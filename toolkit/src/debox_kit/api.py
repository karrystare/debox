"""The library facade. The ``kit`` CLI and debox's ``toolkit.*`` handlers both call this.

Every function returns a JSON-ready dict and raises ``KitError`` for expected failures.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from debox_kit.bundle import MODES, TARGETS, build, git_state, run_command
from debox_kit.catalog import (
    Tool,
    ToolsSource,
    env_entries,
    find_tools_dir,
    get_tool,
)
from debox_kit.catalog import list_tools as _list_tools
from debox_kit.errors import InvalidInput
from debox_kit.runtimes import RuntimeProvider


def _source(tools_dir: Path | None, cwd: Path | None) -> ToolsSource:
    return find_tools_dir(override=tools_dir, cwd=cwd)


def _source_dict(source: ToolsSource) -> dict[str, str]:
    return {"path": str(source.path), "origin": source.origin}


def _summary(tool: Tool) -> dict[str, Any]:
    return {
        "name": tool.name,
        "title": tool.title,
        "summary": tool.summary,
        "engine": tool.engine,
        "tags": list(tool.tags),
    }


def list_tools(*, tools_dir: Path | None = None, cwd: Path | None = None) -> dict[str, Any]:
    source = _source(tools_dir, cwd)
    problems: list[InvalidInput] = []
    tools = _list_tools(source, problems=problems)
    return {
        "source": _source_dict(source),
        "tools": [_summary(t) for t in tools],
        "problems": [{"code": p.code, "message": p.message} for p in problems],
    }


def show_tool(
    name: str,
    *,
    file: str | None = None,
    tools_dir: Path | None = None,
    cwd: Path | None = None,
) -> dict[str, Any]:
    source = _source(tools_dir, cwd)
    tool = get_tool(source, name)
    files = [".env", tool.script, "pyproject.toml"]
    commit, dirty = git_state(tool.path)
    data: dict[str, Any] = {
        "source": _source_dict(source),
        # Where a fetched zip would come from: the commit, and whether the tool has local edits.
        "provenance": {"commit": commit, "dirty": dirty},
        **_summary(tool),
        "client": tool.client,
        "dependencies": list(tool.dependencies),
        "files": files,
        # Keys and their comments only: values may be placeholders today and secrets tomorrow.
        "env": [{"key": e.key, "comment": e.comment} for e in env_entries(tool)],
        "run": {
            "slim": run_command(tool, "slim", None),
            "box": {t: run_command(tool, "box", t) for t in TARGETS},
            "package": {t: run_command(tool, "package", t) for t in TARGETS},
        },
    }
    if file is not None:
        if file not in files:
            raise InvalidInput("UNKNOWN_FILE", f"{name} has no file {file!r}; one of {files}")
        data["content"] = (tool.path / file).read_text(encoding="utf-8")
    return data


def fetch_tool(
    name: str,
    *,
    mode: str = "slim",
    target: str | None = None,
    out_dir: Path | None = None,
    force: bool = False,
    with_client: bool = False,
    tools_dir: Path | None = None,
    cwd: Path | None = None,
    runtimes: RuntimeProvider | None = None,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    if mode not in MODES:
        raise InvalidInput("BAD_MODE", f"mode must be one of {', '.join(MODES)}")
    if target is not None and target not in TARGETS:
        raise InvalidInput("BAD_TARGET", f"target must be one of {', '.join(TARGETS)}")
    base = Path(cwd) if cwd is not None else Path.cwd()
    out = Path(out_dir) if out_dir is not None else Path("dist")
    if not out.is_absolute():
        out = base / out
    tool = get_tool(_source(tools_dir, cwd), name)
    result = build(
        tool,
        mode=mode,  # type: ignore[arg-type]
        target=target,  # type: ignore[arg-type]
        out_dir=out,
        force=force,
        with_client=with_client,
        runtimes=runtimes,
        progress=progress,
    )
    return result.to_dict()
