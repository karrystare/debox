"""Find tools and read their metadata.

A tool is a folder with exactly three files: ``.env``, one script and ``pyproject.toml``.
Its metadata lives in the ``[tool.kit]`` table of that ``pyproject.toml``.
"""

from __future__ import annotations

import importlib.resources
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from debox_kit.errors import InvalidInput

# Folders a tool may contain after it has been run in place; they never count as files.
IGNORED_DIRS = frozenset({"__pycache__", ".venv", ".python", ".uv-cache"})
# Files that running a tool in place creates; never bundled either.
IGNORED_FILES = frozenset({"uv.lock"})
# Files a tool may have besides its three; bundled when present.
OPTIONAL_FILES = ("README.md",)
_PLACEHOLDER = re.compile(r"^<[^<>]+>$")
_ENV_LINE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")

Origin = Literal["override", "checkout", "installed"]


@dataclass(frozen=True)
class Tool:
    name: str
    path: Path
    title: str
    summary: str
    engine: str
    script: str
    tags: tuple[str, ...]
    client: str | None
    dependencies: tuple[str, ...]
    # Optional files the tool has (README.md), bundled with it.
    extras: tuple[str, ...] = ()
    # Oldest glibc the Linux package supports, as "2.28"; None means manylinux2014 (2.17).
    glibc: str | None = None


@dataclass(frozen=True)
class ToolsSource:
    path: Path
    origin: Origin


@dataclass(frozen=True)
class EnvEntry:
    key: str
    value: str
    comment: str


def is_placeholder(value: str) -> bool:
    """True for an empty value or a ``<...>`` placeholder."""
    return value == "" or bool(_PLACEHOLDER.match(value))


def _is_kit_project(folder: Path) -> bool:
    pyproject = folder / "pyproject.toml"
    if not pyproject.is_file() or not (folder / "tools").is_dir():
        return False
    try:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return False
    return data.get("project", {}).get("name") == "debox-kit"


def _installed_tools_dir() -> Path:
    bundled = importlib.resources.files("debox_kit") / "tools"
    if bundled.is_dir():
        return Path(str(bundled))
    import debox_kit

    # Editable or source install: src/debox_kit/__init__.py -> toolkit/tools
    return Path(debox_kit.__file__).resolve().parents[2] / "tools"


def find_tools_dir(*, override: Path | None = None, cwd: Path | None = None) -> ToolsSource:
    """Where tools come from: an override, the debox checkout around cwd, or the install."""
    if override is not None:
        return ToolsSource(Path(override), "override")
    start = Path(cwd if cwd is not None else Path.cwd()).resolve()
    for folder in (start, *start.parents):
        for candidate in (folder, folder / "toolkit"):
            if _is_kit_project(candidate):
                return ToolsSource(candidate / "tools", "checkout")
    return ToolsSource(_installed_tools_dir(), "installed")


def _load_tool(path: Path) -> Tool:
    pyproject = path / "pyproject.toml"
    if not pyproject.is_file():
        raise InvalidInput("BAD_TOOL", f"{path.name}: pyproject.toml is missing")
    try:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise InvalidInput("BAD_TOOL", f"{path.name}: pyproject.toml is not valid TOML") from exc
    kit = data.get("tool", {}).get("kit")
    if not isinstance(kit, dict) or not kit.get("script"):
        raise InvalidInput("BAD_TOOL", f"{path.name}: pyproject.toml has no [tool.kit] script")
    script = str(kit["script"])
    expected = {".env", script, "pyproject.toml"}
    present = {
        p.name
        for p in path.iterdir()
        if not (p.is_dir() and p.name in IGNORED_DIRS) and p.name not in IGNORED_FILES
    }
    extras = tuple(f for f in OPTIONAL_FILES if f in present)
    present -= set(extras)
    if present != expected:
        extra = sorted(present - expected)
        missing = sorted(expected - present)
        detail = "; ".join(
            part
            for part in (
                f"unexpected: {', '.join(extra)}" if extra else "",
                f"missing: {', '.join(missing)}" if missing else "",
            )
            if part
        )
        raise InvalidInput(
            "BAD_TOOL",
            f"{path.name}: a tool has exactly .env, {script} and pyproject.toml ({detail})",
        )
    glibc = str(kit["glibc"]) if kit.get("glibc") else None
    if glibc is not None and not re.fullmatch(r"2\.\d{2}", glibc):
        raise InvalidInput("BAD_TOOL", f'{path.name}: [tool.kit] glibc must look like "2.28"')
    return Tool(
        name=path.name,
        path=path,
        title=str(kit.get("title", path.name)),
        summary=str(kit.get("summary", "")),
        engine=str(kit.get("engine", "")),
        script=script,
        tags=tuple(str(t) for t in kit.get("tags", [])),
        client=str(kit["client"]) if kit.get("client") else None,
        dependencies=tuple(str(d) for d in data.get("project", {}).get("dependencies", [])),
        glibc=glibc,
        extras=extras,
    )


def list_tools(source: ToolsSource, *, problems: list[InvalidInput] | None = None) -> list[Tool]:
    """Every valid tool. With ``problems``, broken tools are collected there instead of raising."""
    if not source.path.is_dir():
        return []
    tools = []
    for path in sorted(source.path.iterdir()):
        if not path.is_dir() or path.name.startswith((".", "_")):
            continue
        try:
            tools.append(_load_tool(path))
        except InvalidInput as exc:
            if problems is None:
                raise
            problems.append(exc)
    return tools


def get_tool(source: ToolsSource, name: str) -> Tool:
    path = source.path / name
    if not name or "/" in name or "\\" in name or name.startswith(".") or not path.is_dir():
        raise InvalidInput("UNKNOWN_TOOL", f"no tool named {name!r}")
    return _load_tool(path)


def _unquote(raw: str) -> str:
    """The same rules as the scripts' .env reader (toolkit/template/kit_common.py)."""
    raw = raw.strip()
    if raw.startswith("#"):
        return ""
    if raw[:1] in ("'", '"'):
        end = raw.find(raw[0], 1)
        if end > 0 and (raw[end + 1 :].strip() == "" or raw[end + 1 :].lstrip().startswith("#")):
            return raw[1:end]
    return re.split(r"\s+#", raw, maxsplit=1)[0].strip()


def env_lines_not_understood(tool: Tool) -> list[int]:
    """Line numbers in .env that are neither blank, a comment nor KEY=VALUE. The scripts
    ignore such lines, so a value there would ship unnoticed: the build refuses them."""
    bad = []
    text = (tool.path / ".env").read_text(encoding="utf-8-sig")
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and not _ENV_LINE.match(stripped):
            bad.append(number)
    return bad


def env_entries(tool: Tool) -> list[EnvEntry]:
    """The keys of the tool's ``.env``, with the comment lines directly above each one."""
    entries: list[EnvEntry] = []
    comment: list[str] = []
    for line in (tool.path / ".env").read_text(encoding="utf-8-sig").splitlines():
        stripped = line.strip()
        if not stripped:
            comment = []
        elif stripped.startswith("#"):
            comment.append(stripped.lstrip("#").strip())
        elif match := _ENV_LINE.match(stripped):
            entries.append(EnvEntry(match.group(1), _unquote(match.group(2)), " ".join(comment)))
            comment = []
    return entries
