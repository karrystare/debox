"""Find tools and utilities and read their metadata.

A tool is a folder with exactly three files: ``.env``, one script and ``pyproject.toml``, plus
an optional ``README.md``, the data files ``[tool.kit] data`` declares (shipped with it), and
an optional ``tests/`` folder, which is never bundled.
Its metadata lives in the ``[tool.kit]`` table of that ``pyproject.toml``. Connection checks
live in ``tools/``; utilities (``kind = "utility"``) live in the sibling ``utils/`` folder and
are fetched the same way.
"""

from __future__ import annotations

import importlib.resources
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from debox_kit.errors import InvalidInput

# Folders that never count as files and are never bundled: what running a tool in place
# creates, and the tool's own tests (tests/), which stay in the source tree.
IGNORED_DIRS = frozenset({"__pycache__", ".venv", ".python", ".uv-cache", "tests"})
# Files that running a tool in place creates; never bundled either.
IGNORED_FILES = frozenset({"uv.lock"})
# Files a tool may have besides its three; bundled when present.
OPTIONAL_FILES = ("README.md",)
_PLACEHOLDER = re.compile(r"^<[^<>]+>$")
_ENV_LINE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")

Origin = Literal["override", "checkout", "installed"]
KINDS = ("tool", "utility")
SHAPES = ("check", "oneshot", "server")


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
    # "tool" (a connection check) or "utility"; utilities also have a shape.
    kind: str = "tool"
    shape: str | None = None


@dataclass(frozen=True)
class ToolsSource:
    path: Path
    origin: Origin
    # The utilities folder next to ``path``; None when only one folder is read (--tools-dir).
    utils: Path | None = None

    def folders(self) -> list[tuple[Path, str | None]]:
        """(folder, the kind it must hold); None means any kind (an override folder)."""
        if self.origin == "override":
            return [(self.path, None)]
        found: list[tuple[Path, str | None]] = [(self.path, "tool")]
        if self.utils is not None:
            found.append((self.utils, "utility"))
        return found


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
                return ToolsSource(candidate / "tools", "checkout", candidate / "utils")
    tools = _installed_tools_dir()
    return ToolsSource(tools, "installed", tools.parent / "utils")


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
    data_files = _data_files(path, kit, script)
    expected = {".env", script, "pyproject.toml", *data_files}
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
    kind = str(kit.get("kind", "tool"))
    if kind not in KINDS:
        raise InvalidInput("BAD_TOOL", f"{path.name}: [tool.kit] kind must be tool or utility")
    shape = str(kit["shape"]) if kit.get("shape") else None
    if kind == "utility" and shape not in SHAPES:
        raise InvalidInput(
            "BAD_TOOL", f"{path.name}: a utility needs [tool.kit] shape = check, oneshot or server"
        )
    if kind == "tool" and shape is not None:
        raise InvalidInput("BAD_TOOL", f"{path.name}: only utilities have a shape")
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
        extras=extras + data_files,
        kind=kind,
        shape=shape,
    )


def _data_files(path: Path, kit: dict, script: str) -> tuple[str, ...]:
    """Files declared in ``[tool.kit] data``: plain names in the folder, shipped with it."""
    declared = kit.get("data", [])
    if not isinstance(declared, list) or not all(isinstance(d, str) for d in declared):
        raise InvalidInput("BAD_TOOL", f"{path.name}: [tool.kit] data must be a list of names")
    reserved = {".env", script, "pyproject.toml", *OPTIONAL_FILES}
    for name in declared:
        if name in reserved or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.\-]*", name):
            raise InvalidInput("BAD_TOOL", f"{path.name}: [tool.kit] data cannot name {name!r}")
        if not (path / name).is_file():
            raise InvalidInput("BAD_TOOL", f"{path.name}: data file {name} is missing")
    return tuple(dict.fromkeys(declared))


def _load_in(path: Path, expected: str | None) -> Tool:
    tool = _load_tool(path)
    if expected is not None and tool.kind != expected:
        where = "tools/" if expected == "tool" else "utils/"
        raise InvalidInput("BAD_TOOL", f"{path.name}: a {tool.kind} cannot live in {where}")
    return tool


def list_tools(source: ToolsSource, *, problems: list[InvalidInput] | None = None) -> list[Tool]:
    """Every valid tool. With ``problems``, broken tools are collected there instead of raising."""
    tools: dict[str, Tool] = {}

    def problem(exc: InvalidInput) -> None:
        if problems is None:
            raise exc
        problems.append(exc)

    for folder, expected in source.folders():
        if not folder.is_dir():
            continue
        for path in sorted(folder.iterdir()):
            if not path.is_dir() or path.name.startswith((".", "_")):
                continue
            try:
                tool = _load_in(path, expected)
            except InvalidInput as exc:
                problem(exc)
                continue
            if tool.name in tools:
                problem(
                    InvalidInput(
                        "BAD_TOOL",
                        f"{tool.name}: the name is used in both tools/ and utils/; rename one",
                    )
                )
                continue
            tools[tool.name] = tool
    return sorted(tools.values(), key=lambda t: t.name)


def get_tool(source: ToolsSource, name: str) -> Tool:
    if not name or "/" in name or "\\" in name or name.startswith("."):
        raise InvalidInput("UNKNOWN_TOOL", f"no tool named {name!r}")
    found = [(folder / name, kind) for folder, kind in source.folders() if (folder / name).is_dir()]
    if not found:
        raise InvalidInput("UNKNOWN_TOOL", f"no tool named {name!r}")
    if len(found) > 1:
        raise InvalidInput(
            "BAD_TOOL", f"{name}: the name is used in both tools/ and utils/; rename one"
        )
    return _load_in(*found[0])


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
