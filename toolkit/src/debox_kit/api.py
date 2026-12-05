"""The library facade. The ``kit`` CLI and debox's ``toolkit.*`` handlers both call this.

Every function returns a JSON-ready dict and raises ``KitError`` for expected failures.
"""

from __future__ import annotations

import contextlib
import shutil
import subprocess
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from debox_kit.bundle import MODES, TARGETS, build, git_state, run_command, sha256_file
from debox_kit.catalog import (
    _ENV_LINE,
    KINDS,
    Tool,
    ToolsSource,
    _unquote,
    env_entries,
    find_tools_dir,
    get_tool,
    is_placeholder,
)
from debox_kit.catalog import list_tools as _list_tools
from debox_kit.errors import InvalidInput, KitError
from debox_kit.runtimes import RuntimeProvider, default_cache_dir


def _source(tools_dir: Path | None, cwd: Path | None) -> ToolsSource:
    return find_tools_dir(override=tools_dir, cwd=cwd)


def _source_dict(source: ToolsSource) -> dict[str, str]:
    data = {"path": str(source.path), "origin": source.origin}
    if source.utils is not None:
        data["utils"] = str(source.utils)
    return data


def _summary(tool: Tool) -> dict[str, Any]:
    return {
        "name": tool.name,
        "title": tool.title,
        "summary": tool.summary,
        "engine": tool.engine,
        "tags": list(tool.tags),
        "kind": tool.kind,
        "shape": tool.shape,
    }


def _check_kind(kind: str | None) -> None:
    if kind is not None and kind not in KINDS:
        raise InvalidInput("BAD_KIND", f"kind must be one of {', '.join(KINDS)}")


def list_tools(
    *,
    tools_dir: Path | None = None,
    cwd: Path | None = None,
    tag: str | None = None,
    engine: str | None = None,
    kind: str | None = None,
) -> dict[str, Any]:
    _check_kind(kind)
    source = _source(tools_dir, cwd)
    problems: list[InvalidInput] = []
    tools = _list_tools(source, problems=problems)
    if tag:
        tools = [t for t in tools if tag.lower() in (x.lower() for x in t.tags)]
    if engine:
        tools = [t for t in tools if t.engine.lower() == engine.lower()]
    if kind:
        tools = [t for t in tools if t.kind == kind]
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
    files = [".env", tool.script, "pyproject.toml", *tool.extras]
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


# -- several tools at once -------------------------------------------------------------


def fetch_tools(
    names: list[str],
    *,
    all_tools: bool = False,
    kind: str | None = None,
    tools_dir: Path | None = None,
    cwd: Path | None = None,
    progress: Callable[[str], None] | None = None,
    **options: Any,
) -> dict[str, Any]:
    """Fetch each tool in turn. One failure does not stop the others; it is reported.

    With ``all_tools``, every tool and utility (or only one ``kind``)."""
    _check_kind(kind)
    if all_tools:
        listed = list_tools(tools_dir=tools_dir, cwd=cwd, kind=kind)
        names = [t["name"] for t in listed["tools"]]
    if not names:
        raise InvalidInput("MISSING_NAME", "name at least one tool, or use --all")
    results, errors = [], []
    for name in names:
        if progress:
            progress(f"== {name}")
        try:
            results.append(
                fetch_tool(name, tools_dir=tools_dir, cwd=cwd, progress=progress, **options)
            )
        except KitError as exc:
            errors.append({"tool": name, "code": exc.code, "message": exc.message})
    return {"results": results, "errors": errors}


# -- verify a fetched zip --------------------------------------------------------------


def _comment_fields(comment: str) -> dict[str, str]:
    fields = {}
    for part in comment.split():
        key, sep, value = part.partition("=")
        if sep:
            fields[key] = value
        elif part.startswith("kit:"):
            fields["tool"] = part[4:]
    return fields


def verify_zip(
    path: Path, *, tools_dir: Path | None = None, cwd: Path | None = None
) -> dict[str, Any]:
    """Check a fetched zip: its checksum file, that its .env holds placeholders only, and
    whether the tool's source has changed since (a stale zip)."""
    path = Path(path)
    if not path.is_file():
        raise InvalidInput("NO_ZIP", f"{path} does not exist")
    try:
        archive = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        raise InvalidInput("BAD_ZIP", f"{path.name} is not a zip file") from None
    problems: list[str] = []
    with archive:
        fields = _comment_fields(archive.comment.decode("utf-8", "replace"))
        tool_name = fields.get("tool")
        if not tool_name:
            raise InvalidInput("NOT_A_KIT_ZIP", f"{path.name} was not written by kit fetch")
        members = {n.split("/", 1)[1]: n for n in archive.namelist() if "/" in n}
        env_text = archive.read(members[".env"]).decode("utf-8-sig") if ".env" in members else ""
        filled = [
            m.group(1)
            for line in env_text.splitlines()
            if (m := _ENV_LINE.match(line.strip())) and not line.strip().startswith("#")
            and not is_placeholder(_unquote(m.group(2)))
        ]  # fmt: skip
        if filled:
            problems.append(f".env has real values for {', '.join(filled)}")
        sums = path.with_name(path.name + ".sha256")
        checksum = None
        if sums.is_file():
            expected = sums.read_text(encoding="utf-8").split()[0]
            checksum = expected == sha256_file(path)
            if not checksum:
                problems.append("the zip does not match its .sha256 file")
        changed: list[str] | None = None
        current_commit = None
        try:
            tool = get_tool(_source(tools_dir, cwd), tool_name)
        except KitError:
            tool = None
        if tool is not None:
            changed = []
            for name in (".env", tool.script, *tool.extras):
                inside = members.get(name)
                data = archive.read(inside) if inside else None
                source = (tool.path / name).read_bytes()
                # --with-client appends a commented block to .env; that is not a change.
                same = data == source or (
                    name == ".env" and data is not None and data.startswith(source.rstrip(b"\n"))
                )
                if not same:
                    changed.append(name)
            current_commit, _ = git_state(tool.path)
    stale = bool(changed)
    if stale:
        problems.append(f"stale: {', '.join(changed or [])} changed since the zip was built")
    return {
        "path": str(path),
        "tool": tool_name,
        "mode": fields.get("mode"),
        "target": None if fields.get("target") in (None, "-") else fields.get("target"),
        "commit": None if fields.get("commit") in (None, "-") else fields.get("commit"),
        "dirty": fields.get("dirty") == "true",
        "kit": fields.get("kit"),
        "checksum_ok": checksum,
        "stale": stale if changed is not None else None,
        "changed_files": changed or [],
        "current_commit": current_commit,
        "problems": problems,
        "ok": not problems,
    }


# -- cache and doctor ------------------------------------------------------------------


CACHE_PARTS = ("uv", "python", "wheels", "instantclient")


def _size(path: Path) -> int:
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file() and not p.is_symlink())


def cache_info() -> dict[str, Any]:
    root = default_cache_dir()
    parts = []
    for name in CACHE_PARTS:
        folder = root / name
        entries = sorted(p.name for p in folder.iterdir()) if folder.is_dir() else []
        parts.append(
            {"name": name, "entries": entries, "bytes": _size(folder) if folder.is_dir() else 0}
        )
    return {"path": str(root), "parts": parts, "bytes": sum(p["bytes"] for p in parts)}


def cache_clean(what: str = "all") -> dict[str, Any]:
    if what != "all" and what not in CACHE_PARTS:
        raise InvalidInput("BAD_CACHE_PART", f"what must be all or one of {', '.join(CACHE_PARTS)}")
    root = default_cache_dir()
    removed = 0
    for name in CACHE_PARTS if what == "all" else (what,):
        folder = root / name
        if folder.is_dir():
            removed += _size(folder)
            shutil.rmtree(folder)
    return {"path": str(root), "removed": what, "bytes": removed}


DOCTOR_URLS = (
    ("PyPI", "https://pypi.org/simple/pip/"),
    ("GitHub releases (uv)", "https://github.com/astral-sh/uv/releases"),
    ("Python builds", "https://github.com/astral-sh/python-build-standalone/releases"),
)


def _reach(url: str, timeout: float) -> str:
    try:
        request = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            return f"ok ({response.status})"
    except urllib.error.HTTPError as exc:
        return f"ok ({exc.code})" if exc.code < 500 else f"error ({exc.code})"
    except OSError as exc:
        return f"error ({type(exc).__name__})"


def doctor(
    *, tools_dir: Path | None = None, cwd: Path | None = None, network: bool = True
) -> dict[str, Any]:
    """What kit fetch needs: uv, git, a writable cache, the network (or a proxy)."""
    checks: list[dict[str, str]] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "status": "ok" if ok else "problem", "detail": detail})

    uv = shutil.which("uv")
    version = ""
    if uv:
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            version = subprocess.run(
                [uv, "--version"], capture_output=True, text=True, timeout=10
            ).stdout.strip()
    add("uv", bool(uv), version or "not on PATH; box and package fetches download their own")
    add("git", bool(shutil.which("git")), "records the commit in each zip")
    root = default_cache_dir()
    try:
        root.mkdir(parents=True, exist_ok=True)
        probe = root / ".doctor"
        probe.write_text("ok")
        probe.unlink()
        add("cache", True, str(root))
    except OSError as exc:
        add("cache", False, f"{root} is not writable ({type(exc).__name__}); set DEBOX_KIT_CACHE")
    proxies = {k: v for k, v in urllib.request.getproxies().items() if k in ("http", "https")}
    add("proxy", True, ", ".join(f"{k}: {_hide_login(v)}" for k, v in proxies.items()) or "none")
    source = _source(tools_dir, cwd)
    listed = list_tools(tools_dir=tools_dir, cwd=cwd)
    utilities = sum(1 for t in listed["tools"] if t["kind"] == "utility")
    add(
        "tools",
        not listed["problems"],
        f"{len(listed['tools']) - utilities} tools and {utilities} utilities "
        f"from {source.path.parent if source.utils else source.path} ({source.origin})"
        + (f", {len(listed['problems'])} broken" if listed["problems"] else ""),
    )
    if network:
        for name, url in DOCTOR_URLS:
            result = _reach(url, 10.0)
            add(name, result.startswith("ok"), result)
    return {"ok": all(c["status"] == "ok" for c in checks), "checks": checks}


def _hide_login(url: str) -> str:
    parts = urlsplit(url)
    if parts.password:
        return url.replace(parts.password, "***")
    return url
