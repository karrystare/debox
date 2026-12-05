from __future__ import annotations

from pathlib import Path

import pytest

TOOLKIT_DIR = Path(__file__).resolve().parents[1]
TOOLS_DIR = TOOLKIT_DIR / "tools"

DEFAULT_KIT = {
    "title": "Demo",
    "summary": "A demo tool.",
    "engine": "demo",
    "script": "demo.py",
    "tags": [],
}


def _toml_value(value: object) -> str:
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    return '"' + str(value) + '"'


@pytest.fixture
def make_tool(tmp_path):
    def make(
        name: str = "demo", files: dict[str, str] | None = None, kit: dict | None = None
    ) -> Path:
        meta = dict(DEFAULT_KIT, **(kit or {}))
        path = tmp_path / "tools" / name
        path.mkdir(parents=True)
        body = "\n".join(f"{k} = {_toml_value(v)}" for k, v in meta.items())
        (path / "pyproject.toml").write_text(
            f'[project]\nname = "kit-{name}"\nversion = "0.1.0"\n'
            f'requires-python = ">=3.12"\ndependencies = []\n\n'
            f"[tool.uv]\npackage = false\n\n[tool.kit]\n{body}\n"
        )
        (path / ".env").write_text("# A value\nDEMO_VALUE=<value>\n")
        (path / meta["script"]).write_text("print('demo')\n")
        for rel, text in (files or {}).items():
            (path / rel).write_text(text)
        return path

    return make


@pytest.fixture
def oracle_tool():
    from debox_kit.catalog import find_tools_dir, get_tool

    return get_tool(find_tools_dir(cwd=Path(__file__).parent), "oracle")


@pytest.fixture
def make_tool_in_git_repo(tmp_path, make_tool):
    import shutil
    import subprocess

    from debox_kit.catalog import ToolsSource, get_tool

    if shutil.which("git") is None:
        pytest.skip("git is not installed")

    def make():
        path = make_tool()
        git = ["git", "-C", str(tmp_path)]
        subprocess.run([*git, "init", "-q", "--object-format=sha256"], check=True)
        subprocess.run([*git, "add", "."], check=True)
        subprocess.run(
            [*git, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "t"],
            check=True,
        )
        return get_tool(ToolsSource(path.parent, "override"), path.name)

    return make


@pytest.fixture(autouse=True)
def _no_proxy_env(monkeypatch):
    """Tools check the proxy from the environment; tests must not depend on the runner's."""
    for name in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    monkeypatch.setattr("urllib.request.getproxies_registry", lambda: {}, raising=False)
