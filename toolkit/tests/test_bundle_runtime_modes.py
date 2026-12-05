from __future__ import annotations

import os
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest

from debox_kit.bundle import build, package_pyproject, wrapper_cmd, wrapper_sh
from debox_kit.errors import InvalidInput

S_IFLNK = 0o120000

NEEDS_SYMLINKS = pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs extra rights on Windows"
)


class FakeRuntimes:
    def __init__(self, root: Path, symlinks: bool = False):
        self.root = root
        self.symlinks = symlinks
        self.calls: list[str] = []

    def uv_binary(self, target):
        self.calls.append("uv")
        p = self.root / "uv" / target / ("uv.exe" if target == "windows" else "uv")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"uv")
        return p

    def python_dir(self, target):
        self.calls.append("python")
        d = self.root / "python" / target
        real = d / "cpython-3.12.13-fake"
        (real / "bin").mkdir(parents=True, exist_ok=True)
        (real / "bin" / "python3.12").write_bytes(b"py")
        (real / "bin" / "python3.12").chmod(0o755)
        (d / ".lock").write_text("")
        (d / ".temp").mkdir(exist_ok=True)
        if self.symlinks and not (real / "bin" / "python3").is_symlink():
            (real / "bin" / "python3").symlink_to("python3.12")
            (d / "cpython-3.12-fake").symlink_to(real)  # absolute dir link, like uv makes
            (real / "bin" / "broken").symlink_to("/nowhere/at/all")
        return d

    def wheels(self, tool, target):
        self.calls.append("wheels")
        d = self.root / "wheels" / target
        d.mkdir(parents=True, exist_ok=True)
        (d / "oracledb-3.4.0-cp312-cp312-fake.whl").write_bytes(b"whl")
        return d

    def instant_client(self, target):
        self.calls.append("client")
        d = self.root / "ic" / target
        d.mkdir(parents=True, exist_ok=True)
        (d / "libclntsh.so.23.1").write_bytes(b"lib")
        return d


@pytest.fixture
def fake_runtimes(tmp_path):
    return FakeRuntimes(tmp_path / "rt")


@pytest.fixture
def fake_runtimes_with_symlink(tmp_path):
    return FakeRuntimes(tmp_path / "rt", symlinks=True)


def _mode(z, name):
    return z.getinfo(name).external_attr >> 16


def test_box_linux_contents_and_exec_bits(oracle_tool, tmp_path, fake_runtimes):
    r = build(oracle_tool, mode="box", target="linux", out_dir=tmp_path, runtimes=fake_runtimes)
    z = zipfile.ZipFile(r.path)
    names = set(z.namelist())
    assert r.path.name == "oracle-box-linux.zip" and r.run_command == "./run.sh"
    assert {
        "oracle/uv",
        "oracle/run.sh",
        "oracle/.env",
        "oracle/README.md",
        "oracle/oracle.py",
        "oracle/pyproject.toml",
    } == names
    assert _mode(z, "oracle/uv") & 0o111 and _mode(z, "oracle/run.sh") & 0o111
    assert "python" not in fake_runtimes.calls and "wheels" not in fake_runtimes.calls


def test_box_windows_uses_exe_and_cmd(oracle_tool, tmp_path, fake_runtimes):
    r = build(oracle_tool, mode="box", target="windows", out_dir=tmp_path, runtimes=fake_runtimes)
    names = set(zipfile.ZipFile(r.path).namelist())
    assert {"oracle/uv.exe", "oracle/run.cmd"} <= names and r.run_command == "run.cmd"
    assert "oracle/run.sh" not in names


def test_package_contains_python_and_wheels_and_offline_toml(oracle_tool, tmp_path, fake_runtimes):
    r = build(oracle_tool, mode="package", target="linux", out_dir=tmp_path, runtimes=fake_runtimes)
    z = zipfile.ZipFile(r.path)
    names = z.namelist()
    assert "oracle/python/cpython-3.12.13-fake/bin/python3.12" in names
    assert not any(n.endswith((".lock",)) or "/.temp" in n for n in names)
    assert any(n.startswith("oracle/wheels/") and n.endswith(".whl") for n in names)
    uv = tomllib.loads(z.read("oracle/pyproject.toml").decode())["tool"]["uv"]
    assert uv == {
        "package": False,
        "offline": True,
        "no-index": True,
        "find-links": ["wheels"],
        "python-downloads": "never",
        "environments": ["sys_platform == 'linux'"],
    }
    assert z.read("oracle/.env") == (oracle_tool.path / ".env").read_bytes()


def test_source_pyproject_untouched(oracle_tool, tmp_path, fake_runtimes):
    before = (oracle_tool.path / "pyproject.toml").read_bytes()
    build(oracle_tool, mode="package", target="linux", out_dir=tmp_path, runtimes=fake_runtimes)
    assert (oracle_tool.path / "pyproject.toml").read_bytes() == before


def test_package_pyproject_adds_section_when_missing():
    out = tomllib.loads(package_pyproject('[project]\nname = "x"\n'))
    assert out["tool"]["uv"]["offline"] is True and out["project"]["name"] == "x"


def test_with_client_adds_instantclient_and_env_hint(oracle_tool, tmp_path, fake_runtimes):
    r = build(
        oracle_tool,
        mode="package",
        target="windows",
        out_dir=tmp_path,
        runtimes=fake_runtimes,
        with_client=True,
    )
    z = zipfile.ZipFile(r.path)
    assert "oracle/instantclient/libclntsh.so.23.1" in z.namelist()
    env = z.read("oracle/.env").decode()
    assert "# ORACLE_CLIENT_LIB_DIR=./instantclient" in env and "# ORACLE_MODE=thick" in env


def test_box_and_package_need_target(oracle_tool, tmp_path, fake_runtimes, monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    with pytest.raises(InvalidInput) as e:
        build(oracle_tool, mode="box", out_dir=tmp_path, runtimes=fake_runtimes)
    assert e.value.code == "TARGET_REQUIRED"


def test_default_target_is_current_os(oracle_tool, tmp_path, fake_runtimes, monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    r = build(oracle_tool, mode="box", out_dir=tmp_path, runtimes=fake_runtimes)
    assert r.target == "linux" and r.path.name == "oracle-box-linux.zip"


def test_linux_wrapper_puts_bundled_client_on_library_path():
    sh = wrapper_sh("oracle.py", "package")
    assert 'if [ -d "$here/instantclient" ]' in sh
    assert 'LD_LIBRARY_PATH="$here/instantclient${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"' in sh


def test_wrappers_quote_paths():
    sh, cmd = wrapper_sh("oracle.py", "package"), wrapper_cmd("oracle.py", "package")
    assert 'uv="$here/uv"' in sh and 'UV_PYTHON_INSTALL_DIR="$here/python"' in sh
    assert "UV_OFFLINE=1" in sh and '"$here/oracle.py"' in sh
    assert '"%HERE%uv.exe"' in cmd and 'set "UV_PYTHON_INSTALL_DIR=%HERE%python"' in cmd
    assert '--project "%HERE%."' in cmd and "cd /d" not in cmd  # works from \\server\share
    assert "\r\n" in cmd
    box = wrapper_sh("oracle.py", "box")
    assert 'UV_PYTHON_INSTALL_DIR="$here/.python"' in box and "UV_OFFLINE" not in box
    # box must use its own Python download, never one already on the machine
    assert "UV_PYTHON_PREFERENCE=only-managed" in box
    # the same Python minor version that package mode bundles
    assert "UV_PYTHON=3.12" in box and 'set "UV_PYTHON=3.12"' in wrapper_cmd("oracle.py", "box")
    assert 'set "UV_PYTHON_PREFERENCE=only-managed"' in wrapper_cmd("oracle.py", "box")


@NEEDS_SYMLINKS
def test_linux_package_keeps_relative_links_only(oracle_tool, tmp_path, fake_runtimes_with_symlink):
    r = build(
        oracle_tool,
        mode="package",
        target="linux",
        out_dir=tmp_path,
        runtimes=fake_runtimes_with_symlink,
    )
    z = zipfile.ZipFile(r.path)
    links = {
        i.filename: z.read(i).decode()
        for i in z.infolist()
        if ((i.external_attr >> 16) & 0o170000) == S_IFLNK
    }
    assert links == {
        "oracle/python/cpython-3.12.13-fake/bin/python3": "python3.12",
        "oracle/python/cpython-3.12-fake": "cpython-3.12.13-fake",
    }


@NEEDS_SYMLINKS
def test_windows_package_has_no_link_entries(oracle_tool, tmp_path, fake_runtimes_with_symlink):
    r = build(
        oracle_tool,
        mode="package",
        target="windows",
        out_dir=tmp_path,
        runtimes=fake_runtimes_with_symlink,
    )
    z = zipfile.ZipFile(r.path)
    assert not any(((i.external_attr >> 16) & 0o170000) == S_IFLNK for i in z.infolist())
    assert z.read("oracle/python/cpython-3.12.13-fake/bin/python3") == b"py"


def test_progress_messages(oracle_tool, tmp_path, fake_runtimes):
    seen: list[str] = []
    build(
        oracle_tool,
        mode="package",
        target="linux",
        out_dir=tmp_path,
        runtimes=fake_runtimes,
        progress=seen.append,
    )
    assert any("uv" in s for s in seen) and any("Python" in s for s in seen)


def test_failed_runtime_leaves_no_zip(oracle_tool, tmp_path, fake_runtimes):
    def boom(target):
        raise RuntimeError("network down")

    fake_runtimes.python_dir = boom
    with pytest.raises(RuntimeError):
        build(oracle_tool, mode="package", target="linux", out_dir=tmp_path, runtimes=fake_runtimes)
    assert os.listdir(tmp_path) == [] or not any(tmp_path.glob("*.zip*"))


def test_uncommented_client_block_turns_on_thick_mode(oracle_tool, tmp_path, fake_runtimes):
    import importlib.util

    r = build(
        oracle_tool,
        mode="package",
        target="linux",
        out_dir=tmp_path,
        runtimes=fake_runtimes,
        with_client=True,
    )
    env_text = zipfile.ZipFile(r.path).read("oracle/.env").decode()
    env_text = env_text.replace("# ORACLE_MODE=thick", "ORACLE_MODE=thick").replace(
        "# ORACLE_CLIENT_LIB_DIR=", "ORACLE_CLIENT_LIB_DIR="
    )
    env_file = tmp_path / ".env"
    env_file.write_text(env_text)
    spec = importlib.util.spec_from_file_location("oracle_tool_b", oracle_tool.path / "oracle.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["oracle_tool_b"] = module  # dataclasses look the module up while loading
    spec.loader.exec_module(module)
    env: dict[str, str] = {}
    module.load_env(env_file, env)
    assert env["ORACLE_MODE"] == "thick" and env["ORACLE_CLIENT_LIB_DIR"] == "./instantclient"


@pytest.mark.parametrize(("target", "marker"), [("linux", "linux"), ("windows", "win32")])
def test_package_pyproject_limits_resolution_to_target(target, marker):
    out = tomllib.loads(package_pyproject('[project]\nname = "x"\n', target))
    assert out["tool"]["uv"]["environments"] == [f"sys_platform == '{marker}'"]


def test_wrappers_check_uv_and_handle_read_only_folders():
    deps = ("psycopg[binary]>=3.2,<4",)
    sh = wrapper_sh("postgres.py", "package", deps, "postgres")
    assert '"$uv" --version' in sh and "exit 4" in sh
    assert 'if [ -w "$here" ]' in sh and "--no-project --with 'psycopg[binary]>=3.2,<4'" in sh
    assert 'UV_FIND_LINKS="$here/wheels"' in sh and '--project "$here"' in sh
    cmd = wrapper_cmd("postgres.py", "box", deps, "postgres")
    assert ":readonly" in cmd and '--with "psycopg[binary]>=3.2,<4"' in cmd
    assert "Unblock" in cmd and "UV_FIND_LINKS" not in cmd


def test_wrapper_sh_is_valid_shell(tmp_path):
    import shutil
    import subprocess

    if not shutil.which("sh"):
        pytest.skip("no sh")
    script = tmp_path / "run.sh"
    script.write_text(wrapper_sh("a.py", "box", ("x>=1", "it's<2"), "a"))
    assert subprocess.run(["sh", "-n", str(script)], check=False).returncode == 0
