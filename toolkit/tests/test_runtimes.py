from __future__ import annotations

import hashlib
import io
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

from debox_kit.errors import ExecutionFailed
from debox_kit.runtimes import DownloadingRuntimes, default_cache_dir

NEEDS_SYMLINKS = pytest.mark.skipif(
    sys.platform == "win32", reason="creating symlinks needs extra rights on Windows"
)


def _uv_archive(url: str) -> bytes:
    if url.endswith(".zip"):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("uv.exe", b"MZ fake uv")
        return buf.getvalue()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        data = b"#!/bin/sh\necho fake uv\n"
        info = tarfile.TarInfo("uv-x86_64-unknown-linux-gnu/uv")
        info.size, info.mode = len(data), 0o755
        t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class FakeFetch:
    def __init__(self, valid: bool = True, payloads: dict[str, bytes] | None = None):
        self.valid = valid
        self.payloads = payloads or {}
        self.calls: list[str] = []

    def __call__(self, url: str, dest: Path) -> None:
        self.calls.append(url)
        if url in self.payloads:
            dest.write_bytes(self.payloads[url])
        elif url.endswith(".sha256"):
            digest = hashlib.sha256(_uv_archive(url[: -len(".sha256")])).hexdigest()
            if not self.valid:
                digest = "0" * 64
            dest.write_text(f"{digest}  {url.rsplit('/', 1)[-1][: -len('.sha256')]}\n")
        else:
            dest.write_bytes(_uv_archive(url))


class RecordRun:
    def __init__(self):
        self.calls: list[list[str]] = []

    def __call__(self, cmd: list[str]) -> None:
        self.calls.append([str(c) for c in cmd])
        if "compile" in cmd:
            Path(cmd[cmd.index("-o") + 1]).write_text("oracledb==3.4.0\n")
        if "--install-dir" in cmd:
            d = Path(cmd[cmd.index("--install-dir") + 1]) / "cpython-3.12.13-fake"
            d.mkdir(parents=True, exist_ok=True)
            (d / "python").write_text("fake")
        if "-d" in cmd:
            d = Path(cmd[cmd.index("-d") + 1])
            d.mkdir(parents=True, exist_ok=True)
            (d / "oracledb-3.4.0-cp312-cp312-manylinux2014_x86_64.whl").write_bytes(b"whl")


def no_fetch(url, dest):  # pragma: no cover - must not be called
    raise AssertionError(f"unexpected download: {url}")


def test_cache_dir_env_override(monkeypatch, tmp_path):
    monkeypatch.setenv("DEBOX_KIT_CACHE", str(tmp_path))
    assert default_cache_dir() == tmp_path


def test_uv_binary_downloads_once_and_verifies_checksum(tmp_path):
    fetch = FakeFetch()
    rt = DownloadingRuntimes(tmp_path, fetch=fetch, run=RecordRun(), uv_sha256={})
    p1 = rt.uv_binary("linux")
    p2 = rt.uv_binary("linux")
    assert p1 == p2 and p1.name == "uv" and p1.read_bytes().startswith(b"#!/bin/sh")
    assert len(fetch.calls) == 2  # archive + .sha256, once


def test_uv_binary_windows_is_exe(tmp_path):
    rt = DownloadingRuntimes(tmp_path, fetch=FakeFetch(), run=RecordRun(), uv_sha256={})
    assert rt.uv_binary("windows").name == "uv.exe"


def test_uv_binary_checksum_mismatch(tmp_path):
    rt = DownloadingRuntimes(tmp_path, fetch=FakeFetch(valid=False), run=RecordRun(), uv_sha256={})
    with pytest.raises(ExecutionFailed) as e:
        rt.uv_binary("windows")
    assert e.value.code == "CHECKSUM_MISMATCH"
    assert not any(tmp_path.rglob("uv.exe"))


def test_python_dir_uses_uv_python_install(tmp_path, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/uv")
    run = RecordRun()
    rt = DownloadingRuntimes(tmp_path, fetch=no_fetch, run=run)
    d = rt.python_dir("windows")
    assert run.calls[0][1:4] == ["python", "install", "cpython-3.12.13-windows-x86_64-none"]
    assert "--install-dir" in run.calls[0] and any(d.iterdir())
    rt.python_dir("windows")
    assert len(run.calls) == 1  # cached


def test_wheels_resolve_for_target_platform(tmp_path, oracle_tool, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")
    run = RecordRun()
    rt = DownloadingRuntimes(tmp_path, fetch=no_fetch, run=run)
    d = rt.wheels(oracle_tool, "linux")
    flat = " ".join(" ".join(c) for c in run.calls)
    assert "--python-platform x86_64-manylinux2014" in flat
    assert "--platform manylinux2014_x86_64" in flat and "--only-binary=:all:" in flat
    assert [p.suffix for p in d.iterdir()] == [".whl"]


def test_wheels_honour_a_tool_glibc_floor(tmp_path, oracle_tool, monkeypatch):
    import dataclasses

    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")
    run = RecordRun()
    rt = DownloadingRuntimes(tmp_path, fetch=no_fetch, run=run)
    rt.wheels(dataclasses.replace(oracle_tool, glibc="2.28"), "linux")
    flat = " ".join(" ".join(c) for c in run.calls)
    assert "--python-platform x86_64-manylinux_2_28" in flat
    assert "--platform manylinux_2_28_x86_64 --platform manylinux2014_x86_64" in flat


def test_instant_client_licence_notice_shown_once(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("META-INF/MANIFEST.MF", "x")
        z.writestr("instantclient_23_9/libclntsh.so", "lib")
        z.writestr("instantclient_23_9/BASIC_LITE_LICENSE", "licence")
    payload = buf.getvalue()
    url = "https://example.invalid/ic-linux.zip"
    notes: list[str] = []
    rt = DownloadingRuntimes(
        tmp_path,
        fetch=FakeFetch(payloads={url: payload}),
        run=RecordRun(),
        notice=notes.append,
        instant_client_sources={"linux": (url, hashlib.sha256(payload).hexdigest())},
    )
    d1 = rt.instant_client("linux")
    d2 = rt.instant_client("linux")
    assert d1 == d2 and (d1 / "libclntsh.so").is_file() and not (d1 / "META-INF").exists()
    assert len(notes) == 1 and "licen" in notes[0].lower()


@NEEDS_SYMLINKS
def test_instant_client_keeps_symlinks_and_exec_bits(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        real = zipfile.ZipInfo("ic/libclntsh.so.23.1")
        real.external_attr = 0o100755 << 16
        z.writestr(real, "lib")
        link = zipfile.ZipInfo("ic/libclntsh.so")
        link.external_attr = 0o120777 << 16
        z.writestr(link, "libclntsh.so.23.1")
    payload = buf.getvalue()
    url = "https://example.invalid/ic.zip"
    rt = DownloadingRuntimes(
        tmp_path,
        fetch=FakeFetch(payloads={url: payload}),
        run=RecordRun(),
        notice=lambda m: None,
        instant_client_sources={"linux": (url, hashlib.sha256(payload).hexdigest())},
    )
    d = rt.instant_client("linux")
    assert (d / "libclntsh.so").is_symlink() and (d / "libclntsh.so").read_text() == "lib"
    assert (d / "libclntsh.so.23.1").stat().st_mode & 0o111


def test_archive_with_escaping_entry_is_refused(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("../evil.txt", "x")
    payload = buf.getvalue()
    url = "https://example.invalid/bad.zip"
    rt = DownloadingRuntimes(
        tmp_path / "cache",
        fetch=FakeFetch(payloads={url: payload}),
        run=RecordRun(),
        notice=lambda m: None,
        instant_client_sources={"linux": (url, hashlib.sha256(payload).hexdigest())},
    )
    with pytest.raises(ExecutionFailed) as e:
        rt.instant_client("linux")
    assert e.value.code == "UNSAFE_ARCHIVE" and not (tmp_path / "evil.txt").exists()


def test_failed_python_install_does_not_poison_the_cache(tmp_path, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/uv")

    def failing(cmd):
        d = Path(cmd[cmd.index("--install-dir") + 1])
        d.mkdir(parents=True, exist_ok=True)
        (d / ".lock").write_text("")  # what a failed uv install leaves behind
        (d / ".temp").mkdir()
        raise ExecutionFailed("COMMAND_FAILED", "uv python install failed")

    rt = DownloadingRuntimes(tmp_path, fetch=no_fetch, run=failing)
    with pytest.raises(ExecutionFailed):
        rt.python_dir("linux")
    run = RecordRun()
    rt = DownloadingRuntimes(tmp_path, fetch=no_fetch, run=run)
    d = rt.python_dir("linux")
    assert len(run.calls) == 1 and any(p.name.startswith("cpython-") for p in d.iterdir())


class SdistRun:
    """Bulk download fails because ``purepkg`` has no wheel; it builds to ``built_name``."""

    def __init__(self, built_name: str):
        self.built_name = built_name
        self.calls: list[list[str]] = []
        self.built: list[str] = []

    def __call__(self, cmd: list[str]) -> None:
        cmd = [str(c) for c in cmd]
        self.calls.append(cmd)
        if "compile" in cmd:
            out = Path(cmd[cmd.index("-o") + 1])
            out.write_text("# via x\noracledb==3.4.0\npurepkg==1.0  # via oracledb\n")
        elif "download" in cmd:
            reqs = Path(cmd[cmd.index("-r") + 1]).read_text()
            if "--no-deps" not in cmd or "purepkg==1.0" in reqs:
                raise ExecutionFailed("COMMAND_FAILED", "pip download failed")
            d = Path(cmd[cmd.index("-d") + 1])
            d.mkdir(parents=True, exist_ok=True)
            (d / "oracledb-3.4.0-cp312-cp312-manylinux2014_x86_64.whl").write_bytes(b"w")
        elif "wheel" in cmd:
            self.built.append(Path(cmd[cmd.index("-r") + 1]).read_text())
            d = Path(cmd[cmd.index("-w") + 1])
            d.mkdir(parents=True, exist_ok=True)
            (d / self.built_name).write_bytes(b"w")


def test_python_key_pins_a_patch_version():
    from debox_kit.runtimes import PYTHON_KEYS

    assert all(key.startswith("cpython-3.12.") for key in PYTHON_KEYS.values())


def test_wheels_build_pure_sdist(tmp_path, oracle_tool, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")
    run = SdistRun("purepkg-1.0-py3-none-any.whl")
    d = DownloadingRuntimes(tmp_path, fetch=no_fetch, run=run).wheels(oracle_tool, "windows")
    assert sorted(p.name for p in d.iterdir()) == [
        "oracledb-3.4.0-cp312-cp312-manylinux2014_x86_64.whl",
        "purepkg-1.0-py3-none-any.whl",
    ]
    assert any("purepkg==1.0" in text for text in run.built)


def test_wheels_reject_native_sdist(tmp_path, oracle_tool, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")
    run = SdistRun("purepkg-1.0-cp312-cp312-linux_x86_64.whl")
    rt = DownloadingRuntimes(tmp_path, fetch=no_fetch, run=run)
    with pytest.raises(ExecutionFailed) as err:
        rt.wheels(oracle_tool, "linux")
    assert err.value.code == "NO_WHEEL" and "purepkg" in err.value.message


def test_wheels_for_a_tool_without_dependencies_is_an_empty_folder(tmp_path, monkeypatch):
    from debox_kit.catalog import ToolsSource, get_tool

    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")
    tool = get_tool(ToolsSource(Path(__file__).parents[1] / "tools", "override"), "sqlite")

    def run(cmd):
        cmd = [str(c) for c in cmd]
        if "compile" in cmd:
            Path(cmd[cmd.index("-o") + 1]).write_text("# no dependencies\n")
        else:
            raise AssertionError(f"unexpected command {cmd}")

    d = DownloadingRuntimes(tmp_path, fetch=no_fetch, run=run).wheels(tool, "linux")
    assert d.is_dir() and not any(d.iterdir())


def test_wheels_fall_back_to_free_resolution_for_sdist_only_dependencies(
    tmp_path, oracle_tool, monkeypatch
):
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")
    run = SdistRun("purepkg-1.0-py3-none-any.whl")
    compiles = []

    def strict_fails(cmd):
        cmd = [str(c) for c in cmd]
        if "compile" in cmd:
            compiles.append(cmd)
            if "--only-binary" in cmd:
                raise ExecutionFailed("COMMAND_FAILED", "no wheel for purepkg")
        run(cmd)

    DownloadingRuntimes(tmp_path, fetch=no_fetch, run=strict_fails).wheels(oracle_tool, "linux")
    assert ["--only-binary" in c for c in compiles] == [True, False]


def test_uv_checksum_is_pinned_not_read_from_the_release(tmp_path):
    fetch = FakeFetch()
    rt = DownloadingRuntimes(tmp_path, fetch=fetch, run=RecordRun())
    with pytest.raises(ExecutionFailed) as err:  # the fake archive is not the real uv
        rt.uv_binary("linux")
    assert err.value.code == "CHECKSUM_MISMATCH"
    assert not any(url.endswith(".sha256") for url in fetch.calls)


def test_requirement_blocks_keep_hashes(tmp_path):
    from debox_kit.runtimes import _requirement_blocks

    reqs = tmp_path / "r.txt"
    reqs.write_text(
        "# header\nfoo==1.0 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\n"
        "    # via x\nbar==2.0 ; sys_platform == 'win32' \\\n    --hash=sha256:cc\n"
    )
    blocks = _requirement_blocks(reqs)
    assert [req for req, _ in blocks] == ["foo==1.0", "bar==2.0 ; sys_platform == 'win32'"]
    assert "--hash=sha256:bb" in blocks[0][1] and "--hash=sha256:cc" in blocks[1][1]


def test_interrupted_wheel_copy_leaves_no_folder(tmp_path, oracle_tool, monkeypatch):
    import shutil

    from debox_kit import runtimes

    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}")

    def broken_copy(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(runtimes.shutil, "copytree", broken_copy)
    rt = DownloadingRuntimes(tmp_path, fetch=no_fetch, run=RecordRun())
    with pytest.raises(KeyboardInterrupt):
        rt.wheels(oracle_tool, "linux")
    monkeypatch.setattr(runtimes.shutil, "copytree", shutil.copytree)
    leftovers = list((tmp_path / "wheels").rglob("*"))
    assert not any(p.name == "linux" for p in leftovers)
