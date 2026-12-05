"""Download and cache what box and package bundles carry: uv, Python, wheels, Instant Client.

Every download is checked against a SHA-256 before it is moved into the cache, and nothing is
downloaded twice. Tests inject ``fetch`` and ``run`` so they never touch the network.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

from debox_kit.errors import ExecutionFailed

if TYPE_CHECKING:
    from debox_kit.bundle import Target
    from debox_kit.catalog import Tool

UV_VERSION = "0.11.32"
# SHA-256 of each uv release archive, pinned here rather than read from the same release.
UV_SHA256: dict[str, str] = {
    "linux": "aab924fd522efd06f1c5f3b93a243864fc453132c94b2dc49f1371b528a4b967",
    "windows": "acfde570451cfdb8689fa159a138ee805ba4e241c466432750302c86254b0984",
}
PYTHON_VERSION = "3.12"
# The exact CPython build bundled in package mode, so two fetches ship the same interpreter.
PYTHON_PATCH = "3.12.13"
TRIPLES: dict[str, str] = {
    "linux": "x86_64-unknown-linux-gnu",
    "windows": "x86_64-pc-windows-msvc",
}
PYTHON_KEYS: dict[str, str] = {
    "linux": f"cpython-{PYTHON_PATCH}-linux-x86_64-gnu",
    "windows": f"cpython-{PYTHON_PATCH}-windows-x86_64-none",
}
UV_PYTHON_PLATFORMS: dict[str, str] = {
    "linux": "x86_64-manylinux2014",
    "windows": "x86_64-pc-windows-msvc",
}
WHEEL_PLATFORMS: dict[str, str] = {"linux": "manylinux2014_x86_64", "windows": "win_amd64"}


def tool_platforms(tool: Tool, target: Target) -> tuple[str, list[str]]:
    """(uv --python-platform, pip --platform tags) for a tool. A tool whose native
    dependencies only ship newer Linux wheels sets ``[tool.kit] glibc = "2.28"``."""
    if target == "linux" and tool.glibc:
        tag = "manylinux_" + tool.glibc.replace(".", "_")
        return f"x86_64-{tag}", [f"{tag}_x86_64", WHEEL_PLATFORMS[target]]
    return UV_PYTHON_PLATFORMS[target], [WHEEL_PLATFORMS[target]]


# Oracle Instant Client Basic Light 23.9, pinned with the SHA-256 of each archive.
INSTANT_CLIENT: dict[str, tuple[str, str]] = {
    "linux": (
        "https://download.oracle.com/otn_software/linux/instantclient/2390000/"
        "instantclient-basiclite-linux.x64-23.9.0.25.07.zip",
        "664a88e52f04ca787184a78b90ce09d34b1af919830be6973688219550e079b3",
    ),
    "windows": (
        "https://download.oracle.com/otn_software/nt/instantclient/2390000/"
        "instantclient-basiclite-windows.x64-23.9.0.25.07.zip",
        "d4f055ba2e31b04981d7c4478466db6f205035a9d03d2b136d235c691297c360",
    ),
}
INSTANT_CLIENT_NOTICE = (
    "Oracle Instant Client is distributed under Oracle's own licence (see BASIC_LITE_LICENSE "
    "inside the bundle). By bundling it you accept those terms."
)


class RuntimeProvider(Protocol):
    def uv_binary(self, target: Target) -> Path: ...

    def python_dir(self, target: Target) -> Path: ...

    def wheels(self, tool: Tool, target: Target) -> Path: ...

    def instant_client(self, target: Target) -> Path: ...


def default_cache_dir() -> Path:
    if override := os.environ.get("DEBOX_KIT_CACHE"):
        return Path(override)
    if sys.platform == "win32" and (local := os.environ.get("LOCALAPPDATA")):
        return Path(local) / "debox-kit" / "cache"
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "debox-kit"


def http_fetch(url: str, dest: Path) -> None:
    """Download ``url`` to ``dest``. Honours HTTPS_PROXY and friends."""
    try:
        with urllib.request.urlopen(url, timeout=60) as response, dest.open("wb") as out:
            shutil.copyfileobj(response, out)
    except OSError as exc:
        raise ExecutionFailed(
            "DOWNLOAD_FAILED", f"could not download {url} ({type(exc).__name__})"
        ) from None


def run_checked(cmd: list[str]) -> None:
    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)
    except FileNotFoundError:
        raise ExecutionFailed("COMMAND_MISSING", f"{cmd[0]} is not installed") from None
    except subprocess.CalledProcessError as exc:
        tail = (exc.stderr or exc.stdout or "").strip().splitlines()[-3:]
        raise ExecutionFailed(
            "COMMAND_FAILED", f"{Path(cmd[0]).name} {cmd[1]} failed: {' | '.join(tail)}"
        ) from None


def print_to_stderr(message: str) -> None:
    print(message, file=sys.stderr)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def extract_zip(archive: Path, dest: Path, *, skip_prefixes: tuple[str, ...] = ()) -> None:
    """Extract keeping Unix modes and symlink entries (Python's extractall drops both)."""
    root = dest.resolve()
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            if info.filename.startswith(skip_prefixes):
                continue
            target = (dest / info.filename).resolve()
            if root != target and root not in target.parents:
                raise ExecutionFailed("UNSAFE_ARCHIVE", f"{archive.name}: entry escapes the folder")
            mode = info.external_attr >> 16
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            if (mode & 0o170000) == 0o120000:
                link = z.read(info).decode()
                if os.path.isabs(link) or ".." in Path(link).parts:
                    raise ExecutionFailed(
                        "UNSAFE_ARCHIVE", f"{archive.name}: link {info.filename} escapes"
                    )
                target.symlink_to(link)
                continue
            target.write_bytes(z.read(info))
            if mode & 0o777:
                target.chmod(mode & 0o777)


def _has_python(path: Path) -> bool:
    return path.is_dir() and any(
        p.name.startswith("cpython-") and p.is_dir() and not p.is_symlink() for p in path.iterdir()
    )


def _relink_top_level(folder: Path) -> None:
    """uv's minor-version links are absolute; make them relative so the folder can move."""
    for path in folder.iterdir():
        if path.is_symlink():
            target = Path(os.readlink(path))
            if target.is_absolute() and target.parent == folder:
                path.unlink()
                path.symlink_to(target.name)


def _requirement_blocks(path: Path) -> list[tuple[str, str]]:
    """(requirement, its block with --hash lines) from a ``uv pip compile`` output."""
    blocks: list[tuple[str, list[str]]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("--hash") and blocks:
            blocks[-1][1].append(line.rstrip("\\").strip())
        elif not line.startswith("-"):
            blocks.append((line.rstrip("\\").strip(), []))
    return [(req, " \\\n    ".join([req, *hashes]) + "\n") for req, hashes in blocks]


def _requirements(path: Path) -> list[str]:
    """Pinned requirement lines from a ``uv pip compile`` output, without comments."""
    return [req for req, _ in _requirement_blocks(path)]


def _install_atomically(source: Path, folder: Path) -> None:
    """Copy ``source`` to ``folder`` through a staging folder renamed into place, so an
    interrupted copy never leaves a half-filled folder that looks complete."""
    folder.parent.mkdir(parents=True, exist_ok=True)
    staging = folder.with_name(f"{folder.name}.part-{os.getpid()}")
    shutil.rmtree(staging, ignore_errors=True)
    try:
        shutil.copytree(source, staging, symlinks=True)
        shutil.rmtree(folder, ignore_errors=True)
        os.replace(staging, folder)
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def _pure(wheel_name: str) -> bool:
    return wheel_name.endswith(("-py3-none-any.whl", "-py2.py3-none-any.whl"))


def _filled(path: Path) -> bool:
    return path.is_dir() and any(path.iterdir())


class DownloadingRuntimes:
    def __init__(
        self,
        cache_dir: Path | None = None,
        *,
        fetch: Callable[[str, Path], None] = http_fetch,
        run: Callable[[list[str]], None] = run_checked,
        notice: Callable[[str], None] = print_to_stderr,
        instant_client_sources: Mapping[str, tuple[str, str]] = INSTANT_CLIENT,
        uv_sha256: Mapping[str, str] = UV_SHA256,
    ) -> None:
        self.cache_dir = Path(cache_dir) if cache_dir is not None else default_cache_dir()
        self._fetch = fetch
        self._run = run
        self._notice = notice
        self._ic_sources = instant_client_sources
        self._uv_sha256 = uv_sha256

    # -- helpers -----------------------------------------------------------------------

    def _download_verified(self, url: str, sha256: str, folder: Path) -> Path:
        folder.mkdir(parents=True, exist_ok=True)
        dest = folder / url.rsplit("/", 1)[-1]
        tmp = dest.with_name(dest.name + ".part")
        try:
            self._fetch(url, tmp)
            if _sha256(tmp) != sha256.lower():
                raise ExecutionFailed("CHECKSUM_MISMATCH", f"checksum mismatch for {url}")
            os.replace(tmp, dest)
        finally:
            tmp.unlink(missing_ok=True)
        return dest

    def _host_uv(self) -> str:
        if found := shutil.which("uv"):
            return found
        from debox_kit.bundle import default_target

        host = default_target()
        if host is None:
            raise ExecutionFailed("UV_MISSING", "uv is not installed on this machine")
        return str(self.uv_binary(host))

    # -- RuntimeProvider ---------------------------------------------------------------

    def uv_binary(self, target: Target) -> Path:
        folder = self.cache_dir / "uv" / UV_VERSION / target
        exe = folder / ("uv.exe" if target == "windows" else "uv")
        if exe.is_file():
            return exe
        ext = "zip" if target == "windows" else "tar.gz"
        url = (
            f"https://github.com/astral-sh/uv/releases/download/{UV_VERSION}/"
            f"uv-{TRIPLES[target]}.{ext}"
        )
        with tempfile.TemporaryDirectory(prefix="debox-kit-") as scratch:
            expected = self._uv_sha256.get(target)
            if expected is None:  # a uv version without a pinned checksum
                sums = Path(scratch) / "sha256"
                self._fetch(url + ".sha256", sums)
                expected = sums.read_text().split()[0]
            archive = self._download_verified(url, expected, Path(scratch) / "dl")
            folder.mkdir(parents=True, exist_ok=True)
            data = self._extract_member(archive, exe.name)
        tmp = exe.with_name(exe.name + ".part")
        tmp.write_bytes(data)
        tmp.chmod(0o755)
        os.replace(tmp, exe)
        return exe

    @staticmethod
    def _extract_member(archive: Path, name: str) -> bytes:
        missing = ExecutionFailed("BAD_ARCHIVE", f"{archive.name} has no {name}")
        if archive.suffix == ".zip":
            with zipfile.ZipFile(archive) as z:
                member = next((n for n in z.namelist() if n.rsplit("/", 1)[-1] == name), None)
                if member is None:
                    raise missing
                return z.read(member)
        with tarfile.open(archive) as t:
            found = next((m for m in t.getmembers() if m.name.rsplit("/", 1)[-1] == name), None)
            extracted = t.extractfile(found) if found is not None else None
            if extracted is None:
                raise missing
            return extracted.read()

    def python_dir(self, target: Target) -> Path:
        folder = self.cache_dir / "python" / PYTHON_PATCH / target
        if _has_python(folder):
            return folder
        # Install next to the cache entry and move it into place only when uv succeeded, so
        # a failed or interrupted install never looks like a usable Python.
        staging = folder.with_name(f"{target}.part-{os.getpid()}")
        shutil.rmtree(staging, ignore_errors=True)
        staging.mkdir(parents=True)
        try:
            self._run(
                [
                    self._host_uv(),
                    "python",
                    "install",
                    PYTHON_KEYS[target],
                    "--install-dir",
                    str(staging),
                ]
            )
            if not _has_python(staging):
                raise ExecutionFailed("PYTHON_MISSING", f"uv installed no Python for {target}")
            _relink_top_level(staging)
            shutil.rmtree(folder, ignore_errors=True)
            os.replace(staging, folder)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        return folder

    def wheels(self, tool: Tool, target: Target) -> Path:
        key = hashlib.sha256((tool.path / "pyproject.toml").read_bytes()).hexdigest()[:16]
        folder = self.cache_dir / "wheels" / f"{tool.name}-{key}" / target
        if _filled(folder):
            return folder
        with tempfile.TemporaryDirectory(prefix="debox-kit-") as scratch:
            reqs = Path(scratch) / "requirements.txt"
            uv = self._host_uv()
            compile_cmd = [
                uv,
                "pip",
                "compile",
                str(tool.path / "pyproject.toml"),
                "--python-platform",
                tool_platforms(tool, target)[0],
                "--python-version",
                PYTHON_VERSION,
                "--generate-hashes",
                "--quiet",
                "-o",
                str(reqs),
            ]
            try:
                # Prefer the newest releases that ship a wheel for the target: some projects
                # dropped manylinux2014 (glibc 2.17) wheels in their latest versions.
                self._run([*compile_cmd, "--only-binary", ":all:"])
            except ExecutionFailed:
                # A dependency publishes only an sdist; resolve freely and build it below.
                self._run(compile_cmd)
            staging = Path(scratch) / "wheels"
            staging.mkdir()
            if _requirements(reqs):  # a tool without dependencies gets an empty folder
                platforms = tool_platforms(tool, target)[1]
                self._download_all(uv, reqs, target, platforms, staging, Path(scratch))
            _install_atomically(staging, folder)
        return folder

    def _download_all(
        self,
        uv: str,
        reqs: Path,
        target: Target,
        platforms: list[str],
        staging: Path,
        scratch: Path,
    ) -> None:
        try:
            self._run(self._download_cmd(uv, ["-r", str(reqs)], platforms, staging))
        except ExecutionFailed:
            # Some requirement has no binary wheel for the target. Retry one by one and build
            # the missing ones from source, accepting only pure-Python results.
            for req, block in _requirement_blocks(reqs):
                one = scratch / "one.txt"
                one.write_text(block, encoding="utf-8")
                self._one_wheel(uv, req, one, target, platforms, staging, scratch)

    @staticmethod
    def _download_cmd(uv: str, what: list[str], platforms: list[str], dest: Path) -> list[str]:
        platform_args = [arg for tag in platforms for arg in ("--platform", tag)]
        return [
            uv,
            "tool",
            "run",
            "pip",
            "download",
            *what,
            "--only-binary=:all:",
            *platform_args,
            "--python-version",
            PYTHON_VERSION,
            "--implementation",
            "cp",
            "--quiet",
            "-d",
            str(dest),
        ]

    def _one_wheel(
        self,
        uv: str,
        req: str,
        req_file: Path,
        target: Target,
        platforms: list[str],
        dest: Path,
        scratch: Path,
    ) -> None:
        try:
            self._run(self._download_cmd(uv, ["--no-deps", "-r", str(req_file)], platforms, dest))
            return
        except ExecutionFailed:
            pass
        built = scratch / "built"
        shutil.rmtree(built, ignore_errors=True)
        name = re.split(r"[<>=!~;\[ ]", req, maxsplit=1)[0]
        self._run(
            [uv, "tool", "run", "pip", "wheel", "--no-deps", "--quiet", "-w", str(built)]
            + ["-r", str(req_file)]
        )
        wheels = list(built.glob("*.whl")) if built.is_dir() else []
        if not wheels or not all(_pure(w.name) for w in wheels):
            raise ExecutionFailed(
                "NO_WHEEL",
                f"{name} has no wheel for {target} and is not pure Python, so it cannot be bundled",
            )
        dest.mkdir(parents=True, exist_ok=True)
        for wheel in wheels:
            shutil.copy2(wheel, dest / wheel.name)

    def instant_client(self, target: Target) -> Path:
        root = self.cache_dir / "instantclient"
        marker = root / ".licence-shown"
        if not marker.exists():
            self._notice(INSTANT_CLIENT_NOTICE)
            root.mkdir(parents=True, exist_ok=True)
            marker.write_text("shown\n")
        folder = root / target
        if _filled(folder):
            return folder
        url, sha256 = self._ic_sources[target]
        with tempfile.TemporaryDirectory(prefix="debox-kit-") as scratch:
            archive = self._download_verified(url, sha256, Path(scratch))
            staging = Path(scratch) / "out"
            extract_zip(archive, staging, skip_prefixes=("META-INF/",))
            tops = [p for p in staging.iterdir() if p.is_dir()]
            inner = tops[0] if len(tops) == 1 else staging
            _install_atomically(inner, folder)
        return folder
