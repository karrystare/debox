"""run.sh / run.bat: home and temp are the folder they start from; they open the notebook."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]


def _run(script: str, fake_uv: str, uv_name: str, work: Path, tmp_path: Path) -> list[str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / uv_name).write_text(fake_uv, encoding="utf-8", newline="")
    os.chmod(bin_dir / uv_name, 0o755)
    env = {**os.environ, "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"]}
    for name in ("DEBOX_HOME", "TEMP", "TMP", "TMPDIR"):
        env.pop(name, None)
    command = ["cmd", "/c", str(REPO / script)] if script.endswith(".bat") else [str(REPO / script)]
    done = subprocess.run(command, cwd=work, env=env, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    return (work / "seen.txt").read_text(encoding="utf-8").splitlines()


@pytest.fixture
def work(tmp_path):
    folder = tmp_path / "Công Việc work"
    folder.mkdir()
    return folder


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell script")
def test_run_sh(work, tmp_path):
    fake = (
        '#!/bin/sh\n{ echo "$DEBOX_HOME"; echo "$TEMP"; echo "$TMP"; echo "$TMPDIR"; '
        'echo "$*"; } > seen.txt\n'
    )
    home, temp, tmp, tmpdir, args = _run("run.sh", fake, "uv", work, tmp_path)
    assert Path(home) == work.resolve() or Path(home) == work
    assert temp == tmp == tmpdir == f"{home}/temp" and Path(temp).is_dir()
    assert args == f"run --project {REPO} --extra data --extra notebook debox notebook --wait"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows batch file")
def test_run_bat(work, tmp_path):
    fake = (
        "@echo off\r\n(echo %DEBOX_HOME%& echo %TEMP%& echo %TMP%& echo %TMPDIR%& echo %*)"
        " > seen.txt\r\n"
    )
    home, temp, tmp, tmpdir, args = _run("run.bat", fake, "uv.cmd", work, tmp_path)
    assert Path(home) == work
    assert temp == tmp == tmpdir == home + "\\temp" and Path(temp).is_dir()
    assert args.endswith("--extra data --extra notebook debox notebook --wait")
    assert "--project" in args
