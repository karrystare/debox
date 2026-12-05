from __future__ import annotations

import json
import socket
import zipfile

import pytest

from tool_harness import load_util, run_util

sn = load_util("snapshot")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(sn, "DEFAULT_ENV", tmp_path / "none")


def make_logs(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    lines = [f"line {i}" for i in range(500)]
    lines += [
        "connect password=Hunter2-db ok",
        "auth header Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghij",
        "using DB_PASSWORD value Env-S3cret-pw in url postgresql://app:Url-pw-9@db/x",
    ]
    (logs / "app.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return logs


def test_zip_contents_and_scrubbing(tmp_path, capsys):
    logs = make_logs(tmp_path)
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()
    env = {
        "SNAPSHOT_LOGS": str(logs / "*.log"),
        "SNAPSHOT_LOG_LINES": "50",
        "SNAPSHOT_CHECKS": f"127.0.0.1:{server.getsockname()[1]}",
        "SNAPSHOT_OUT": str(tmp_path),
        "DB_PASSWORD": "Env-S3cret-pw",
        "APP_URL": "postgresql://app:Url-pw-9@db/x",
        "PATH": "/usr/bin",
    }
    code, data, _ = run_util(sn, [], env, capsys=capsys)
    server.close()
    assert code == 0, data
    archive = tmp_path / data["result"]["zip"].rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    with zipfile.ZipFile(archive) as z:
        names = set(z.namelist())
        assert {"README.txt", "facts.json", "env.txt", "checks.json"} <= names
        log_name = next(n for n in names if n.startswith("logs/"))
        everything = b"".join(z.read(n) for n in names).decode("utf-8")
        log_text = z.read(log_name).decode("utf-8")
        env_text = z.read("env.txt").decode("utf-8")
        facts = json.loads(z.read("facts.json"))
        checks = json.loads(z.read("checks.json"))
    for secret in ("Hunter2-db", "Env-S3cret-pw", "Url-pw-9", "eyJhbGciOiJIUzI1NiJ9"):
        assert secret not in everything
    assert log_text.startswith("# ") and len(log_text.splitlines()) == 51  # source + 50 lines
    assert log_text.splitlines()[-1].startswith("using DB_PASSWORD value ***")
    assert "DB_PASSWORD=***" in env_text and "PATH=/usr/bin" in env_text
    assert facts["hostname"] and "python" in facts
    assert checks[0]["status"] == "open"


def test_missing_log_is_a_warning(tmp_path, capsys):
    env = {"SNAPSHOT_LOGS": str(tmp_path / "nope" / "*.log"), "SNAPSHOT_OUT": str(tmp_path)}
    code, data, _ = run_util(sn, [], env, capsys=capsys)
    assert code == 0 and any("matches no file" in w for w in data["warnings"])


def test_out_folder_must_exist(tmp_path, capsys):
    code, data, _ = run_util(sn, [], {"SNAPSHOT_OUT": str(tmp_path / "missing")}, capsys=capsys)
    assert code == 2 and data["error"]["code"] == "FILE_NOT_FOUND"


def test_mask_line():
    masked = sn.mask_line('token: abc123 and api_key="xyz789" pwd=p@ss', [], ())
    assert "abc123" not in masked and "xyz789" not in masked and "p@ss" not in masked
