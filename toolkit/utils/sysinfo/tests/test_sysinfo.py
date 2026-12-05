from __future__ import annotations

import json

from tool_harness import load_util

si = load_util("sysinfo")
KEYS = {
    "os",
    "cpu",
    "memory",
    "disks",
    "uptime_s",
    "timezone",
    "network",
    "user",
    "python",
    "java",
    "odbc_drivers",
    "oracle_client",
    "proxy",
    "ca_bundle",
}


def test_every_fact_is_present(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(si, "DEFAULT_ENV", tmp_path / "none")
    code = si.main(["--json"], {"PATH": "", "SYSINFO_PATHS": str(tmp_path)})
    data = json.loads(capsys.readouterr().out)
    assert code == 0, data["error"]
    assert set(data["result"]) >= KEYS
    assert data["result"]["memory"]["total_gb"] > 0
    assert any(d["path"] == str(tmp_path) for d in data["result"]["disks"])


def test_missing_java_is_null_not_an_error(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(si, "DEFAULT_ENV", tmp_path / "none")
    monkeypatch.setattr(si.shutil, "which", lambda name: None)
    assert si.main(["--json"], {"JAVA_HOME": str(tmp_path)}) == 0
    java = json.loads(capsys.readouterr().out)["result"]["java"]
    assert java["version"] is None and java["problem"] == "JAVA_HOME has no bin/java"


def test_proxy_password_is_scrubbed(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(si, "DEFAULT_ENV", tmp_path / "none")
    env = {"HTTPS_PROXY": "http://tuan:Pr0xyPass!@proxy.corp:3128", "NO_PROXY": "localhost"}
    assert si.main([], env) == 0
    out = capsys.readouterr().out
    assert "Pr0xyPass!" not in out and "proxy.corp:3128" in out and "***" in out


def test_oracle_client_found_on_path(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(si, "DEFAULT_ENV", tmp_path / "none")
    (tmp_path / "libclntsh.so.23.1").write_bytes(b"")
    assert si.main(["--json"], {"LD_LIBRARY_PATH": str(tmp_path), "TNS_ADMIN": "/x"}) == 0
    oc = json.loads(capsys.readouterr().out)["result"]["oracle_client"]
    assert oc["libraries"] == [str(tmp_path / "libclntsh.so.23.1")] and oc["tns_admin"] == "/x"


def test_self_test(capsys):
    assert si.main(["--self-test"], {}) == 0
