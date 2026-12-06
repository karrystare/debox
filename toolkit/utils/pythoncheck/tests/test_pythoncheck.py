from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from certs_helper import TlsServer, make_cert, pem
from tool_harness import load_util, run_util

pc = load_util("pythoncheck")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(pc, "DEFAULT_ENV", tmp_path / "none")
    monkeypatch.setattr(pc, "interpreters", lambda path: [Path(sys.executable)])
    monkeypatch.setattr(pc, "config_files", lambda environ: [])


@pytest.fixture
def tls(tmp_path, monkeypatch):
    monkeypatch.setattr(pc, "interpreters", lambda path: [])  # only the bundles set below
    ca = make_cert("Corp Root CA", ca=True, days=365)
    other = make_cert("Other Root", ca=True, days=365)
    leaf, key = make_cert("localhost", ca, sans=["127.0.0.1"])
    server = TlsServer(tmp_path, [leaf], key)
    files = {}
    for name, certs in {"ca": [ca[0]], "good": [other[0], ca[0]], "bad": [other[0]]}.items():
        files[name] = tmp_path / f"{name}.pem"
        files[name].write_bytes(b"".join(pem(c) for c in certs))
    yield server, files
    server.close()


def test_probe_reads_this_python():
    found = pc.probe(Path(sys.executable), 30)
    assert found.problem == "" and found.version == sys.version.split()[0]
    assert found.openssl.startswith(("OpenSSL", "LibreSSL"))


def test_probe_of_a_broken_file(tmp_path):
    broken = tmp_path / "python3"
    broken.write_text("not a program", encoding="utf-8")
    assert pc.probe(broken, 5).problem


def test_interpreters_found_on_path(tmp_path, monkeypatch):
    monkeypatch.undo()
    names = ["python.exe", "py.exe", "pythonw.exe"] if os.name == "nt" else [
        "python3", "python3.12", "python3-config", "pythonx"]  # fmt: skip
    for name in names:
        path = tmp_path / name
        path.write_text("", encoding="utf-8")
        path.chmod(0o755)
    found = sorted(p.name for p in pc.interpreters(str(tmp_path)))
    assert found == (["py.exe", "python.exe"] if os.name == "nt" else ["python3", "python3.12"])


def test_settings_with_password_in_index_are_hidden(capsys):
    secret = "pw-" + "idx1"
    env = {"PATH": "", "PIP_INDEX_URL": f"https://me:{secret}@nexus.corp/simple"}
    code, data, err = run_util(pc, [], env, capsys)
    assert code == 0, data["error"]
    assert "PIP_INDEX_URL" in data["result"]["settings"]
    assert secret not in str(data) + err
    assert data["result"]["pythons"][0]["executable"]


def test_ca_present_and_handshake_ok(tls, capsys):
    server, files = tls
    env = {"PATH": "", "PIP_CERT": str(files["good"]), "NO_PROXY": "127.0.0.1"}
    argv = ["--ca", str(files["ca"]), "--url", f"https://127.0.0.1:{server.port}"]
    code, data, _ = run_util(pc, argv, env, capsys)
    assert code == 0, data["error"]
    pip_cert = next(b for b in data["result"]["bundles"] if b["label"] == "PIP_CERT")
    assert pip_cert["has_ca"] is True and pip_cert["handshake"] == "ok"


def test_bundle_without_ca_fails(tls, capsys):
    server, files = tls
    env = {"PATH": "", "REQUESTS_CA_BUNDLE": str(files["bad"]), "NO_PROXY": "127.0.0.1"}
    argv = ["--ca", str(files["ca"]), "--url", f"https://127.0.0.1:{server.port}"]
    code, data, _ = run_util(pc, argv, env, capsys)
    assert code == 1 and data["error"]["code"] == "CA_MISSING"
    bundle = next(b for b in data["result"]["bundles"] if b["label"] == "REQUESTS_CA_BUNDLE")
    assert bundle["has_ca"] is False and bundle["handshake"].startswith("not trusted")


def test_missing_cert_setting_warns(tmp_path, capsys):
    code, data, _ = run_util(pc, [], {"PATH": "", "SSL_CERT_FILE": str(tmp_path / "x.pem")},
                             capsys)  # fmt: skip
    assert code == 0 and any("SSL_CERT_FILE" in w for w in data["warnings"])


@pytest.mark.parametrize("argv", [["--url", "http://pypi.org"], ["--ca", "nope.pem"]])
def test_bad_input(argv, capsys):
    code, data, _ = run_util(pc, argv, {"PATH": ""}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"


def test_proxy_choice():
    env = {"HTTPS_PROXY": "http://proxy:3128", "NO_PROXY": "localhost,.corp"}
    assert pc.proxy_for("pypi.org", env) == "http://proxy:3128"
    assert pc.proxy_for("nexus.corp", env) is None
    assert pc.proxy_for("pypi.org", {}) is None
