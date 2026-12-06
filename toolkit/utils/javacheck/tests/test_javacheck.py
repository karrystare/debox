from __future__ import annotations

import os

import pytest

from certs_helper import make_cert, pem
from tool_harness import load_util, run_util

jc = load_util("javacheck")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(jc, "DEFAULT_ENV", tmp_path / "none")
    monkeypatch.setattr(jc, "SEARCH", {"posix": [], "nt": []})


def jdk(folder, version, keytool=True):
    (folder / "bin").mkdir(parents=True)
    (folder / "lib" / "security").mkdir(parents=True)
    for name in ["java", "keytool"] if keytool else ["java"]:
        tool = folder / "bin" / jc.exe(name)
        tool.write_text("", encoding="utf-8")
        tool.chmod(0o755)
    (folder / "release").write_text(f'JAVA_VERSION="{version}"\nIMPLEMENTOR="Acme"\n',
                                    encoding="utf-8")  # fmt: skip
    (folder / "lib" / "security" / "cacerts").write_bytes(b"store")
    return folder


def listing(*certs):
    parts = [f"Alias name: {alias}\nCreation date: today\n{pem(cert).decode()}\n"
             for alias, cert in certs]  # fmt: skip
    return "Keystore type: PKCS12\n\n" + "\n".join(parts)


@pytest.fixture
def store(monkeypatch):
    good, _ = make_cert("Corp Root CA", ca=True, days=900)
    old, _ = make_cert("Old Root", ca=True, days=-5, start_days=-400)
    soon, _ = make_cert("Soon Root", ca=True, days=10)
    calls = []

    def fake(keytool, path, password, timeout):
        calls.append((keytool, path, password))
        return listing(("corp", good), ("old", old), ("soon", soon))

    monkeypatch.setattr(jc, "keytool_list", fake)
    return calls


def test_jdk_found_and_truststore_summarised(tmp_path, store, capsys):
    home = jdk(tmp_path / "jdk-21", "21.0.5")
    env = {"JAVA_HOME": str(home), "PATH": str(home / "bin")}
    code, data, _ = run_util(jc, [], env, capsys)
    assert code == 0, data["error"]
    result = data["result"]
    assert result["jdks"][0]["version"] == "21.0.5"
    assert set(result["jdks"][0]["source"]) == {"JAVA_HOME", "PATH"}
    assert result["certificates"] == 3
    assert [c["alias"] for c in result["expired"]] == ["old"]
    assert [c["alias"] for c in result["expiring"]] == ["soon"]
    assert store[0][2] == "changeit"


def test_find_present_and_missing(tmp_path, store, capsys):
    home = jdk(tmp_path / "jdk", "17")
    env = {"JAVA_HOME": str(home), "PATH": ""}
    code, data, _ = run_util(jc, ["--find", "corp root"], env, capsys)
    assert code == 0 and data["result"]["found"][0]["alias"] == "corp"
    code, data, _ = run_util(jc, ["--find", "Nope CA"], env, capsys)
    assert code == 1 and data["error"]["code"] == "NOT_TRUSTED"


def test_path_and_java_home_disagree(tmp_path, store, capsys):
    a, b = jdk(tmp_path / "a", "11"), jdk(tmp_path / "b", "21")
    code, data, _ = run_util(jc, [], {"JAVA_HOME": str(a), "PATH": str(b / "bin")}, capsys)
    assert code == 0
    assert any("not the one in JAVA_HOME" in w for w in data["warnings"])
    assert len(data["result"]["jdks"]) == 2


def test_store_password_is_secret(tmp_path, store, capsys):
    home = jdk(tmp_path / "jdk", "21")
    secret = "pw-" + "store1"
    store_file = tmp_path / "app.p12"
    store_file.write_bytes(b"x")
    env = {"JAVA_HOME": str(home), "PATH": "", "JAVACHECK_STOREPASS": secret}
    code, data, err = run_util(jc, ["--truststore", str(store_file)], env, capsys)
    assert code == 0 and store[0][2] == secret and store[0][1] == store_file
    assert secret not in str(data) + err


def test_extra_dirs_and_no_java(tmp_path, store, capsys):
    jdk(tmp_path / "jvms" / "temurin-17", "17.0.9")
    code, data, _ = run_util(jc, [], {"PATH": "", "JAVACHECK_DIRS": str(tmp_path / "jvms")}, capsys)
    assert code == 0 and data["result"]["jdks"][0]["source"] == ["installed"]
    assert any("JAVA_HOME is not set" in w for w in data["warnings"])
    code, data, _ = run_util(jc, [], {"PATH": ""}, capsys)
    assert code == 1 and data["error"]["code"] == "NO_JAVA"


def test_jre_without_keytool(tmp_path, capsys):
    home = jdk(tmp_path / "jre", "1.8.0_402", keytool=False)
    code, data, _ = run_util(jc, [], {"JAVA_HOME": str(home), "PATH": ""}, capsys)
    assert code == 1 and data["error"]["code"] == "NO_KEYTOOL"


def test_missing_store_is_bad_input(tmp_path, store, capsys):
    home = jdk(tmp_path / "jdk", "21")
    env = {"JAVA_HOME": str(home), "PATH": ""}
    code, data, _ = run_util(jc, ["--truststore", str(tmp_path / "none.jks")], env, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_STORE"


@pytest.mark.skipif(os.name == "nt", reason="needs a shell script as a fake keytool")
def test_keytool_failure_is_bad_store(tmp_path):
    keytool = tmp_path / "keytool"
    keytool.write_text("#!/bin/sh\necho 'keytool error: password was incorrect'\nexit 1\n",
                       encoding="utf-8")  # fmt: skip
    keytool.chmod(0o755)
    with pytest.raises(jc.UtilError) as caught:
        jc.keytool_list(keytool, tmp_path / "s", "x" * 8, 5)
    assert caught.value.code == "BAD_STORE" and "incorrect" in str(caught.value)
