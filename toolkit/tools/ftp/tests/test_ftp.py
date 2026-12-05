"""FTP tool tests."""

from __future__ import annotations

import ftplib
import types

import pytest

from tool_checks import SECRET, items, rule_case
from tool_harness import isolate, load_script, run_json

ftp = load_script("ftp")
FTP_ENV = {"FTP_HOST": "ftp.example", "FTP_USER": "kit", "FTP_PASSWORD": SECRET}


def ftp_driver(login_error=None, mlsd=True, cwd_error=None):
    calls = []

    class Client:
        def __init__(self, context=None, timeout=None):
            calls.append((type(self).__name__, context is not None))

        def connect(self, host, port):
            calls.append(("connect", host, port))

        def auth(self):
            calls.append("auth")

        def login(self, user, password):
            if login_error:
                raise login_error
            calls.append(("login", user, password))

        def prot_p(self):
            calls.append("prot_p")

        def set_pasv(self, value):
            calls.append(("pasv", value))

        def cwd(self, path):
            if cwd_error:
                raise cwd_error
            calls.append(("cwd", path))

        def pwd(self):
            return "/data"

        def mlsd(self):
            if not mlsd:
                raise ftplib.error_perm("500 Unknown command MLSD")
            return [(".", {"type": "cdir"}), ("in", {"type": "dir"}), ("a.csv", {"type": "file"})]

        def nlst(self):
            return [".", "a.csv", "in"]

        def getwelcome(self):
            return "220 Welcome"

        def sendcmd(self, cmd):
            return {"SYST": "215 UNIX Type: L8", "FEAT": "211-Features:\n MLSD\n UTF8\n211 End"}[
                cmd
            ]

        def storbinary(self, cmd, data):
            calls.append(("stor", cmd))

        def delete(self, name):
            calls.append(("delete", name))

        def close(self):
            calls.append("close")

    class FTP(Client):
        pass

    class ReusingFTPTLS(Client):
        pass

    class ImplicitFTPTLS(Client):
        pass

    return types.SimpleNamespace(
        FTP=FTP, ReusingFTPTLS=ReusingFTPTLS, ImplicitFTPTLS=ImplicitFTPTLS, calls=calls
    )


def test_ftp_explicit_tls_default(monkeypatch, tmp_path):
    isolate(monkeypatch, ftp, tmp_path)
    driver = ftp_driver()
    env = FTP_ENV | {"FTP_PATH": "data", "FTP_WRITE_TEST": "1"}
    code, data = run_json(ftp, env, driver, "--all")
    assert code == 0, data
    assert driver.calls[0] == ("ReusingFTPTLS", True)
    assert ("connect", "ftp.example", 21) in driver.calls
    assert driver.calls.index("auth") < driver.calls.index(("login", "kit", SECRET))
    assert "prot_p" in driver.calls and ("pasv", True) in driver.calls
    assert items(data, "permissions")["entries"] == ["a.csv", "in/"]
    assert items(data, "info")["features"] == ["MLSD", "UTF8"]
    assert any(c[0] == "delete" for c in driver.calls if isinstance(c, tuple))


def test_ftp_implicit_and_plain(monkeypatch, tmp_path):
    isolate(monkeypatch, ftp, tmp_path)
    driver = ftp_driver()
    code, data = run_json(ftp, FTP_ENV | {"FTP_TLS": "implicit"}, driver)
    assert code == 0 and driver.calls[0] == ("ImplicitFTPTLS", True)
    assert ("connect", "ftp.example", 990) in driver.calls and "auth" not in driver.calls
    driver = ftp_driver(mlsd=False)
    plain = FTP_ENV | {"FTP_TLS": "none", "FTP_PASSIVE": "0"}
    code, data = run_json(ftp, plain, ftp_driver(mlsd=False), "--perms")
    assert code == 2 and data["error"]["code"] == "PLAIN_PASSWORD"
    code, data = run_json(ftp, plain | {"FTP_ALLOW_PLAIN": "1"}, driver, "--perms")
    assert code == 0 and driver.calls[0] == ("FTP", False) and ("pasv", False) in driver.calls
    assert items(data, "permissions")["entries"] == ["a.csv", "in"]
    assert any("unencrypted" in w for w in data["warnings"])


@pytest.mark.parametrize(
    ("kw", "code", "exit_code"),
    [
        ({"login_error": ftplib.error_perm("530 Login incorrect.")}, "AUTH_FAILED", 3),
        (
            {"login_error": ftplib.error_perm("530 Non-anonymous sessions must use encryption.")},
            "TLS_REQUIRED",
            2,
        ),
        ({"cwd_error": ftplib.error_perm("550 Failed to change directory.")}, "NO_PATH", 2),
        (
            {"cwd_error": ftplib.error_temp("425 Can't open data connection.")},
            "DATA_CONNECTION_FAILED",
            1,
        ),
    ],
)
def test_ftp_rules(kw, code, exit_code, monkeypatch, tmp_path):
    env = FTP_ENV | {"FTP_PATH": "x"}
    rule_case(ftp, env, ftp_driver(**kw), code, exit_code, monkeypatch, tmp_path)
