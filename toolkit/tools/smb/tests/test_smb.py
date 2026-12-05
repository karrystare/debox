"""SMB tool tests."""

from __future__ import annotations

import types
from contextlib import contextmanager

import pytest

from tool_checks import SECRET, items, rule_case
from tool_harness import isolate, load_script, run_json

smb = load_script("smb")
SMB_ENV = {
    "SMB_HOST": "fs01",
    "SMB_SHARE": "Public",
    "SMB_USER": r"CORP\kit",
    "SMB_PASSWORD": SECRET,
}


def smb_driver(error=None):
    calls = []

    class Entry:
        def __init__(self, name, folder):
            self.name, self.folder = name, folder

        def is_dir(self):
            return self.folder

    def register_session(host, **kw):
        calls.append(("session", host, kw))
        if error:
            raise error
        return types.SimpleNamespace(
            connection=types.SimpleNamespace(dialect=0x0311, server_name="fs01"),
            signing_required=True,
            encrypt_data=False,
        )

    def scandir(path, port):
        calls.append(("scandir", path, port))
        return [Entry("Reports", True), Entry("a.txt", False)]

    @contextmanager
    def open_file(path, mode, port):
        calls.append(("open", path))
        yield types.SimpleNamespace(write=lambda data: None)

    return types.SimpleNamespace(
        __version__="1.13",
        register_session=register_session,
        scandir=scandir,
        open_file=open_file,
        remove=lambda path, port: calls.append(("remove", path)),
        delete_session=lambda host, port: calls.append(("delete_session", host)),
        calls=calls,
    )


def test_smb_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, smb, tmp_path)
    driver = smb_driver()
    env = SMB_ENV | {"SMB_PATH": "Team/2026", "SMB_WRITE_TEST": "1", "SMB_ENCRYPT": "1"}
    code, data = run_json(smb, env, driver, "--all")
    assert code == 0, data
    kw = driver.calls[0][2]
    assert kw["username"] == r"CORP\kit" and kw["password"] == SECRET and kw["encrypt"] is True
    assert ("scandir", r"\\fs01\Public\Team\2026", 445) in driver.calls
    assert items(data, "info")["dialect"] == "SMB 3.1.1"
    assert items(data, "permissions")["entries"] == ["Reports\\", "a.txt"]
    assert ("delete_session", "fs01") in driver.calls
    assert any(c[0] == "remove" for c in driver.calls)


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"SMB_HOST": "h", "SMB_SHARE": r"\\h\share\x", "SMB_USER": "u"}, "BAD_SETTING"),
        ({"SMB_HOST": "h", "SMB_SHARE": "s"}, "MISSING_SETTING"),
    ],
)
def test_smb_bad_settings(env, code, monkeypatch, tmp_path):
    isolate(monkeypatch, smb, tmp_path)
    got, data = run_json(smb, env, smb_driver())
    assert (got, data["error"]["code"]) == (2, code)


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        ("LogonFailure: STATUS_LOGON_FAILURE: 0xc000006d", "AUTH_FAILED", 3),
        ("STATUS_ACCOUNT_LOCKED_OUT", "ACCOUNT_LOCKED", 3),
        ("STATUS_PASSWORD_EXPIRED", "PASSWORD_EXPIRED", 3),
        ("BadNetworkName: STATUS_BAD_NETWORK_NAME", "NO_SHARE", 2),
        ("SMBOSError: [NtStatus 0xc0000022] STATUS_ACCESS_DENIED", "ACCESS_DENIED", 3),
    ],
)
def test_smb_rules(text, code, exit_code, monkeypatch, tmp_path):
    rule_case(smb, SMB_ENV, smb_driver(RuntimeError(text)), code, exit_code, monkeypatch, tmp_path)
