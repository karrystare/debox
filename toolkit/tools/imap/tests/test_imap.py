"""IMAP tool tests."""

from __future__ import annotations

import types

import pytest

from tool_checks import SECRET, items, run, steps
from tool_harness import load_script

imap = load_script("imap")
IMAP_ENV = {"IMAP_HOST": "mail.example", "IMAP_USER": "kit@example.com", "IMAP_PASSWORD": SECRET}


def imap_lib(login_error=None, select=("OK", [b"42"])):
    calls = []

    class IMAP4:
        capabilities = ("IMAP4REV1", "QUOTA", "ACL", "NAMESPACE")
        welcome = b"* OK IMAP ready"

        def __init__(self, host, port, **kwargs):
            calls.append(("connect", type(self).__name__, port))

        def starttls(self, ssl_context):
            calls.append("starttls")

        def login(self, user, password):
            if login_error:
                raise login_error
            calls.append(("login", user))

        def authenticate(self, mechanism, callback):
            calls.append(("auth", mechanism, callback(b"")))

        def select(self, mailbox, readonly):
            calls.append(("select", mailbox, readonly))
            return select

        def namespace(self):
            return "OK", [b'(("" "/")) NIL NIL']

        def list(self):
            return "OK", [b'(\\HasNoChildren) "/" "INBOX"', b'(\\HasNoChildren) "/" "Sent Items"']

        def getquotaroot(self, mailbox):
            return "OK", [[b'"INBOX" ""'], [b'"" (STORAGE 10 512)']]

        def myrights(self, mailbox):
            return "OK", [b'"INBOX" lrswipkxtecda']

        def logout(self):
            calls.append("logout")

    class IMAP4_SSL(IMAP4):  # noqa: N801 - mirrors imaplib
        pass

    return types.SimpleNamespace(IMAP4=IMAP4, IMAP4_SSL=IMAP4_SSL, calls=calls)


def test_imap_login_folder_and_permissions(monkeypatch, tmp_path):
    lib = imap_lib()
    got, data = run(imap, IMAP_ENV, lib, monkeypatch, tmp_path, "--all")
    assert got == 0, data
    assert steps(data)["open folder"] == "INBOX: 42 messages (read-only)"
    perms = items(data, "permissions")
    assert perms["folders"] == ["INBOX", "Sent Items"]
    assert perms["quota"] == ['"" (STORAGE 10 512)']
    assert perms["my_rights"].endswith("lrswipkxtecda")
    assert ("connect", "IMAP4_SSL", 993) in lib.calls
    assert ("select", '"INBOX"', True) in lib.calls and "logout" in lib.calls


def test_imap_starttls_and_xoauth2(monkeypatch, tmp_path):
    lib = imap_lib()
    env = {k: v for k, v in IMAP_ENV.items() if k != "IMAP_PASSWORD"}
    env |= {"IMAP_TLS": "starttls", "IMAP_TOKEN": "tok-1"}
    got, data = run(imap, env, lib, monkeypatch, tmp_path)
    assert got == 0, data
    assert ("connect", "IMAP4", 143) in lib.calls and "starttls" in lib.calls
    auth = next(c for c in lib.calls if c[0] == "auth")
    assert auth[1] == "XOAUTH2" and b"auth=Bearer tok-1" in auth[2]


@pytest.mark.parametrize(
    ("kwargs", "code", "exit_code"),
    [
        (
            {"login_error": RuntimeError("[AUTHENTICATIONFAILED] Invalid credentials")},
            "AUTH_FAILED",
            3,
        ),
        ({"login_error": RuntimeError("LOGINDISABLED")}, "TLS_REQUIRED", 2),
        ({"select": ("NO", [b"[NONEXISTENT] Unknown Mailbox"])}, "NO_MAILBOX", 2),
    ],
)
def test_imap_errors(kwargs, code, exit_code, monkeypatch, tmp_path):
    got, data = run(imap, IMAP_ENV, imap_lib(**kwargs), monkeypatch, tmp_path)
    assert (data["error"]["code"], got) == (code, exit_code), data


def test_imap_needs_password_or_token(monkeypatch, tmp_path):
    env = {k: v for k, v in IMAP_ENV.items() if k != "IMAP_PASSWORD"}
    got, data = run(imap, env, imap_lib(), monkeypatch, tmp_path)
    assert (data["error"]["code"], got) == ("MISSING_SETTING", 2)


def test_imap_plaintext_refused_unless_allowed(monkeypatch, tmp_path):
    env = IMAP_ENV | {"IMAP_TLS": "none"}
    got, data = run(imap, env, imap_lib(), monkeypatch, tmp_path)
    assert got == 2 and data["error"]["code"] == "PLAIN_PASSWORD"
    env |= {"IMAP_ALLOW_PLAIN": "1"}
    lib = imap_lib()
    got, data = run(imap, env, lib, monkeypatch, tmp_path)
    assert got == 0 and any("unencrypted" in w for w in data["warnings"]), data
    assert ("connect", "IMAP4", 143) in lib.calls
