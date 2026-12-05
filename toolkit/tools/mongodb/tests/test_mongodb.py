"""MongoDB tool tests."""

from __future__ import annotations

import types

import pytest

from tool_checks import SECRET, error_rule_case
from tool_harness import isolate, load_script, run_json

mongo = load_script("mongodb")
MONGO_ENV = {"MONGO_HOST": "h1,h2:27018", "MONGO_USER": "app", "MONGO_PASSWORD": SECRET}
STATUS = {
    "authInfo": {
        "authenticatedUsers": [{"user": "app", "db": "admin"}],
        "authenticatedUserRoles": [{"role": "readWrite", "db": "shop"}],
        "authenticatedUserPrivileges": [
            {"resource": {"db": "shop", "collection": ""}, "actions": ["find", "insert"]},
            {"resource": {"cluster": True}, "actions": [f"a{i}" for i in range(20)]},
        ],
    }
}


def mongo_driver(error=None):
    calls = []

    class Admin:
        def command(self, name, **kw):
            calls.append((name, kw))
            if error:
                raise error
            return {
                "ping": {"ok": 1},
                "buildInfo": {"version": "7.0.1", "gitVersion": "abc"},
                "connectionStatus": STATUS,
                "hello": {"setName": "rs0", "isWritablePrimary": True},
                "serverStatus": {"storageEngine": {"name": "wiredTiger"}},
                "listDatabases": {"databases": [{"name": "shop"}]},
            }[name]

    class Client:
        def __init__(self, **kw):
            calls.append(("client", kw))

        def __getitem__(self, name):
            return Admin()

        def close(self):
            calls.append(("close", {}))

    return types.SimpleNamespace(__version__="4.9", MongoClient=Client, calls=calls)


def test_mongodb_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, mongo, tmp_path)
    driver = mongo_driver()
    code, data = run_json(mongo, MONGO_ENV, driver, "--all")
    assert code == 0, data
    params = driver.calls[0][1]
    assert params["host"] == ["h1:27017", "h2:27018"] and params["password"] == SECRET
    info = {i["name"]: i["value"] for i in data["info"]}
    perms = {i["name"]: i["value"] for i in data["permissions"]}
    assert info["user"] == ["app@admin"] and info["topology"] == "replica set rs0 (primary)"
    assert perms["roles"] == ["readWrite@shop"] and perms["visible_databases"] == ["shop"]
    assert perms["privileges"][0] == "shop.*: find, insert"
    assert perms["privileges"][1].endswith("(+8 more)")
    assert ("close", {}) in driver.calls


def test_mongodb_uri_password_is_scrubbed(monkeypatch, tmp_path):
    isolate(monkeypatch, mongo, tmp_path)
    env = {"MONGO_URI": "mongodb+srv://u:p%40ssw0rd@cluster0.example.net/"}
    driver = mongo_driver(RuntimeError("bad auth for p@ssw0rd"))
    code, data = run_json(mongo, env, driver)
    assert code == 3 and "p@ssw0rd" not in str(data)
    assert data["steps"][0]["detail"] == "(no user) @ mongodb+srv://cluster0.example.net"


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"MONGO_URI": "http://x"}, "BAD_URI"),
        ({"MONGO_HOST": "h", "MONGO_AUTH_MECHANISM": "GSSAPI"}, "BAD_SETTING"),
        ({}, "MISSING_SETTING"),
    ],
)
def test_mongodb_bad_settings(env, code, monkeypatch, tmp_path):
    isolate(monkeypatch, mongo, tmp_path)
    got, data = run_json(mongo, env, mongo_driver())
    assert (got, data["error"]["code"]) == (2, code)


def test_mongodb_plain_mechanism_uses_external(monkeypatch, tmp_path):
    isolate(monkeypatch, mongo, tmp_path)
    driver = mongo_driver()
    run_json(mongo, MONGO_ENV | {"MONGO_AUTH_MECHANISM": "plain"}, driver)
    assert driver.calls[0][1]["authMechanism"] == "PLAIN"
    assert driver.calls[0][1]["authSource"] == "$external"


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        ("OperationFailure: Authentication failed.", "AUTH_FAILED", 3),
        ("Command buildInfo requires authentication", "NOT_AUTHORIZED", 3),
        ("ServerSelectionTimeoutError: h1:27017: timed out", "CANNOT_CONNECT", 1),
        ("SSL handshake failed: certificate verify failed", "TLS_FAILED", 2),
    ],
)
def test_mongodb_rules(text, code, exit_code, monkeypatch, tmp_path):
    error_rule_case(mongo, MONGO_ENV, mongo_driver, text, code, exit_code, monkeypatch, tmp_path)
