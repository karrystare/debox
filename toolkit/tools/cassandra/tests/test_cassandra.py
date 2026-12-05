"""Cassandra tool tests."""

from __future__ import annotations

import types
from collections import namedtuple

import pytest

from tool_checks import SECRET, error_rule_case
from tool_harness import isolate, load_script, run_json

cass = load_script("cassandra")
CASS_ENV = {"CASSANDRA_HOST": "n1,n2", "CASSANDRA_USER": "app", "CASSANDRA_PASSWORD": SECRET}
Role = namedtuple("Role", "role")
Perm = namedtuple("Perm", "resource permission")


def cass_driver(error=None, answers=None):
    calls = []
    answers = {
        "release_version": [("5.0.1",)],
        "cluster_name": [("Test",)],
        "count(*)": [(2,)],
        "LIST ROLES": [Role("app")],
        "LIST ALL PERMISSIONS": [Perm("<keyspace shop>", "SELECT")],
        "system_schema.keyspaces": [("shop",), ("system",)],
    } | (answers or {})

    class Session:
        def execute(self, cql, params=None):
            calls.append(("execute", cql))
            for key, rows in answers.items():
                if key in cql:
                    if isinstance(rows, Exception):
                        raise rows
                    return rows
            return [("x",)]

    class Cluster:
        def __init__(self, **kw):
            calls.append(("cluster", kw))

        def connect(self, keyspace=None):
            if error:
                raise error
            calls.append(("connect", keyspace))
            return Session()

        def shutdown(self):
            calls.append(("shutdown", None))

    return types.SimpleNamespace(
        __version__="3.29",
        cluster=types.SimpleNamespace(Cluster=Cluster),
        auth=types.SimpleNamespace(PlainTextAuthProvider=lambda **kw: ("auth", kw["username"])),
        policies=types.SimpleNamespace(DCAwareRoundRobinPolicy=lambda local_dc: ("dc", local_dc)),
        calls=calls,
    )


def test_cassandra_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, cass, tmp_path)
    driver = cass_driver()
    env = CASS_ENV | {"CASSANDRA_DC": "dc1", "CASSANDRA_KEYSPACE": "shop"}
    code, data = run_json(cass, env, driver, "--all")
    assert code == 0, data
    kw = driver.calls[0][1]
    assert kw["contact_points"] == ["n1", "n2"] and kw["port"] == 9042
    assert kw["auth_provider"] == ("auth", "app") and kw["load_balancing_policy"] == ("dc", "dc1")
    assert ("connect", "shop") in driver.calls and ("shutdown", None) in driver.calls
    perms = {i["name"]: i["value"] for i in data["permissions"]}
    assert perms["roles"] == ["app"] and perms["permissions"] == ["<keyspace shop>: SELECT"]
    assert ("execute", 'LIST ROLES OF "app"') in driver.calls


def test_cassandra_bundle_skips_hosts(monkeypatch, tmp_path):
    isolate(monkeypatch, cass, tmp_path)
    bundle = tmp_path / "secure-connect.zip"
    bundle.write_bytes(b"zip")
    driver = cass_driver()
    env = {"CASSANDRA_BUNDLE": str(bundle), "CASSANDRA_USER": "token", "CASSANDRA_PASSWORD": SECRET}
    code, data = run_json(cass, env, driver)
    assert code == 0 and driver.calls[0][1]["cloud"]["secure_connect_bundle"] == str(bundle)
    assert "contact_points" not in driver.calls[0][1]


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"CASSANDRA_HOST": "h", "CASSANDRA_PASSWORD": "x"}, "MISSING_SETTING"),
        ({"CASSANDRA_HOST": "h", "CASSANDRA_CERT": "{tmp}/c"}, "MISSING_SETTING"),
    ],
)
def test_cassandra_bad_settings(env, code, monkeypatch, tmp_path):
    isolate(monkeypatch, cass, tmp_path)
    (tmp_path / "c").write_text("c")
    env = {k: v.replace("{tmp}", str(tmp_path)) for k, v in env.items()}
    got, data = run_json(cass, env, cass_driver())
    assert (got, data["error"]["code"]) == (2, code)


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        (
            "NoHostAvailable: {'n1': AuthenticationFailed('Provided username app and/or "
            "password are incorrect')}",
            "AUTH_FAILED",
            3,
        ),
        ("AuthenticationFailed('Remote end requires authentication')", "AUTH_REQUIRED", 3),
        ("InvalidRequest: Keyspace 'x' does not exist", "NO_KEYSPACE", 2),
        ("NoHostAvailable: ('Unable to connect to any servers', {})", "CANNOT_CONNECT", 1),
    ],
)
def test_cassandra_rules(text, code, exit_code, monkeypatch, tmp_path):
    error_rule_case(cass, CASS_ENV, cass_driver, text, code, exit_code, monkeypatch, tmp_path)
