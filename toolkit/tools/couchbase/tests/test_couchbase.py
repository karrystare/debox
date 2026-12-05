"""Couchbase tool tests."""

from __future__ import annotations

import types
from collections import namedtuple

import pytest

from tool_checks import SECRET, error_rule_case
from tool_harness import isolate, load_script, run_json

cb = load_script("couchbase")
CB_ENV = {
    "COUCHBASE_URL": "couchbases://cb1,cb2",
    "COUCHBASE_USER": "app",
    "COUCHBASE_PASSWORD": SECRET,
}


Kind = namedtuple("Kind", "value")


def cb_driver(error=None, services=("kv", "query")):
    calls = []
    State = types.SimpleNamespace

    class Cluster:
        def __init__(self, url, options):
            calls.append(("cluster", url, options))

        def wait_until_ready(self, timeout):
            if error:
                raise error

        def ping(self):
            endpoints = {Kind(name.upper()): [State(state=State(value="ok"))] for name in services}
            return types.SimpleNamespace(endpoints=endpoints)

        def query(self, statement):
            calls.append(("query", statement))
            return types.SimpleNamespace(rows=lambda: [{"one": 1}])

        def bucket(self, name):
            collection = types.SimpleNamespace(exists=lambda key: calls.append(("exists", name)))
            return types.SimpleNamespace(default_collection=lambda: collection)

        def users(self):
            role = types.SimpleNamespace(
                role=types.SimpleNamespace(name="data_reader", bucket="b1")
            )
            return types.SimpleNamespace(
                get_user=lambda name: types.SimpleNamespace(effective_roles=[role])
            )

        def buckets(self):
            return types.SimpleNamespace(get_all_buckets=lambda: [types.SimpleNamespace(name="b1")])

        def close(self):
            calls.append(("close",))

    options = types.SimpleNamespace(
        ClusterOptions=lambda auth, timeout_options: ("options", auth),
        ClusterTimeoutOptions=lambda **kw: kw,
    )
    auth = types.SimpleNamespace(PasswordAuthenticator=lambda u, p, **kw: ("auth", u, kw))
    return types.SimpleNamespace(
        __version__="4.3",
        auth=auth,
        options=options,
        cluster=types.SimpleNamespace(Cluster=Cluster),
        calls=calls,
    )


def test_couchbase_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, cb, tmp_path)
    driver = cb_driver()
    code, data = run_json(cb, CB_ENV | {"COUCHBASE_BUCKET": "b1"}, driver, "--all")
    assert code == 0, data
    assert ("exists", "b1") in driver.calls and ("query", "SELECT 1 AS one") in driver.calls
    steps = {s["name"]: s["detail"] for s in data["steps"]}
    assert steps["network"] == "cb1:11207, cb2:11207 reachable"
    perms = {i["name"]: i["value"] for i in data["permissions"]}
    assert perms["roles"] == ["data_reader[b1]"] and perms["visible_buckets"] == ["b1"]
    assert ("close",) in driver.calls


def test_couchbase_without_query_service_warns(monkeypatch, tmp_path):
    isolate(monkeypatch, cb, tmp_path)
    driver = cb_driver(services=("kv",))
    code, data = run_json(cb, CB_ENV, driver)
    assert code == 0 and any("query" in w for w in data["warnings"])


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"COUCHBASE_URL": "http://cb", "COUCHBASE_USER": "u"}, "BAD_SETTING"),
        ({"COUCHBASE_URL": "couchbase://u:p@cb", "COUCHBASE_USER": "u"}, "BAD_SETTING"),
        ({"COUCHBASE_URL": "couchbase://cb"}, "MISSING_SETTING"),
    ],
)
def test_couchbase_bad_settings(env, code, monkeypatch, tmp_path):
    isolate(monkeypatch, cb, tmp_path)
    got, data = run_json(cb, env, cb_driver())
    assert (got, data["error"]["code"]) == (2, code)


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        ("AuthenticationException(<ec=6, message=Failed to connect>)", "AUTH_FAILED", 3),
        ("UnAmbiguousTimeoutException(<ec=14>)", "TIMEOUT", 1),
        ("BucketNotFoundException(<ec=10>)", "NO_BUCKET", 2),
    ],
)
def test_couchbase_rules(text, code, exit_code, monkeypatch, tmp_path):
    error_rule_case(cb, CB_ENV, cb_driver, text, code, exit_code, monkeypatch, tmp_path)
