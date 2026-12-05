"""Redis tool tests."""

from __future__ import annotations

import json

import pytest

from tool_checks import NS, SECRET, expect, items, run, steps
from tool_harness import load_script

redis = load_script("redis")
REDIS_ENV = {"REDIS_HOST": "cache.example", "REDIS_PASSWORD": SECRET}


def redis_driver(ping_error=None, server=None, acl_error=None):
    calls = []
    store = {}

    class Client:
        def __init__(self, **kwargs):
            calls.append(("client", kwargs))

        def ping(self):
            if ping_error:
                raise ping_error
            return True

        def info(self, section):
            return {
                "server": server or {"redis_version": "7.4.1", "redis_mode": "standalone"},
                "replication": {"role": "master", "connected_slaves": 1},
                "memory": {"used_memory_human": "1M", "maxmemory": 0, "maxmemory_policy": "x"},
                "keyspace": {"db0": {"keys": 3}},
            }[section]

        def set(self, key, value, px):
            store[key] = value
            calls.append(("set", key, px))

        def get(self, key):
            return store.get(key)

        def delete(self, key):
            calls.append(("delete", key))

        def acl_whoami(self):
            if acl_error:
                raise acl_error
            return "default"

        def acl_getuser(self, name):
            return {"flags": ["on"], "commands": "+@all", "keys": ["~*"]}

        def cluster_info(self):
            return {"cluster_state": "ok", "cluster_known_nodes": 3, "cluster_slots_ok": 16384}

        def close(self):
            calls.append("close")

    def make(**kwargs):
        return Client(**kwargs)

    class Sentinel:
        def __init__(self, endpoints, sentinel_kwargs, **kwargs):
            calls.append(("sentinel", endpoints, sentinel_kwargs))
            self.kwargs = kwargs

        def discover_master(self, name):
            return ("10.0.0.5", 6379)

        def master_for(self, name):
            return Client(**self.kwargs)

    return NS(
        __version__="5.2",
        Redis=make,
        RedisCluster=lambda startup_nodes, **kw: make(nodes=startup_nodes, **kw),
        ClusterNode=lambda host, port: (host, port),
        Sentinel=Sentinel,
        calls=calls,
    )


def test_redis_ping_info_acl_and_write(monkeypatch, tmp_path):
    driver = redis_driver()
    env = REDIS_ENV | {"REDIS_WRITE_TEST": "1"}
    got, data = run(redis, env, driver, monkeypatch, tmp_path, "--all")
    assert got == 0, data
    assert "server 7.4.1" in steps(data)["ping"]
    assert "debox-kit:" in steps(data)["write test"]
    info = items(data, "info")
    assert info["role"] == "primary, 1 replicas"
    assert "max no limit" in info["memory"]
    assert info["keyspace"] == {"db0": "3 keys"}
    assert items(data, "permissions")["acl_rules"] == ["flags: on", "commands: +@all", "keys: ~*"]
    assert any(c[0] == "delete" for c in driver.calls if type(c) is tuple)
    assert any("unencrypted" in w for w in data["warnings"])


def test_redis_tls_settings(monkeypatch, tmp_path):
    driver = redis_driver()
    env = REDIS_ENV | {"REDIS_TLS": "1", "REDIS_VERIFY": "0", "REDIS_USER": "app"}
    got, data = run(redis, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    kwargs = driver.calls[0][1]
    assert kwargs["ssl"] is True and kwargs["ssl_check_hostname"] is False
    assert kwargs["username"] == "app"


def test_redis_cluster_and_sentinel(monkeypatch, tmp_path):
    driver = redis_driver()
    env = REDIS_ENV | {"REDIS_MODE": "cluster", "REDIS_HOST": "a:7000,b:7001"}
    got, data = run(redis, env, driver, monkeypatch, tmp_path, "--info")
    assert got == 0, data
    assert driver.calls[0][1]["nodes"] == [("a", 7000), ("b", 7001)]
    assert items(data, "info")["cluster"] == "ok, 3 nodes, 16384 slots ok"
    driver = redis_driver()
    env = REDIS_ENV | {
        "REDIS_MODE": "sentinel",
        "REDIS_HOST": "s1,s2",
        "REDIS_SENTINEL_MASTER": "m",
    }
    got, data = run(redis, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    assert steps(data)["sentinel"] == "primary of m is 10.0.0.5:6379"
    assert driver.calls[0][1] == [("s1", 26379), ("s2", 26379)]


def test_redis_cluster_node_in_standalone_mode_warns(monkeypatch, tmp_path):
    driver = redis_driver(server={"redis_version": "7", "redis_mode": "cluster"})
    got, data = run(redis, REDIS_ENV, driver, monkeypatch, tmp_path)
    assert got == 0 and any("REDIS_MODE=cluster" in w for w in data["warnings"])


def test_redis_acl_hidden_is_not_visible(monkeypatch, tmp_path):
    driver = redis_driver(acl_error=RuntimeError("NOPERM this user has no permissions"))
    got, data = run(redis, REDIS_ENV, driver, monkeypatch, tmp_path, "--perms")
    assert got == 0 and "not visible" in json.dumps(data["permissions"])


@pytest.mark.parametrize(
    ("error", "code", "exit_code"),
    [
        (RuntimeError("WRONGPASS invalid username-password pair"), "AUTH_FAILED", 3),
        (RuntimeError("NOAUTH Authentication required."), "AUTH_REQUIRED", 3),
        (RuntimeError("ERR DB index is out of range"), "BAD_DB", 2),
        (RuntimeError("MOVED 3999 127.0.0.1:6381"), "CLUSTER_MODE", 2),
        (RuntimeError("LOADING Redis is loading the dataset in memory"), "SERVER_BUSY", 1),
    ],
)
def test_redis_errors(error, code, exit_code, monkeypatch, tmp_path):
    got, data = run(redis, REDIS_ENV, redis_driver(error), monkeypatch, tmp_path)
    expect(got, data, code, exit_code)


def test_redis_tls_against_plain_port(monkeypatch, tmp_path):
    driver = redis_driver(TimeoutError("Timeout connecting to server"))
    got, data = run(redis, REDIS_ENV | {"REDIS_TLS": "1"}, driver, monkeypatch, tmp_path)
    expect(got, data, "TLS_MISMATCH", 2)


@pytest.mark.parametrize(
    "env",
    [
        {"REDIS_HOST": "a,b"},
        {"REDIS_MODE": "sentinel"},
        {"REDIS_MODE": "cluster", "REDIS_DB": "2"},
        {"REDIS_USER": "app", "REDIS_PASSWORD": ""},
    ],
)
def test_redis_settings(env, monkeypatch, tmp_path):
    got, data = run(redis, REDIS_ENV | env, redis_driver(), monkeypatch, tmp_path)
    assert got == 2, data
