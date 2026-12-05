"""Memcached tool tests."""

from __future__ import annotations

import pytest

from tool_checks import NS, SECRET, expect, items, run, steps
from tool_harness import load_script

memcached = load_script("memcached")
MC_ENV = {"MEMCACHED_HOST": "mc1,mc2:11212"}


def mc_driver(error=None, store_ok=True):
    calls = []

    class Client:
        def __init__(self, server, **kwargs):
            calls.append(("client", server, kwargs.get("tls_context") is not None))
            self.store = {}

        def set(self, key, value, expire=0, noreply=True):
            calls.append(("set", key, value))
            if error:
                raise error
            self.store[key] = value
            return store_ok

        def get(self, key):
            return self.store.get(key)

        def delete(self, key, noreply=True):
            calls.append(("delete", key))

        def stats(self):
            if error:
                raise error
            return {
                b"version": b"1.6.29",
                b"curr_items": b"5",
                b"limit_maxbytes": b"67108864",
                b"bytes": b"1048576",
                b"get_hits": b"3",
                b"get_misses": b"1",
            }

        def close(self):
            pass

    return NS(Client=Client, calls=calls)


def test_memcached_each_server_stats_and_write(monkeypatch, tmp_path):
    driver = mc_driver()
    env = MC_ENV | {"MEMCACHED_WRITE_TEST": "1"}
    got, data = run(memcached, env, driver, monkeypatch, tmp_path, "--info")
    assert got == 0, data
    assert "memcached 1.6.29, 5 items, wrote and deleted debox-kit:" in steps(data)["mc2:11212"]
    info = items(data, "info")
    assert info["mc1:11211 hit_rate"] == "75.0%"
    assert info["mc1:11211 memory"] == "1.0 of 64 MB"


def test_memcached_login_is_sent_first(monkeypatch, tmp_path):
    driver = mc_driver()
    env = {"MEMCACHED_HOST": "mc1", "MEMCACHED_USER": "kit", "MEMCACHED_PASSWORD": SECRET}
    got, data = run(memcached, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    assert ("set", "debox-kit-auth", f"kit {SECRET}".encode()) in driver.calls


@pytest.mark.parametrize(
    ("error", "code", "exit_code"),
    [
        (RuntimeError("b'authentication failure'"), "AUTH_FAILED", 3),
        (RuntimeError("b'unauthenticated'"), "AUTH_REQUIRED", 3),
        (RuntimeError("MemcacheUnexpectedCloseError"), "CONNECTION_CLOSED", 1),
    ],
)
def test_memcached_errors(error, code, exit_code, monkeypatch, tmp_path):
    env = {"MEMCACHED_HOST": "mc1", "MEMCACHED_USER": "kit", "MEMCACHED_PASSWORD": SECRET}
    got, data = run(memcached, env, mc_driver(error), monkeypatch, tmp_path)
    expect(got, data, code, exit_code)


def test_memcached_needs_user_and_password(monkeypatch, tmp_path):
    env = {"MEMCACHED_HOST": "mc1", "MEMCACHED_USER": "kit"}
    got, data = run(memcached, env, mc_driver(), monkeypatch, tmp_path)
    expect(got, data, "MISSING_SETTING", 2)
