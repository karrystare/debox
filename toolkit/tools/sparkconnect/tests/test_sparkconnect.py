"""Spark Connect tool tests."""

from __future__ import annotations

import types

import pytest

from tool_checks import SECRET, items, run_no_sleep, steps
from tool_harness import load_script

sparkconnect = load_script("sparkconnect")


def connect_driver(error=None, denied=False):
    seen = {}

    class Catalog:
        current = ["spark_catalog", "default"]

        def setCurrentCatalog(self, name):  # noqa: N802 - mirrors pyspark
            self.current[0] = name

        def setCurrentDatabase(self, name):  # noqa: N802
            if name == "missing":
                raise RuntimeError("[SCHEMA_NOT_FOUND] The schema `missing` cannot be found.")
            self.current[1] = name

        def currentCatalog(self):  # noqa: N802
            return self.current[0]

        def currentDatabase(self):  # noqa: N802
            return self.current[1]

        def listCatalogs(self):  # noqa: N802
            return [types.SimpleNamespace(name="spark_catalog")]

        def listDatabases(self):  # noqa: N802
            if denied:
                raise RuntimeError("PERMISSION_DENIED: no")
            return [types.SimpleNamespace(name="default"), types.SimpleNamespace(name="sales")]

    class Session:
        version = "4.0.0"
        catalog = Catalog()
        stopped = False

        def sql(self, query):
            answer = "kit" if "current_user" in query else 1
            return types.SimpleNamespace(collect=lambda: [[answer]])

        def stop(self):
            seen["stopped"] = True

    class Builder:
        def remote(self, url):
            seen["url"] = url
            return self

        def getOrCreate(self):  # noqa: N802
            if error:
                raise error
            return Session()

    return types.SimpleNamespace(__version__="4.0.1", builder=Builder, seen=seen)


CONNECT_ENV = {"SPARK_CONNECT_HOST": "sc.example"}


def test_connect_ok_with_info_and_perms(monkeypatch, tmp_path):
    driver = connect_driver()
    got, data = run_no_sleep(sparkconnect, CONNECT_ENV, driver, monkeypatch, tmp_path, "--all")
    assert got == 0, data
    assert steps(data)["query"].startswith("SELECT 1 returned 1 in")
    assert "Spark 4.0.0, client 4.0.1" in steps(data)["query"]
    assert items(data, "info")["user"] == "kit"
    assert items(data, "permissions")["databases"] == ["default", "sales"]
    assert driver.seen["url"] == "sc://sc.example:15002/;user_id=debox-kit"
    assert driver.seen["stopped"]


def test_connect_url_with_token_and_headers(monkeypatch, tmp_path):
    driver = connect_driver()
    env = {
        **CONNECT_ENV,
        "SPARK_CONNECT_TOKEN": SECRET,
        "SPARK_CONNECT_HEADERS": "x-tenant: a b",
        "SPARK_CONNECT_USER": "ann",
    }
    got, data = run_no_sleep(sparkconnect, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    assert driver.seen["url"] == (
        "sc://sc.example:15002/;user_id=ann;use_ssl=true;token=s3cret%23pw%20x;x-tenant=a%20b"
    )
    assert "(token, TLS)" in steps(data)["settings"]


def test_connect_namespace_and_missing_database(monkeypatch, tmp_path):
    env = {**CONNECT_ENV, "SPARK_CONNECT_DATABASE": "sales"}
    got, data = run_no_sleep(sparkconnect, env, connect_driver(), monkeypatch, tmp_path)
    assert got == 0 and steps(data)["namespace"] == "spark_catalog.sales"
    env["SPARK_CONNECT_DATABASE"] = "missing"
    got, data = run_no_sleep(sparkconnect, env, connect_driver(), monkeypatch, tmp_path)
    assert got == 2 and data["error"]["code"] == "NO_DATABASE"


def test_connect_denied_listing_is_not_visible(monkeypatch, tmp_path):
    driver = connect_driver(denied=True)
    got, data = run_no_sleep(sparkconnect, CONNECT_ENV, driver, monkeypatch, tmp_path, "--perms")
    assert got == 0 and items(data, "permissions")["databases"] is None


@pytest.mark.parametrize(
    ("message", "code"),
    [
        ("<_InactiveRpcError: StatusCode.UNAVAILABLE failed to connect>", "CANNOT_CONNECT"),
        ("ssl_transport_security.cc: handshake failed", "TLS_FAILED"),
        ("StatusCode.UNAUTHENTICATED: invalid token", "AUTH_FAILED"),
    ],
)
def test_connect_errors(monkeypatch, tmp_path, message, code):
    driver = connect_driver(error=RuntimeError(message))
    got, data = run_no_sleep(sparkconnect, CONNECT_ENV, driver, monkeypatch, tmp_path)
    assert got != 0 and data["error"]["code"] == code, data


def test_connect_deadline(monkeypatch, tmp_path):
    import threading

    gate = threading.Event()

    class Slow:
        def remote(self, url):
            return self

        def getOrCreate(self):  # noqa: N802
            gate.wait(5)
            raise RuntimeError("late")

    driver = types.SimpleNamespace(__version__="4", builder=Slow)
    env = {**CONNECT_ENV, "SPARK_CONNECT_TIMEOUT": "0.2"}
    got, data = run_no_sleep(sparkconnect, env, driver, monkeypatch, tmp_path)
    gate.set()
    assert got == 1 and data["error"]["code"] == "TIMEOUT"


@pytest.mark.parametrize(
    "env",
    [
        {},
        {"SPARK_CONNECT_HOST": "sc://x"},
        {"SPARK_CONNECT_HOST": "a,b"},
        {"SPARK_CONNECT_HOST": "x", "SPARK_CONNECT_HEADERS": "nocolon"},
    ],
)
def test_connect_bad_settings(monkeypatch, tmp_path, env):
    got, data = run_no_sleep(sparkconnect, env, connect_driver(), monkeypatch, tmp_path)
    assert got == 2, data
