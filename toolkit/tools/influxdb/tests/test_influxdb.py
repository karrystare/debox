"""InfluxDB tool tests."""

from __future__ import annotations

import pytest

from tool_checks import SECRET
from tool_harness import FakeRequests, FakeResponse, isolate, load_script, run_json

influx = load_script("influxdb")


def ping(version):
    return FakeResponse(204, None, {"X-Influxdb-Version": version, "X-Influxdb-Build": "OSS"})


def test_influxdb_v2(monkeypatch, tmp_path):
    isolate(monkeypatch, influx, tmp_path)
    driver = FakeRequests(
        {
            "/ping": ping("v2.7.1"),
            "/api/v2/orgs": FakeResponse(200, {"orgs": [{"name": "demo"}]}),
            "/api/v2/buckets": FakeResponse(200, {"buckets": [{"name": "metrics"}]}),
            "/health": FakeResponse(200, {"status": "pass", "version": "v2.7.1"}),
        }
    )
    env = {"INFLUX_URL": "http://i:8086", "INFLUX_TOKEN": SECRET, "INFLUX_DATABASE": "metrics"}
    code, data = run_json(influx, env, driver, "--all")
    assert code == 0, data
    assert driver.calls[1][2]["headers"]["Authorization"] == f"Token {SECRET}"
    perms = {i["name"]: i["value"] for i in data["permissions"]}
    assert perms["visible_buckets"] == ["metrics"]
    env["INFLUX_DATABASE"] = "other"
    assert run_json(influx, env, driver)[1]["error"]["code"] == "NO_BUCKET"
    del env["INFLUX_TOKEN"]
    assert run_json(influx, env, driver)[1]["error"]["code"] == "MISSING_SETTING"


def test_influxdb_v1(monkeypatch, tmp_path):
    isolate(monkeypatch, influx, tmp_path)
    query = {"results": [{"series": [{"values": [["demo"], ["_internal"]]}]}]}
    driver = FakeRequests({"/ping": ping("1.8.10"), "/query": FakeResponse(200, query)})
    env = {"INFLUX_URL": "http://i:8086", "INFLUX_USER": "u", "INFLUX_PASSWORD": SECRET}
    code, data = run_json(influx, env | {"INFLUX_DATABASE": "demo"}, driver, "--perms")
    assert code == 0, data
    assert driver.calls[1][2]["auth"] == ("u", SECRET)
    code, data = run_json(influx, env | {"INFLUX_DATABASE": "nope"}, driver)
    assert (code, data["error"]["code"]) == (2, "NO_DATABASE")


def test_influxdb_v1_query_error(monkeypatch, tmp_path):
    isolate(monkeypatch, influx, tmp_path)
    query = {"results": [{"error": "user not authorized to execute statement"}]}
    driver = FakeRequests({"/ping": ping("1.8.10"), "/query": FakeResponse(200, query)})
    code, data = run_json(influx, {"INFLUX_URL": "http://i:8086"}, driver)
    assert (code, data["error"]["code"]) == (3, "ACCESS_DENIED")


def test_influxdb_v3(monkeypatch, tmp_path):
    isolate(monkeypatch, influx, tmp_path)
    driver = FakeRequests(
        {
            "/ping": ping("3.1.0"),
            "/api/v3/configure/database": FakeResponse(200, [{"iox::database": "demo"}]),
            "/api/v3/query_sql": FakeResponse(200, [{"one": 1}]),
        }
    )
    env = {"INFLUX_URL": "http://i:8181", "INFLUX_TOKEN": SECRET, "INFLUX_DATABASE": "demo"}
    code, data = run_json(influx, env, driver, "--perms")
    assert code == 0, data
    assert driver.calls[1][2]["headers"]["Authorization"] == f"Bearer {SECRET}"
    steps = {s["name"]: s["detail"] for s in data["steps"]}
    assert steps["SELECT 1"] == "1"


@pytest.mark.parametrize(
    ("version", "api"), [("1.8", "v1"), ("v2.7", "v2"), ("", "v2"), ("3.0", "v3")]
)
def test_influxdb_detect_api(version, api):
    assert influx.detect_api(version, "auto") == api
    assert influx.detect_api(version, "v1") == "v1"


def test_influxdb_auth_failure(monkeypatch, tmp_path):
    isolate(monkeypatch, influx, tmp_path)
    driver = FakeRequests({"/ping": ping("2.7"), "/api/v2/orgs": FakeResponse(401, {})})
    env = {"INFLUX_URL": "https://i", "INFLUX_TOKEN": SECRET}
    code, data = run_json(influx, env, driver)
    assert (code, data["error"]["code"]) == (3, "AUTH_FAILED")
