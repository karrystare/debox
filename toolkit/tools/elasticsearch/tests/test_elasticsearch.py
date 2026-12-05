"""Elasticsearch / OpenSearch tool tests."""

from __future__ import annotations

import base64

import pytest

from tool_checks import SECRET
from tool_harness import FakeRequests, FakeResponse, isolate, load_script, run_json

es = load_script("elasticsearch")
ES_ENV = {"ES_URL": "https://es.example:9200", "ES_USER": "app", "ES_PASSWORD": SECRET}


def es_routes(distribution=None, health="green"):
    version = {"number": "8.15.0", "lucene_version": "9.11"}
    if distribution:
        version["distribution"] = distribution
    return {
        "/": FakeResponse(200, {"cluster_name": "c1", "name": "n1", "version": version}),
        "/_cluster/health": FakeResponse(
            200, {"status": health, "number_of_nodes": 3, "active_shards": 10}
        ),
        "/_security/_authenticate": FakeResponse(
            200,
            {"username": "app", "roles": ["reader"], "authentication_realm": {"name": "native1"}},
        ),
        "/_security/user/_has_privileges": FakeResponse(
            200, {"cluster": {"monitor": True, "manage": False}}
        ),
        "/_cat/indices": FakeResponse(200, [{"index": "logs"}, {"index": ".kibana"}]),
        "/_plugins/_security/api/account": FakeResponse(
            200, {"user_name": "admin", "roles": ["all_access"], "backend_roles": ["admin"]}
        ),
    }


def test_elasticsearch_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, es, tmp_path)
    driver = FakeRequests(es_routes())
    code, data = run_json(es, ES_ENV, driver, "--all")
    assert code == 0, data
    info = {i["name"]: i["value"] for i in data["info"]}
    perms = {i["name"]: i["value"] for i in data["permissions"]}
    assert info["user"] == "app (realm native1)" and info["nodes"] == 3
    assert perms["roles"] == ["reader"] and perms["cluster_privileges"] == ["monitor"]
    assert perms["visible_indices"] == ["logs"]
    method, url, kwargs = driver.calls[0]
    assert url == "https://es.example:9200/" and kwargs["verify"] is True
    assert sum(1 for c in driver.calls if "_authenticate" in c[1]) == 1


def test_opensearch_account_and_red_health(monkeypatch, tmp_path):
    isolate(monkeypatch, es, tmp_path)
    driver = FakeRequests(es_routes("opensearch", "red"))
    code, data = run_json(es, ES_ENV, driver, "--all")
    perms = {i["name"]: i["value"] for i in data["permissions"]}
    assert code == 0 and perms["roles"] == ["admin", "all_access"]
    assert "cluster_privileges" not in perms and any("red" in w for w in data["warnings"])


def test_elasticsearch_apikey_and_cloud_id(monkeypatch, tmp_path):
    isolate(monkeypatch, es, tmp_path)
    cloud = "dep:" + base64.b64encode(b"eu-west-1.aws.found.io:443$abc$kib").decode()
    driver = FakeRequests(es_routes())
    code, data = run_json(es, {"ES_CLOUD_ID": cloud, "ES_API_KEY": SECRET}, driver)
    _, url, kwargs = driver.calls[0]
    assert code == 0 and url == "https://abc.eu-west-1.aws.found.io:443/"
    assert kwargs["headers"]["Authorization"] == f"ApiKey {SECRET}"


@pytest.mark.parametrize(
    ("status", "code", "exit_code"),
    [(401, "AUTH_FAILED", 3), (403, "ACCESS_DENIED", 3), (502, "HTTP_ERROR", 1)],
)
def test_elasticsearch_http_errors(status, code, exit_code, monkeypatch, tmp_path):
    isolate(monkeypatch, es, tmp_path)
    got, data = run_json(es, ES_ENV, FakeRequests({"/": FakeResponse(status)}))
    assert (got, data["error"]["code"]) == (exit_code, code)


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"ES_URL": "es.example:9200"}, "BAD_SETTING"),
        ({"ES_URL": "https://u:p@es.example"}, "BAD_SETTING"),
        ({"ES_CLOUD_ID": "x:!!!"}, "BAD_SETTING"),
        ({"ES_URL": "https://es", "ES_AUTH": "bearer"}, "MISSING_SETTING"),
    ],
)
def test_elasticsearch_bad_settings(env, code, monkeypatch, tmp_path):
    isolate(monkeypatch, es, tmp_path)
    got, data = run_json(es, env, FakeRequests({}))
    assert (got, data["error"]["code"]) == (2, code)


def test_elasticsearch_network_rule(monkeypatch, tmp_path):
    isolate(monkeypatch, es, tmp_path)
    error = RuntimeError("HTTPSConnectionPool: Max retries exceeded (NewConnectionError)")
    got, data = run_json(es, ES_ENV, FakeRequests({}, error))
    assert (got, data["error"]["code"]) == (1, "CANNOT_CONNECT")
