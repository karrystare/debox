"""Cosmos DB tool tests."""

from __future__ import annotations

import types

import pytest

from tool_checks import SECRET, error_rule_case
from tool_harness import isolate, load_script, run_json

cosmos = load_script("cosmosdb")
COSMOS_ENV = {"COSMOS_URL": "https://acct.documents.azure.com:443/", "COSMOS_KEY": SECRET}


def cosmos_driver(error=None):
    calls = []

    class Container:
        def read(self):
            return {"partitionKey": {"paths": ["/id"]}, "defaultTtl": None}

        def query_items(self, query, enable_cross_partition_query):
            calls.append(("query", query))
            return iter([1])

    class Database:
        def read(self):
            return {}

        def get_container_client(self, name):
            return Container()

        def list_containers(self):
            return [{"id": "items"}]

    class Client:
        def __init__(self, url, credential, **kw):
            calls.append(("client", url, credential, kw))

        def get_database_account(self):
            if error:
                raise error
            return types.SimpleNamespace(
                ReadableLocations=[{"name": "West Europe"}],
                WritableLocations=[{"name": "West Europe"}],
                ConsistencyPolicy={"defaultConsistencyLevel": "Session"},
            )

        def list_databases(self, max_item_count):
            return [{"id": "shop"}]

        def get_database_client(self, name):
            return Database()

    identity = types.SimpleNamespace(
        ClientSecretCredential=lambda t, c, s: ("sp", t, c),
        DefaultAzureCredential=lambda **kw: ("default",),
    )
    return types.SimpleNamespace(
        __version__="4.7", CosmosClient=Client, identity=lambda: identity, calls=calls
    )


def test_cosmosdb_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, cosmos, tmp_path)
    driver = cosmos_driver()
    env = COSMOS_ENV | {"COSMOS_DATABASE": "shop", "COSMOS_CONTAINER": "items"}
    code, data = run_json(cosmos, env, driver, "--all")
    assert code == 0, data
    assert driver.calls[0][2] == SECRET and ("query", "SELECT VALUE 1") in driver.calls
    info = {i["name"]: i["value"] for i in data["info"]}
    perms = {i["name"]: i["value"] for i in data["permissions"]}
    assert info["consistency"] == "Session" and info["partition_key"] == ["/id"]
    assert perms["visible_databases"] == ["shop"] and perms["visible_containers"] == ["items"]


def test_cosmosdb_entra_service_principal(monkeypatch, tmp_path):
    isolate(monkeypatch, cosmos, tmp_path)
    driver = cosmos_driver()
    env = {
        "COSMOS_URL": "https://acct.documents.azure.com/",
        "COSMOS_TENANT_ID": "t",
        "COSMOS_CLIENT_ID": "c",
        "COSMOS_CLIENT_SECRET": SECRET,
    }
    code, _ = run_json(cosmos, env, driver)
    assert code == 0 and driver.calls[0][2] == ("sp", "t", "c")


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"COSMOS_URL": "http://acct"}, "BAD_SETTING"),
        ({"COSMOS_URL": "https://acct", "COSMOS_CLIENT_ID": "c"}, "MISSING_SETTING"),
        (
            {"COSMOS_URL": "https://acct", "COSMOS_KEY": "k", "COSMOS_CONTAINER": "c"},
            "MISSING_SETTING",
        ),
    ],
)
def test_cosmosdb_bad_settings(env, code, monkeypatch, tmp_path):
    isolate(monkeypatch, cosmos, tmp_path)
    got, data = run_json(cosmos, env, cosmos_driver())
    assert (got, data["error"]["code"]) == (2, code)


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        ("(Unauthorized) The input authorization token can't serve the request", "AUTH_FAILED", 3),
        (
            "Request originated from IP 1.2.3.4 through public internet. This is blocked by your "
            "Cosmos DB account firewall settings.",
            "FIREWALL",
            3,
        ),
        (
            "(Forbidden) Status code: 403 does not have required RBAC permissions",
            "ACCESS_DENIED",
            3,
        ),
        ("ServiceRequestError: Failed to establish a new connection", "CANNOT_CONNECT", 1),
    ],
)
def test_cosmosdb_rules(text, code, exit_code, monkeypatch, tmp_path):
    error_rule_case(cosmos, COSMOS_ENV, cosmos_driver, text, code, exit_code, monkeypatch, tmp_path)
