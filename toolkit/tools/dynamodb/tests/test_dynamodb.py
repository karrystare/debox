"""DynamoDB tool tests."""

from __future__ import annotations

import types

import pytest

from tool_checks import SECRET, error_rule_case
from tool_harness import isolate, load_script, run_json

ddb = load_script("dynamodb")
DDB_ENV = {
    "DYNAMODB_REGION": "eu-west-1",
    "DYNAMODB_ACCESS_KEY_ID": "AKIAEXAMPLE",
    "DYNAMODB_SECRET_ACCESS_KEY": SECRET,
}


def ddb_driver(error=None):
    calls = []

    class Client:
        def __init__(self, name, kw):
            calls.append(("client", name, kw))

        def list_tables(self, Limit):  # noqa: N803 - boto3 names
            if error:
                raise error
            return {"TableNames": ["orders"]}

        def describe_table(self, TableName):  # noqa: N803
            return {
                "Table": {
                    "TableStatus": "ACTIVE",
                    "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
                    "ItemCount": 3,
                }
            }

        def describe_limits(self):
            return {"TableMaxReadCapacityUnits": 40000, "ResponseMetadata": {}}

        def get_caller_identity(self):
            return {"Arn": "arn:aws:iam::1:user/app"}

        def close(self):
            calls.append(("close",))

    class Session:
        def __init__(self, **kw):
            calls.append(("session", kw))
            self.region_name = kw.get("region_name")

        def client(self, name, **kw):
            return Client(name, kw)

    config = types.SimpleNamespace(Config=lambda **kw: ("config", kw["connect_timeout"]))
    return types.SimpleNamespace(__version__="1.34", Session=Session, config=config, calls=calls)


def test_dynamodb_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, ddb, tmp_path)
    driver = ddb_driver()
    code, data = run_json(ddb, DDB_ENV | {"DYNAMODB_TABLE": "orders"}, driver, "--all")
    assert code == 0, data
    session_kw = driver.calls[0][1]
    assert (
        session_kw["aws_secret_access_key"] == SECRET and session_kw["region_name"] == "eu-west-1"
    )
    steps = {s["name"]: s["detail"] for s in data["steps"]}
    assert steps["network"] == "dynamodb.eu-west-1.amazonaws.com:443 reachable"
    info = {i["name"]: i["value"] for i in data["info"]}
    perms = {i["name"]: i["value"] for i in data["permissions"]}
    assert info["identity"] == "arn:aws:iam::1:user/app" and info["table_keys"] == "id (HASH)"
    assert perms["visible_tables"] == ["orders"]
    assert perms["account_limits"] == {"TableMaxReadCapacityUnits": 40000}


def test_dynamodb_local_endpoint_and_profile(monkeypatch, tmp_path):
    isolate(monkeypatch, ddb, tmp_path)
    driver = ddb_driver()
    env = {
        "DYNAMODB_REGION": "us-east-1",
        "DYNAMODB_PROFILE": "dev",
        "DYNAMODB_ENDPOINT": "http://localhost:8000",
    }
    code, data = run_json(ddb, env, driver, "--info")
    assert code == 0 and driver.calls[0][1] == {"profile_name": "dev", "region_name": "us-east-1"}
    assert driver.calls[1][2]["endpoint_url"] == "http://localhost:8000"
    assert "identity" not in {i["name"] for i in data["info"]}


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"DYNAMODB_ACCESS_KEY_ID": "AKIA"}, "MISSING_SETTING"),
        ({"DYNAMODB_ENDPOINT": "localhost:8000"}, "BAD_SETTING"),
    ],
)
def test_dynamodb_bad_settings(env, code, monkeypatch, tmp_path):
    isolate(monkeypatch, ddb, tmp_path)
    got, data = run_json(ddb, env, ddb_driver())
    assert (got, data["error"]["code"]) == (2, code)


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        (
            "An error occurred (UnrecognizedClientException): The security token included in the "
            "request is invalid.",
            "AUTH_FAILED",
            3,
        ),
        (
            "An error occurred (ExpiredTokenException): The security token has expired",
            "TOKEN_EXPIRED",
            3,
        ),
        (
            "(AccessDeniedException): not authorized to perform: dynamodb:ListTables",
            "ACCESS_DENIED",
            3,
        ),
        ("NoCredentialsError: Unable to locate credentials", "NO_CREDENTIALS", 2),
        ("EndpointConnectionError: Could not connect to the endpoint URL", "CANNOT_CONNECT", 1),
    ],
)
def test_dynamodb_rules(text, code, exit_code, monkeypatch, tmp_path):
    error_rule_case(ddb, DDB_ENV, ddb_driver, text, code, exit_code, monkeypatch, tmp_path)
