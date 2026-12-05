"""Azure Blob tool tests."""

from __future__ import annotations

import types

import pytest

from tool_checks import SECRET, items, rule_case, steps
from tool_harness import isolate, load_script, run_json

azb = load_script("azureblob")
AZ_URL = "https://acct.blob.core.windows.net"


def azb_driver(error=None):
    calls = []

    class Container:
        def get_container_properties(self):
            if error:
                raise error
            return types.SimpleNamespace(
                public_access=None, lease=types.SimpleNamespace(state="available")
            )

        def walk_blobs(self, name_starts_with, delimiter):
            calls.append(("walk", name_starts_with))
            return [types.SimpleNamespace(name="in/"), types.SimpleNamespace(name="a.csv")]

    class Blob:
        def __init__(self, container, name):
            self.name = name

        def upload_blob(self, data, overwrite):
            calls.append(("upload", self.name))

        def delete_blob(self):
            calls.append(("delete", self.name))

    class Service:
        def __init__(self, url, credential=None, **kw):
            calls.append(("service", url, credential))

        @classmethod
        def from_connection_string(cls, conn, **kw):
            calls.append(("conn", conn))
            return cls("conn")

        def get_container_client(self, name):
            return Container()

        def get_blob_client(self, container, name):
            return Blob(container, name)

        def list_containers(self, results_per_page):
            if error:
                raise error
            return [types.SimpleNamespace(name="data")]

        def get_account_information(self):
            return {"account_kind": "StorageV2", "sku_name": "Standard_LRS", "is_hns_enabled": True}

        def close(self):
            calls.append(("close",))

    identity = types.SimpleNamespace(
        ClientSecretCredential=lambda t, c, s: ("sp", t, c),
        DefaultAzureCredential=lambda **kw: ("default",),
    )
    return types.SimpleNamespace(
        __version__="12.19", BlobServiceClient=Service, identity=lambda: identity, calls=calls
    )


def test_azureblob_key_container_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, azb, tmp_path)
    driver = azb_driver()
    env = {
        "AZBLOB_ACCOUNT_URL": AZ_URL,
        "AZBLOB_KEY": SECRET,
        "AZBLOB_CONTAINER": "data",
        "AZBLOB_PREFIX": "in/",
        "AZBLOB_WRITE_TEST": "1",
    }
    code, data = run_json(azb, env, driver, "--all")
    assert code == 0, data
    assert driver.calls[0] == ("service", AZ_URL, {"account_name": "acct", "account_key": SECRET})
    assert ("walk", "in/") in driver.calls
    assert items(data, "info")["account_info"] == "StorageV2 Standard_LRS (Data Lake Gen2)"
    assert items(data, "permissions")["entries"] == ["in/", "a.csv"]
    assert any(c[0] == "delete" for c in driver.calls)


def test_azureblob_connection_string_and_sas(monkeypatch, tmp_path):
    isolate(monkeypatch, azb, tmp_path)
    driver = azb_driver()
    conn = (
        f"DefaultEndpointsProtocol=https;AccountName=acct;AccountKey={SECRET};"
        "EndpointSuffix=core.windows.net"
    )
    code, data = run_json(azb, {"AZBLOB_CONNECTION_STRING": conn}, driver, "--perms")
    assert code == 0 and driver.calls[0] == ("conn", conn)
    assert steps(data)["settings"] == f"connection-string @ {AZ_URL}"
    assert items(data, "permissions")["visible_containers"] == ["data"]
    driver = azb_driver()
    code, _ = run_json(azb, {"AZBLOB_ACCOUNT_URL": AZ_URL, "AZBLOB_SAS": "?sv=1&sig=x"}, driver)
    assert code == 0 and driver.calls[0][2] == "sv=1&sig=x"


def test_azureblob_entra(monkeypatch, tmp_path):
    isolate(monkeypatch, azb, tmp_path)
    driver = azb_driver()
    env = {
        "AZBLOB_ACCOUNT_URL": AZ_URL,
        "AZBLOB_TENANT_ID": "t",
        "AZBLOB_CLIENT_ID": "c",
        "AZBLOB_CLIENT_SECRET": SECRET,
    }
    code, _ = run_json(azb, env, driver)
    assert code == 0 and driver.calls[0][2] == ("sp", "t", "c")


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"AZBLOB_ACCOUNT_URL": "acct.blob.core.windows.net"}, "BAD_SETTING"),
        ({"AZBLOB_ACCOUNT_URL": AZ_URL + "?sv=1"}, "BAD_SETTING"),
        ({"AZBLOB_ACCOUNT_URL": AZ_URL, "AZBLOB_WRITE_TEST": "1"}, "MISSING_SETTING"),
        ({"AZBLOB_CONNECTION_STRING": "junk"}, "BAD_SETTING"),
    ],
)
def test_azureblob_bad_settings(env, code, monkeypatch, tmp_path):
    isolate(monkeypatch, azb, tmp_path)
    got, data = run_json(azb, env, azb_driver())
    assert (got, data["error"]["code"]) == (2, code)


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        (
            "Server failed to authenticate the request. ErrorCode:AuthenticationFailed",
            "AUTH_FAILED",
            3,
        ),
        ("ErrorCode:AuthorizationPermissionMismatch", "ACCESS_DENIED", 3),
        ("ErrorCode:ContainerNotFound", "NO_CONTAINER", 2),
        (
            "ClientAuthenticationError: AADSTS7000215: Invalid client secret",
            "ENTRA_LOGIN_FAILED",
            3,
        ),
    ],
)
def test_azureblob_rules(text, code, exit_code, monkeypatch, tmp_path):
    env = {"AZBLOB_ACCOUNT_URL": AZ_URL, "AZBLOB_KEY": SECRET, "AZBLOB_CONTAINER": "data"}
    rule_case(azb, env, azb_driver(RuntimeError(text)), code, exit_code, monkeypatch, tmp_path)
