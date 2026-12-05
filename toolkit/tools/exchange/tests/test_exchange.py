"""Exchange tool tests."""

from __future__ import annotations

import base64
import json
import types

import pytest

from tool_checks import SECRET, items, run, steps
from tool_harness import FakeRequests, FakeResponse, load_script

exchange = load_script("exchange")
GRAPH_ENV = {
    "EXCHANGE_MODE": "graph",
    "EXCHANGE_MAILBOX": "kit@example.com",
    "EXCHANGE_TENANT_ID": "tenant",
    "EXCHANGE_CLIENT_ID": "app",
    "EXCHANGE_CLIENT_SECRET": SECRET,
}


def jwt(claims):
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"h.{payload}.s"


def graph_driver(token_result=None, inbox=None):
    token = jwt({"roles": ["Mail.Read"]})
    box = "/v1.0/users/kit%40example.com"
    routes = {
        f"{box}/mailFolders/inbox": inbox
        or FakeResponse(200, {"totalItemCount": 12, "unreadItemCount": 3}),
        box: FakeResponse(200, {"displayName": "Kit", "mail": "kit@example.com"}),
        f"{box}/mailFolders": FakeResponse(200, {"value": [{"displayName": "Inbox"}]}),
    }
    requests = FakeRequests(routes)

    class App:
        def __init__(self, client_id, **kwargs):
            self.kwargs = kwargs

        def acquire_token_for_client(self, scopes):
            return token_result or {"access_token": token}

    return types.SimpleNamespace(
        requests=requests,
        msal=lambda: types.SimpleNamespace(ConfidentialClientApplication=App),
        token=token,
    )


def test_exchange_graph_inbox_and_roles(monkeypatch, tmp_path):
    driver = graph_driver()
    got, data = run(exchange, GRAPH_ENV, driver, monkeypatch, tmp_path, "--all")
    assert got == 0, data
    assert steps(data)["inbox"] == "12 messages, 3 unread (read-only)"
    assert items(data, "info")["user"] == "Kit <kit@example.com>"
    perms = items(data, "permissions")
    assert perms["folders"] == ["Inbox"] and perms["token_roles"] == ["Mail.Read"]
    assert driver.token not in json.dumps(data)


@pytest.mark.parametrize(
    ("kwargs", "code", "exit_code"),
    [
        (
            {"token_result": {"error": "invalid_client", "error_description": "AADSTS7000215"}},
            "BAD_CLIENT_SECRET",
            3,
        ),
        (
            {
                "inbox": FakeResponse(
                    403, {"error": {"code": "ErrorAccessDenied", "message": "Access is denied."}}
                )
            },
            "ACCESS_DENIED",
            3,
        ),
        (
            {
                "inbox": FakeResponse(
                    404, {"error": {"code": "ResourceNotFound", "message": "not found"}}
                )
            },
            "NO_MAILBOX",
            2,
        ),
    ],
)
def test_exchange_graph_errors(kwargs, code, exit_code, monkeypatch, tmp_path):
    got, data = run(exchange, GRAPH_ENV, graph_driver(**kwargs), monkeypatch, tmp_path)
    assert (data["error"]["code"], got) == (code, exit_code), data


def ews_driver(error=None):
    calls = []

    class Account:
        def __init__(self, address, config, autodiscover, access_type):
            calls.append(("account", address, autodiscover, access_type, config["auth_type"]))
            if error:
                raise error
            self.protocol = types.SimpleNamespace(
                service_endpoint=config.get("service_endpoint")
                or "https://found/EWS/Exchange.asmx",
                close=lambda: calls.append("close"),
            )
            self.inbox = types.SimpleNamespace(total_count=7, unread_count=1)
            self.version = types.SimpleNamespace(build="15.2", api_version="Exchange2016")
            self.msg_folder_root = types.SimpleNamespace(
                children=[
                    types.SimpleNamespace(name="Inbox"),
                    types.SimpleNamespace(name="Archive"),
                ]
            )

    lib = types.SimpleNamespace(
        protocol=types.SimpleNamespace(
            BaseProtocol=types.SimpleNamespace(), NoVerifyHTTPAdapter="nv"
        ),
        Credentials=lambda user, password: ("creds", user),
        OAuth2Credentials=lambda **kw: ("oauth", kw["client_id"]),
        Identity=lambda **kw: kw,
        Configuration=lambda **kw: kw,
        Account=Account,
        NTLM="NTLM",
        BASIC="BASIC",
        OAUTH2="OAUTH2",
        DELEGATE="delegate",
        IMPERSONATION="impersonation",
    )
    return types.SimpleNamespace(exchangelib=lambda: lib, calls=calls, lib=lib)


EWS_ENV = {
    "EXCHANGE_MAILBOX": "kit@example.com",
    "EXCHANGE_USER": "EXAMPLE\\kit",
    "EXCHANGE_PASSWORD": SECRET,
    "EXCHANGE_SERVER": "mail.example.com",
}


def test_exchange_ews_ntlm(monkeypatch, tmp_path):
    driver = ews_driver()
    got, data = run(exchange, EWS_ENV, driver, monkeypatch, tmp_path, "--all")
    assert got == 0, data
    assert steps(data)["inbox"] == "7 messages, 1 unread (read-only)"
    assert items(data, "permissions")["folders"] == ["Archive", "Inbox"]
    assert ("account", "kit@example.com", False, "delegate", "NTLM") in driver.calls
    assert items(data, "info")["ews_url"] == "https://mail.example.com/EWS/Exchange.asmx"


def test_exchange_ews_oauth_autodiscover_no_verify(monkeypatch, tmp_path):
    driver = ews_driver()
    env = {
        "EXCHANGE_MAILBOX": "kit@example.com",
        "EXCHANGE_EWS_AUTH": "oauth",
        "EXCHANGE_TENANT_ID": "t",
        "EXCHANGE_CLIENT_ID": "app",
        "EXCHANGE_CLIENT_SECRET": SECRET,
        "EXCHANGE_VERIFY": "0",
    }
    got, data = run(exchange, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    assert ("account", "kit@example.com", True, "impersonation", "OAUTH2") in driver.calls
    assert driver.lib.protocol.BaseProtocol.HTTP_ADAPTER_CLS == "nv"
    assert any("verification is off" in w for w in data["warnings"])


def test_exchange_ews_wrong_password(monkeypatch, tmp_path):
    driver = ews_driver(RuntimeError("UnauthorizedError: Invalid credentials for https://x (401)"))
    got, data = run(exchange, EWS_ENV, driver, monkeypatch, tmp_path)
    assert (data["error"]["code"], got) == ("AUTH_FAILED", 3), data


@pytest.mark.parametrize(
    "env",
    [
        {"EXCHANGE_MAILBOX": "kit"},
        {"EXCHANGE_USER": "kit"},
        {"EXCHANGE_MODE": "graph"},
    ],
)
def test_exchange_settings(env, monkeypatch, tmp_path):
    got, data = run(exchange, EWS_ENV | env, ews_driver(), monkeypatch, tmp_path)
    assert got == 2, data
