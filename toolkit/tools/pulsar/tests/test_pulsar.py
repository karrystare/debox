"""Pulsar tool tests."""

from __future__ import annotations

import json

import pytest

from tool_checks import NS, SECRET, expect, items, run, steps
from tool_harness import FakeRequests, FakeResponse, load_script

pulsar = load_script("pulsar")
TOPIC = "persistent://acme/orders/new"
PULSAR_ENV = {"PULSAR_URL": "pulsar+ssl://p1:6651", "PULSAR_TOPIC": TOPIC, "PULSAR_TOKEN": SECRET}


def pulsar_driver(lookup_error=None, routes=None, partitions=1):
    calls = []

    class Client:
        def __init__(self, url, **kwargs):
            calls.append(("client", url, kwargs))

        def get_topic_partitions(self, topic):
            if lookup_error:
                raise lookup_error
            return [f"{topic}-partition-{i}" for i in range(partitions)]

        def create_producer(self, topic, producer_name):
            return NS(
                send=lambda data: calls.append(("send", data)) or "(1,2,-1,-1)", close=lambda: None
            )

        def create_reader(self, topic, message_id, start_message_id_inclusive):
            sent = next(c[1] for c in calls if c[0] == "send")
            return NS(read_next=lambda timeout_millis: NS(data=lambda: sent), close=lambda: None)

        def close(self):
            calls.append("close")

    return NS(
        __version__="3.5",
        Client=Client,
        AuthenticationToken=lambda token: ("token",),
        AuthenticationOauth2=lambda params: ("oauth2", json.loads(params)),
        AuthenticationBasic=lambda user, password: ("basic", user),
        AuthenticationTLS=lambda cert, key: ("tls",),
        requests=FakeRequests(routes or {}),
        calls=calls,
    )


def test_pulsar_lookup_write_and_admin(monkeypatch, tmp_path):
    routes = {
        "/admin/v2/clusters": FakeResponse(200, ["c1"]),
        "/admin/v2/persistent/acme/orders": FakeResponse(200, []),
        "/admin/v2/persistent/acme/orders/partitioned": FakeResponse(200, [TOPIC]),
        "/admin/v2/persistent/acme/orders/new/stats": FakeResponse(
            200, {"publishers": [{}], "subscriptions": {"s": {}}, "storageSize": 10}
        ),
        "/admin/v2/namespaces/acme/orders/permissions": FakeResponse(403, {}),
    }
    driver = pulsar_driver(routes=routes, partitions=3)
    env = PULSAR_ENV | {"PULSAR_WRITE_TEST": "1", "PULSAR_ADMIN_URL": "https://p1:8443"}
    got, data = run(pulsar, env, driver, monkeypatch, tmp_path, "--all")
    assert got == 0, data
    assert steps(data)["lookup"].startswith(f"{TOPIC} (3 partitions)")
    assert "read back one message" in steps(data)["write test"]
    info = items(data, "info")
    assert info["clusters"] == ["c1"]
    assert info["topic_stats"] == "1 producers, 1 subscriptions, 10 bytes stored"
    assert "not visible" in json.dumps(data["permissions"])
    assert not data["warnings"]
    admin_call = driver.requests.calls[0]
    assert admin_call[2]["headers"]["Authorization"] == f"Bearer {SECRET}"


def test_pulsar_missing_topic_warns_with_admin(monkeypatch, tmp_path):
    routes = {
        "/admin/v2/persistent/acme/orders": FakeResponse(200, []),
        "/admin/v2/persistent/acme/orders/partitioned": FakeResponse(200, []),
    }
    env = PULSAR_ENV | {"PULSAR_ADMIN_URL": "https://p1:8443"}
    got, data = run(pulsar, env, pulsar_driver(routes=routes), monkeypatch, tmp_path)
    assert got == 0 and any("does not exist yet" in w for w in data["warnings"])


def test_pulsar_oauth2(monkeypatch, tmp_path):
    creds = tmp_path / "c.json"
    creds.write_text("{}")
    driver = pulsar_driver()
    env = {
        "PULSAR_URL": "pulsar+ssl://p1",
        "PULSAR_TOPIC": TOPIC,
        "PULSAR_AUTH": "oauth2",
        "PULSAR_OAUTH_ISSUER_URL": "https://auth.example",
        "PULSAR_OAUTH_CREDENTIALS": str(creds),
        "PULSAR_OAUTH_AUDIENCE": "urn:x",
    }
    got, data = run(pulsar, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    auth = driver.calls[0][2]["authentication"]
    assert auth[0] == "oauth2" and auth[1]["audience"] == "urn:x"


@pytest.mark.parametrize(
    ("error", "code", "exit_code"),
    [
        (RuntimeError("AuthenticationError: Pulsar error"), "AUTH_FAILED", 3),
        (RuntimeError("AuthorizationError: Pulsar error"), "ACCESS_DENIED", 3),
        (RuntimeError("TopicNotFound: Pulsar error: TopicNotFound"), "NO_TOPIC", 2),
        (RuntimeError("Timeout: Pulsar error: TimeOut"), "CANNOT_CONNECT", 1),
    ],
)
def test_pulsar_errors(error, code, exit_code, monkeypatch, tmp_path):
    got, data = run(pulsar, PULSAR_ENV, pulsar_driver(error), monkeypatch, tmp_path)
    expect(got, data, code, exit_code)


@pytest.mark.parametrize(
    "env",
    [{"PULSAR_URL": "http://p1"}, {"PULSAR_TOPIC": "orders"}, {"PULSAR_AUTH": "basic"}],
)
def test_pulsar_settings(env, monkeypatch, tmp_path):
    got, data = run(pulsar, PULSAR_ENV | env, pulsar_driver(), monkeypatch, tmp_path)
    assert got == 2, data


def test_pulsar_exits_without_running_the_client_library_teardown(monkeypatch, capsys):
    # pulsar-client's C++ threads can abort the interpreter at exit (exit 134,
    # "terminate called without an active exception") after a passing check.
    calls = []
    monkeypatch.setattr(pulsar.os, "_exit", calls.append)
    print("report line", end="")
    pulsar.exit_now(3)
    assert calls == [3]
    assert capsys.readouterr().out == "report line"
