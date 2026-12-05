"""RabbitMQ tool tests."""

from __future__ import annotations

import pytest

from tool_checks import NS, SECRET, expect, items, run, steps
from tool_harness import FakeRequests, FakeResponse, load_script

rabbitmq = load_script("rabbitmq")
RABBIT_ENV = {"RABBITMQ_HOST": "mq.example", "RABBITMQ_USER": "app", "RABBITMQ_PASSWORD": SECRET}


def rabbit_driver(connect_error=None, declare_error=None, routes=None):
    calls = []

    class Channel:
        def queue_declare(self, queue, passive=False, exclusive=False, auto_delete=False):
            calls.append(("declare", queue, passive))
            if declare_error:
                raise declare_error
            return NS(method=NS(message_count=4, consumer_count=1, queue=queue or "amq.gen-1"))

        def basic_publish(self, exchange, routing_key, body):
            calls.append(("publish", routing_key))

        def basic_get(self, queue, auto_ack):
            return NS(), None, b"x"

        def queue_delete(self, queue):
            calls.append(("delete", queue))

    class Connection:
        is_open = True
        _impl = NS(
            server_properties={
                b"product": b"RabbitMQ",
                "version": b"4.0.5",
                "cluster_name": "rabbit@a",
                "capabilities": {"x": True},
            }
        )

        def __init__(self, params):
            calls.append(("connect", params))
            if connect_error:
                raise connect_error

        def channel(self):
            return Channel()

        def close(self):
            calls.append("close")

    return NS(
        __version__="1.3",
        BlockingConnection=Connection,
        PlainCredentials=lambda user, password: ("plain", user),
        credentials=NS(ExternalCredentials=lambda: ("external",)),
        SSLOptions=lambda context, server_hostname: ("ssl", server_hostname),
        ConnectionParameters=lambda **kw: kw,
        requests=FakeRequests(routes or {}),
        calls=calls,
    )


def test_rabbitmq_login_queue_write_and_management(monkeypatch, tmp_path):
    routes = {
        "/api/overview": FakeResponse(
            200, {"cluster_name": "c1", "rabbitmq_version": "4.0.5", "erlang_version": "27"}
        ),
        "/api/whoami": FakeResponse(200, {"name": "app", "tags": ["monitoring"]}),
        "/api/permissions/%2F/app": FakeResponse(
            200, {"configure": "", "write": ".*", "read": ".*"}
        ),
        "/api/topic-permissions/%2F/app": FakeResponse(404, {}),
    }
    driver = rabbit_driver(routes=routes)
    env = RABBIT_ENV | {
        "RABBITMQ_QUEUE": "orders",
        "RABBITMQ_WRITE_TEST": "1",
        "RABBITMQ_MANAGEMENT_URL": "http://mq.example:15672",
    }
    got, data = run(rabbitmq, env, driver, monkeypatch, tmp_path, "--all")
    assert got == 0, data
    s = steps(data)
    assert s["login"].startswith("RabbitMQ 4.0.5")
    assert s["queue"] == "orders: 4 messages, 1 consumers (read-only)"
    assert "amq.gen-1" in s["write test"]
    assert ("declare", "orders", True) in driver.calls and ("delete", "amq.gen-1") in driver.calls
    perms = items(data, "permissions")
    assert perms["tags"] == ["monitoring"]
    assert perms["vhost_permissions"] == ["configure: ''", "write: '.*'", "read: '.*'"]
    assert perms["topic_permissions"] == "(none: all topics allowed)"
    assert items(data, "info")["cluster"] == "c1, RabbitMQ 4.0.5, Erlang 27"


def test_rabbitmq_external_login_with_certificate(monkeypatch, tmp_path):
    for name in ("c.pem", "k.pem"):
        (tmp_path / name).write_text("x")
    driver = rabbit_driver()
    monkeypatch.setattr(rabbitmq, "tls_context", lambda settings: "ctx")
    env = {
        "RABBITMQ_HOST": "mq.example",
        "RABBITMQ_CLIENT_CERT": str(tmp_path / "c.pem"),
        "RABBITMQ_CLIENT_KEY": str(tmp_path / "k.pem"),
    }
    got, data = run(rabbitmq, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    params = driver.calls[0][1][0]
    assert params["credentials"] == ("external",) and params["port"] == 5671


@pytest.mark.parametrize(
    ("kwargs", "code", "exit_code"),
    [
        (
            {
                "connect_error": RuntimeError(
                    "ProbableAuthenticationError: (403) 'ACCESS_REFUSED - Login was refused'"
                )
            },
            "AUTH_FAILED",
            3,
        ),
        (
            {
                "connect_error": RuntimeError(
                    "ProbableAccessDeniedError: (530) 'NOT_ALLOWED - vhost x not found'"
                )
            },
            "VHOST_DENIED",
            3,
        ),
        (
            {"declare_error": RuntimeError("(404, \"NOT_FOUND - no queue 'orders'\")")},
            "NO_QUEUE",
            2,
        ),
        (
            {"declare_error": RuntimeError("(403, 'ACCESS_REFUSED - access to queue refused')")},
            "ACCESS_DENIED",
            3,
        ),
    ],
)
def test_rabbitmq_errors(kwargs, code, exit_code, monkeypatch, tmp_path):
    env = RABBIT_ENV | {"RABBITMQ_QUEUE": "orders"}
    got, data = run(rabbitmq, env, rabbit_driver(**kwargs), monkeypatch, tmp_path)
    expect(got, data, code, exit_code)


@pytest.mark.parametrize(
    "env",
    [
        {"RABBITMQ_PASSWORD": ""},
        {"RABBITMQ_MANAGEMENT_URL": "mq:15672"},
        {"RABBITMQ_CLIENT_CERT": "/etc/hosts"},
    ],
)
def test_rabbitmq_settings(env, monkeypatch, tmp_path):
    got, data = run(rabbitmq, RABBIT_ENV | env, rabbit_driver(), monkeypatch, tmp_path)
    assert got == 2, data
