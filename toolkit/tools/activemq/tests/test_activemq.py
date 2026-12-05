"""ActiveMQ tool tests."""

from __future__ import annotations

import pytest

from tool_checks import NS, SECRET, expect, items, run, steps
from tool_harness import load_script

activemq = load_script("activemq")
AMQ_ENV = {"ACTIVEMQ_HOST": "amq.example", "ACTIVEMQ_USER": "app", "ACTIVEMQ_PASSWORD": SECRET}


def amq_driver(error=None, send_error=None):
    calls = []

    class Connection:
        def __init__(self, hosts, **kwargs):
            calls.append(("connection", hosts))
            self.listener = None
            self.connected = False

        def set_ssl(self, **kwargs):
            calls.append("ssl")

        def set_listener(self, name, listener):
            self.listener = listener

        def connect(self, user, password, wait, headers):
            calls.append(("connect", user))
            if error:
                self.listener.on_error(NS(headers={"message": error}, body=""))
                return
            self.connected = True
            self.listener.on_connected(
                NS(headers={"server": "ActiveMQ/6.1.4", "version": "1.2", "session": "s1"})
            )

        def subscribe(self, destination, id, ack, headers):
            calls.append(("subscribe", destination))
            self.listener.on_receipt(NS(headers={"receipt-id": headers["receipt"]}))

        def send(self, destination, body, headers):
            if send_error:
                self.listener.on_error(NS(headers={"message": send_error}, body=""))
                return
            self.listener.on_receipt(NS(headers={"receipt-id": headers["receipt"]}))
            self.listener.on_message(NS(body=body, headers={}))

        def unsubscribe(self, id):
            pass

        def is_connected(self):
            return self.connected

        def disconnect(self):
            calls.append("disconnect")

    return NS(Connection=Connection, calls=calls)


def test_activemq_login_and_round_trip(monkeypatch, tmp_path):
    driver = amq_driver()
    env = AMQ_ENV | {"ACTIVEMQ_WRITE_TEST": "1"}
    got, data = run(activemq, env, driver, monkeypatch, tmp_path, "--info")
    assert got == 0, data
    assert steps(data)["login"] == "ActiveMQ/6.1.4, STOMP 1.2"
    assert steps(data)["write test"] == "sent and received one message on /temp-queue/debox-kit"
    assert items(data, "info")["server"] == "ActiveMQ/6.1.4"
    assert ("connection", [("amq.example", 61613)]) in driver.calls and "disconnect" in driver.calls


def test_activemq_tls_port_and_destination(monkeypatch, tmp_path):
    driver = amq_driver()
    env = AMQ_ENV | {
        "ACTIVEMQ_TLS": "1",
        "ACTIVEMQ_WRITE_TEST": "1",
        "ACTIVEMQ_DESTINATION": "/queue/kit",
    }
    got, data = run(activemq, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    assert "ssl" in driver.calls and ("subscribe", "/queue/kit") in driver.calls
    assert ("connection", [("amq.example", 61614)]) in driver.calls


@pytest.mark.parametrize(
    ("kwargs", "code", "exit_code"),
    [
        ({"error": "User name [app] or password is invalid."}, "AUTH_FAILED", 3),
        ({"send_error": "User app is not authorized to write to: queue://kit"}, "ACCESS_DENIED", 3),
        (
            {"send_error": "AMQ229119: Free storage space is at 1GB ... <max-disk-usage>"},
            "BROKER_FULL",
            1,
        ),
    ],
)
def test_activemq_errors(kwargs, code, exit_code, monkeypatch, tmp_path):
    env = AMQ_ENV | {"ACTIVEMQ_WRITE_TEST": "1"}
    got, data = run(activemq, env, amq_driver(**kwargs), monkeypatch, tmp_path)
    expect(got, data, code, exit_code)


def test_activemq_destination_needs_prefix(monkeypatch, tmp_path):
    env = AMQ_ENV | {"ACTIVEMQ_DESTINATION": "kit"}
    got, data = run(activemq, env, amq_driver(), monkeypatch, tmp_path)
    expect(got, data, "BAD_SETTING", 2)
