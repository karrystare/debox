"""NATS tool tests."""

from __future__ import annotations

import pytest

from tool_checks import NS, SECRET, expect, items, run, steps
from tool_harness import load_script

nats = load_script("nats")
NATS_ENV = {"NATS_URL": "nats://n1:4222", "NATS_USER": "app", "NATS_PASSWORD": SECRET}


def nats_driver(connect_error=None, violation=None, js_enabled=True):
    calls = []

    class Client:
        _server_info = {"server_name": "n1", "version": "2.10.1", "jetstream": js_enabled}
        connected_url = NS(hostname="n1", port=4222)

        def __init__(self, error_cb):
            self.error_cb = error_cb
            self.handlers = {}

        async def flush(self, timeout):
            pass

        async def subscribe(self, subject, cb):
            self.handlers[subject] = cb
            if violation:
                await self.error_cb(RuntimeError(violation))

        async def publish(self, subject, data):
            await self.handlers[subject](NS(data=data))

        def jetstream(self, timeout):
            async def account_info():
                return NS(
                    streams=2,
                    consumers=3,
                    storage=1048576,
                    limits=NS(max_streams=-1, max_storage=-1),
                )

            return NS(account_info=account_info)

        async def close(self):
            calls.append("close")

    async def connect(**kwargs):
        calls.append(("connect", kwargs))
        if connect_error:
            await kwargs["error_cb"](RuntimeError("nats: 'Authorization Violation'"))
            raise connect_error
        return Client(kwargs["error_cb"])

    return NS(connect=connect, calls=calls)


def test_nats_connect_subject_write_and_jetstream(monkeypatch, tmp_path):
    driver = nats_driver()
    env = NATS_ENV | {"NATS_SUBJECT": "orders.new", "NATS_WRITE_TEST": "1"}
    got, data = run(nats, env, driver, monkeypatch, tmp_path, "--info")
    assert got == 0, data
    s = steps(data)
    assert "nats-server 2.10.1" in s["connect"]
    assert s["write test"] == "published to orders.new and received it back"
    assert items(data, "info")["jetstream_account"].startswith("2 streams, 3 consumers, 1.0 MB")
    kwargs = driver.calls[0][1]
    assert kwargs["user"] == "app" and kwargs["allow_reconnect"] is False
    assert "close" in driver.calls


def test_nats_creds_file_login(monkeypatch, tmp_path):
    creds = tmp_path / "app.creds"
    creds.write_text("x")
    driver = nats_driver()
    got, data = run(
        nats, {"NATS_URL": "tls://n1", "NATS_CREDS": str(creds)}, driver, monkeypatch, tmp_path
    )
    assert got == 0, data
    assert driver.calls[0][1]["user_credentials"] == str(creds)
    assert driver.calls[0][1]["tls"] is not None


def test_nats_wrong_password(monkeypatch, tmp_path):
    driver = nats_driver(connect_error=RuntimeError("nats: no servers available"))
    got, data = run(nats, NATS_ENV, driver, monkeypatch, tmp_path)
    expect(got, data, "AUTH_FAILED", 3)


def test_nats_subscription_violation(monkeypatch, tmp_path):
    driver = nats_driver(violation='nats: permissions violation for subscription to "secret"')
    got, data = run(nats, NATS_ENV | {"NATS_SUBJECT": "secret"}, driver, monkeypatch, tmp_path)
    expect(got, data, "ACCESS_DENIED", 3)


@pytest.mark.parametrize(
    "env",
    [
        {"NATS_URL": "http://n1"},
        {"NATS_TOKEN": "t0ken"},
        {"NATS_WRITE_TEST": "1", "NATS_SUBJECT": "orders.>"},
        {"NATS_PASSWORD": ""},
    ],
)
def test_nats_settings(env, monkeypatch, tmp_path):
    got, data = run(nats, NATS_ENV | env, nats_driver(), monkeypatch, tmp_path)
    assert got == 2, data
