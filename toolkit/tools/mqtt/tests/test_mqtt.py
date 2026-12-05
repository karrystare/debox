"""MQTT tool tests."""

from __future__ import annotations

import pytest

from tool_checks import NS, SECRET, expect, items, run, steps
from tool_harness import load_script

mqtt = load_script("mqtt")
MQTT_ENV = {"MQTT_HOST": "broker.example", "MQTT_USER": "dev", "MQTT_PASSWORD": SECRET}


class Code:
    def __init__(self, value, name):
        self.value, self.name = value, name
        self.is_failure = value >= 0x80

    def getName(self):  # noqa: N802 - mirrors paho
        return self.name

    def __str__(self):
        return self.name


OK = Code(0, "Success")
GRANTED = Code(1, "Granted QoS 1")


def mqtt_driver(
    connack=OK,
    suback=GRANTED,
    puback=OK,
    properties=None,
):
    calls = []

    class Client:
        def __init__(self, api, client_id, protocol, transport, reconnect_on_failure):
            calls.append(("client", client_id, protocol, transport))
            self.pending = []
            self.mid = 0

        def ws_set_options(self, path):
            calls.append(("ws", path))

        def tls_set_context(self, context):
            calls.append("tls")

        def tls_insecure_set(self, value):
            calls.append("insecure")

        def username_pw_set(self, user, password):
            calls.append(("login", user))

        def connect(self, host, port, keepalive):
            calls.append(("connect", host, port))
            self.pending.append(lambda: self.on_connect(self, None, {}, connack, properties))

        def subscribe(self, topic, qos):
            self.mid += 1
            mid = self.mid
            if topic.startswith("$SYS"):
                message = NS(topic=topic, payload=b"mosquitto version 2.0")
                self.pending.append(lambda: self.on_message(self, None, message))
            else:
                self.pending.append(lambda: self.on_subscribe(self, None, mid, [suback], None))
            return 0, mid

        def publish(self, topic, payload, qos):
            self.mid += 1
            mid = self.mid
            self.pending.append(lambda: self.on_publish(self, None, mid, puback, None))
            return NS(mid=mid)

        def loop(self, timeout):
            while self.pending:
                self.pending.pop(0)()
            return 0

        def disconnect(self):
            calls.append("disconnect")

    return NS(
        MQTTv5=5,
        MQTTv311=4,
        CallbackAPIVersion=NS(VERSION2=2),
        Client=Client,
        calls=calls,
    )


def test_mqtt_connect_subscribe_publish_and_info(monkeypatch, tmp_path):
    props = NS(MaximumQoS=1, RetainAvailable=1)
    driver = mqtt_driver(properties=props)
    env = MQTT_ENV | {"MQTT_TOPIC": "sensors/t1", "MQTT_WRITE_TEST": "1", "MQTT_VERSION": "5"}
    got, data = run(mqtt, env, driver, monkeypatch, tmp_path, "--info")
    assert got == 0, data
    s = steps(data)
    assert s["subscribe"] == "sensors/t1 granted at QoS 1"
    assert s["write test"].startswith("published one QoS 1 message")
    info = items(data, "info")
    assert info["MaximumQoS"] == 1 and info["broker_version"] == "mosquitto version 2.0"
    assert driver.calls[0][2] == 5


def test_mqtt_websockets_tls_ports(monkeypatch, tmp_path):
    driver = mqtt_driver()
    env = MQTT_ENV | {"MQTT_TRANSPORT": "websockets", "MQTT_TLS": "1", "MQTT_VERIFY": "0"}
    got, data = run(mqtt, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    assert ("connect", "broker.example", 443) in driver.calls
    assert ("ws", "/mqtt") in driver.calls and "insecure" in driver.calls


@pytest.mark.parametrize(
    ("kwargs", "code", "exit_code"),
    [
        ({"connack": Code(0x86, "Bad user name or password")}, "AUTH_FAILED", 3),
        ({"connack": Code(0x87, "Not authorized")}, "NOT_AUTHORIZED", 3),
        ({"connack": Code(0x85, "Client identifier not valid")}, "BAD_CLIENT_ID", 2),
        ({"suback": Code(0x80, "Unspecified error")}, "SUBSCRIBE_DENIED", 3),
        ({"puback": Code(0x87, "Not authorized")}, "PUBLISH_DENIED", 3),
    ],
)
def test_mqtt_errors(kwargs, code, exit_code, monkeypatch, tmp_path):
    env = MQTT_ENV | {"MQTT_TOPIC": "sensors/t1", "MQTT_WRITE_TEST": "1"}
    got, data = run(mqtt, env, mqtt_driver(**kwargs), monkeypatch, tmp_path)
    expect(got, data, code, exit_code)


@pytest.mark.parametrize(
    "env",
    [
        {"MQTT_HOST": "mqtt://broker"},
        {"MQTT_WRITE_TEST": "1"},
        {"MQTT_WRITE_TEST": "1", "MQTT_TOPIC": "a/#"},
        {"MQTT_USER": ""},
    ],
)
def test_mqtt_settings(env, monkeypatch, tmp_path):
    got, data = run(mqtt, MQTT_ENV | env, mqtt_driver(), monkeypatch, tmp_path)
    assert got == 2, data
