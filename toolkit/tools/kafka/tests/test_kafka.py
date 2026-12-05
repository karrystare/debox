"""Kafka tool tests."""

from __future__ import annotations

import pytest

from tool_checks import NS, SECRET, expect, items, run, steps
from tool_harness import isolate, load_script, run_json

kafka = load_script("kafka")
KAFKA_ENV = {"KAFKA_BOOTSTRAP": "b1:9093", "KAFKA_USER": "app", "KAFKA_PASSWORD": SECRET}


class KafkaErr:
    def __init__(self, name, text=""):
        self._name, self._text = name, text

    def name(self):
        return self._name

    def str(self):
        return self._text

    def __str__(self):
        return f"KafkaError{{code={self._name}}}"


def kafka_driver(
    list_error=None,
    errors=(),
    topic_error=None,
    leader=1,
    deliver_error=None,
    brokers=(("b1", 9093),),
):
    calls = []
    configs = []

    def metadata(topics):
        return NS(
            brokers={i: NS(host=h, port=p) for i, (h, p) in enumerate(brokers)},
            topics=topics,
            cluster_id="abc",
            controller_id=1,
        )

    class Future:
        def __init__(self, value):
            self.value = value

        def result(self, timeout=None):
            if isinstance(self.value, Exception):
                raise self.value
            return self.value

    class AdminClient:
        def __init__(self, config):
            configs.append(config)
            self.config = config

        def list_topics(self, timeout):
            for error in errors:
                self.config["error_cb"](error)
            if list_error:
                raise list_error
            return metadata({"orders": NS(), "__consumer_offsets": NS()})

        def poll(self, timeout):
            calls.append("poll")

        def describe_cluster(self, **kwargs):
            return Future(NS(authorized_operations=[NS(name="DESCRIBE"), NS(name="ALTER")]))

        def describe_topics(self, topics, **kwargs):
            return {"orders": Future(NS(authorized_operations=[NS(name="READ")]))}

        def describe_acls(self, acl_filter, **kwargs):
            binding = NS(
                permission_type=NS(name="ALLOW"),
                operation=NS(name="READ"),
                restype=NS(name="TOPIC"),
                name="orders",
                resource_pattern_type=NS(name="PREFIXED"),
            )
            return Future([binding])

        def list_consumer_groups(self, **kwargs):
            return Future(NS(valid=[NS(group_id="g2"), NS(group_id="g1")]))

    class Consumer:
        def __init__(self, config):
            configs.append(config)

        def list_topics(self, topic, timeout):
            calls.append(("consumer.list_topics", topic))
            partitions = {0: NS(leader=leader), 1: NS(leader=1)}
            return metadata({topic: NS(error=topic_error, partitions=partitions)})

        def get_watermark_offsets(self, partition, timeout):
            return (0, 5)

        def close(self):
            calls.append("consumer.close")

    class Producer:
        def __init__(self, config):
            self.callback = None

        def produce(self, topic, value, key, on_delivery):
            self.callback = on_delivery
            calls.append(("produce", topic))

        def flush(self, timeout):
            message = NS(partition=lambda: 1, offset=lambda: 42)
            self.callback(deliver_error, message)

    return NS(
        __version__="2.6",
        librdkafka="2.6",
        AdminClient=AdminClient,
        Consumer=Consumer,
        Producer=Producer,
        TopicPartition=lambda topic, partition: (topic, partition),
        TopicCollection=lambda names: names,
        acl_filter=lambda principal: principal,
        calls=calls,
        configs=configs,
    )


def test_kafka_metadata_topic_write_and_permissions(monkeypatch, tmp_path):
    driver = kafka_driver()
    env = KAFKA_ENV | {"KAFKA_TOPIC": "orders", "KAFKA_WRITE_TEST": "1"}
    got, data = run(kafka, env, driver, monkeypatch, tmp_path, "--all")
    assert got == 0, data
    s = steps(data)
    assert s["metadata"].startswith("1 brokers, 1 topics visible")
    assert s["topic"] == "orders: 2 partitions, about 10 messages"
    assert "offset 42" in s["write test"]
    perms = items(data, "permissions")
    assert perms["cluster_operations"] == ["ALTER", "DESCRIBE"]
    assert perms["topic_operations"] == ["READ"]
    assert perms["acls"] == ["ALLOW READ on TOPIC orders (prefix)"]
    assert perms["consumer_groups"] == ["g1", "g2"]
    config = driver.configs[0]
    assert config["security.protocol"] == "SASL_SSL" and config["sasl.mechanism"] == "PLAIN"
    consumer_config = driver.configs[1]
    assert consumer_config["allow.auto.create.topics"] is False


def test_kafka_oauth_and_mtls_config(monkeypatch, tmp_path):
    for name in ("c.pem", "k.pem"):
        (tmp_path / name).write_text("x")
    driver = kafka_driver()
    env = {
        "KAFKA_BOOTSTRAP": "b1:9093",
        "KAFKA_MECHANISM": "oauthbearer",
        "KAFKA_TOKEN_URL": "https://idp/token",
        "KAFKA_CLIENT_ID": "app",
        "KAFKA_CLIENT_SECRET": SECRET,
        "KAFKA_CLIENT_CERT": str(tmp_path / "c.pem"),
        "KAFKA_CLIENT_KEY": str(tmp_path / "k.pem"),
    }
    got, data = run(kafka, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    config = driver.configs[0]
    assert config["sasl.oauthbearer.method"] == "oidc"
    assert config["ssl.certificate.location"].endswith("c.pem")


def test_kafka_unreachable_advertised_broker(monkeypatch, tmp_path):
    driver = kafka_driver(brokers=(("b1", 9093), ("internal-b2", 9093)))
    isolate(monkeypatch, kafka, tmp_path)

    class Sock:
        def close(self):
            pass

    def connect(address, timeout=None):
        if address[0] == "internal-b2":
            raise OSError("unreachable")
        return Sock()

    monkeypatch.setattr(kafka.socket, "create_connection", connect)
    got, data = run_json(kafka, KAFKA_ENV, driver)
    expect(got, data, "BROKER_UNREACHABLE", 1)
    assert "internal-b2:9093" in data["error"]["message"]


@pytest.mark.parametrize(
    ("errors", "code", "exit_code"),
    [
        (
            [KafkaErr("_AUTHENTICATION", "SASL authentication error: Authentication failed")],
            "AUTH_FAILED",
            3,
        ),
        (
            [KafkaErr("_TRANSPORT", "SSL handshake failed: connecting to a PLAINTEXT broker?")],
            "TLS_FAILED",
            2,
        ),
        (
            [KafkaErr("_AUTHENTICATION", "handshake failed: broker's supported mechanisms: ")],
            "NO_SASL",
            2,
        ),
        ([], "CANNOT_CONNECT", 1),
    ],
)
def test_kafka_login_errors_come_from_the_callback(errors, code, exit_code, monkeypatch, tmp_path):
    error = RuntimeError("KafkaError{code=_TRANSPORT,str=Failed to get metadata}")
    driver = kafka_driver(list_error=error, errors=errors)
    got, data = run(kafka, KAFKA_ENV, driver, monkeypatch, tmp_path)
    expect(got, data, code, exit_code)


@pytest.mark.parametrize(
    ("kwargs", "code", "exit_code"),
    [
        ({"topic_error": KafkaErr("TOPIC_AUTHORIZATION_FAILED")}, "TOPIC_DENIED", 3),
        ({"topic_error": KafkaErr("UNKNOWN_TOPIC_OR_PART")}, "NO_TOPIC", 2),
        ({"leader": -1}, "NO_LEADER", 1),
    ],
)
def test_kafka_topic_errors(kwargs, code, exit_code, monkeypatch, tmp_path):
    env = KAFKA_ENV | {"KAFKA_TOPIC": "orders"}
    got, data = run(kafka, env, kafka_driver(**kwargs), monkeypatch, tmp_path)
    expect(got, data, code, exit_code)


def test_kafka_write_refused(monkeypatch, tmp_path):
    driver = kafka_driver(deliver_error=KafkaErr("TOPIC_AUTHORIZATION_FAILED", "denied"))
    env = KAFKA_ENV | {"KAFKA_TOPIC": "orders", "KAFKA_WRITE_TEST": "1"}
    got, data = run(kafka, env, driver, monkeypatch, tmp_path)
    expect(got, data, "TOPIC_DENIED", 3)


@pytest.mark.parametrize(
    "env",
    [
        {"KAFKA_SECURITY": "ssl"},
        {"KAFKA_WRITE_TEST": "1"},
        {"KAFKA_MECHANISM": "oauthbearer", "KAFKA_USER": ""},
        {"KAFKA_PASSWORD": ""},
    ],
)
def test_kafka_settings(env, monkeypatch, tmp_path):
    got, data = run(kafka, KAFKA_ENV | env, kafka_driver(), monkeypatch, tmp_path)
    assert got == 2, data
