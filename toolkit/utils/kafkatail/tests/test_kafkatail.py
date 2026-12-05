from __future__ import annotations

import io
import json
import struct
from types import SimpleNamespace

import pytest

from tool_harness import load_util, run_util

kt = load_util("kafkatail")
fastavro = pytest.importorskip("fastavro")
kafka = pytest.importorskip("confluent_kafka")

SCHEMA = {
    "type": "record",
    "name": "Order",
    "fields": [{"name": "id", "type": "int"}, {"name": "status", "type": "string"}],
}


def avro(value, schema_id=7):
    buffer = io.BytesIO()
    fastavro.schemaless_writer(buffer, fastavro.parse_schema(SCHEMA), value)
    return b"\x00" + struct.pack(">I", schema_id) + buffer.getvalue()


class Message:
    def __init__(self, partition, offset, value, key=None, ts=1_765_000_000_000):
        self._p, self._o, self._v, self._k, self._ts = partition, offset, value, key, ts

    def error(self):
        return None

    def partition(self):
        return self._p

    def offset(self):
        return self._o

    def value(self):
        return self._v

    def key(self):
        return self._k

    def timestamp(self):
        return (1, self._ts)

    def headers(self):
        return [("trace", b"abc")]


class FakeConsumer:
    """Partition -> list of values (offset = index); remembers config and assignment."""

    def __init__(self, data, config):
        self.data, self.config, self.queue, self.closed = data, config, [], False

    def list_topics(self, topic, timeout):
        if topic not in ("orders",):
            error = SimpleNamespace(code=lambda: 3, str=lambda: "Broker: Unknown topic")
            return SimpleNamespace(topics={topic: SimpleNamespace(error=error, partitions={})})
        parts = {p: object() for p in self.data}
        return SimpleNamespace(topics={topic: SimpleNamespace(error=None, partitions=parts)})

    def get_watermark_offsets(self, tp, timeout):
        return 0, len(self.data[tp.partition])

    def offsets_for_times(self, tps, timeout):
        return [kafka.TopicPartition(tp.topic, tp.partition, 1) for tp in tps]

    def assign(self, tps):
        self.assigned = {tp.partition: tp.offset for tp in tps}
        for tp in tps:
            values = self.data[tp.partition]
            self.queue += [
                Message(tp.partition, o, values[o], b"k") for o in range(tp.offset, len(values))
            ]

    def poll(self, timeout):
        return self.queue.pop(0) if self.queue else None

    def close(self):
        self.closed = True


@pytest.fixture
def broker(monkeypatch, tmp_path):
    monkeypatch.setattr(kt, "DEFAULT_ENV", tmp_path / "none")
    state = SimpleNamespace(
        consumer=None,
        data={
            0: [b'{"id": 1, "status": "new"}', b'{"id": 2, "status": "paid"}', b"plain text"],
            1: [avro({"id": 3, "status": "paid"}), b"\xff\xfe\x00binary"],
        },
    )

    def make(config):
        state.consumer = FakeConsumer(state.data, config)
        return state.consumer

    monkeypatch.setattr(kt, "make_consumer", make)
    monkeypatch.setattr(kt, "fetch_schema", lambda url, schema_id, auth, ca: SCHEMA)
    return state


ENV = {"KAFKATAIL_BOOTSTRAP": "b:9092", "KAFKATAIL_TOPIC": "orders"}


def test_reads_backlog_and_decodes(broker, capsys):
    env = {**ENV, "KAFKATAIL_REGISTRY_URL": "http://registry:8081"}
    code, data, _ = run_util(kt, ["--from", "beginning"], env, capsys=capsys)
    assert code == 0
    messages = data["result"]["messages"]
    assert len(messages) == 5
    by_offset = {(m["partition"], m["offset"]): m for m in messages}
    assert by_offset[(0, 0)]["format"] == "json" and by_offset[(0, 0)]["value"] == {
        "id": 1,
        "status": "new",
    }
    assert by_offset[(0, 2)]["format"] == "text" and by_offset[(0, 2)]["value"] == "plain text"
    assert by_offset[(1, 0)]["format"] == "avro" and by_offset[(1, 0)]["value"]["status"] == "paid"
    assert by_offset[(1, 0)]["schema_id"] == 7
    assert by_offset[(1, 1)]["format"] == "binary"
    assert by_offset[(0, 0)]["key"] == "k" and by_offset[(0, 0)]["headers"] == {"trace": "abc"}
    config = broker.consumer.config
    assert config["enable.auto.commit"] is False and config["group.id"].startswith("kit-kafkatail-")
    assert broker.consumer.closed


def test_avro_without_registry_is_reported(broker, capsys):
    code, data, _ = run_util(kt, ["--from", "beginning", "--partitions", "1"], ENV, capsys=capsys)
    assert code == 0
    first = data["result"]["messages"][0]
    assert first["format"] == "avro?" and first["schema_id"] == 7
    assert any("KAFKATAIL_REGISTRY_URL" in w for w in data["warnings"])


@pytest.mark.parametrize(
    ("start", "assigned"),
    [("end-1", {0: 2, 1: 1}), ("1", {0: 1, 1: 1}), ("15m", {0: 1, 1: 1}), ("end", {0: 3, 1: 2})],
)
def test_start_positions(broker, capsys, start, assigned):
    code, _, _ = run_util(kt, ["--from", start], ENV, capsys=capsys)
    assert code == 0 and broker.consumer.assigned == assigned


def test_filters(broker, capsys):
    env = {**ENV, "KAFKATAIL_REGISTRY_URL": "http://r"}
    code, data, _ = run_util(
        kt, ["--from", "beginning", "--where", "status=paid"], env, capsys=capsys
    )
    assert code == 0 and [m["offset"] for m in data["result"]["messages"]] == [1, 0]
    code, data, _ = run_util(kt, ["--from", "beginning", "--grep", "plain"], env, capsys=capsys)
    assert [m["value"] for m in data["result"]["messages"]] == ["plain text"]


def test_max_stops_early(broker, capsys):
    code, data, _ = run_util(kt, ["--from", "beginning", "--max", "2"], ENV, capsys=capsys)
    assert code == 0 and len(data["result"]["messages"]) == 2


def test_unknown_topic_and_bad_from(broker, capsys):
    code, data, _ = run_util(kt, ["nope"], ENV, capsys=capsys)
    assert code == 2 and data["error"]["code"] == "NO_TOPIC"
    code, data, _ = run_util(kt, ["--from", "yesterday"], ENV, capsys=capsys)
    assert code == 2 and data["error"]["code"] == "BAD_FROM"
    code, data, _ = run_util(kt, [], {"KAFKATAIL_BOOTSTRAP": "b:9092"}, capsys=capsys)
    assert code == 2 and data["error"]["code"] == "MISSING_INPUT"


def test_sasl_config_and_password_scrubbed(broker, capsys, monkeypatch):
    env = {**ENV, "KAFKATAIL_USER": "kit", "KAFKATAIL_PASSWORD": "Kafka-S3cret"}

    def boom(config):
        assert config["security.protocol"] == "SASL_SSL" and config["sasl.mechanism"] == "PLAIN"
        assert config["sasl.password"] == "Kafka-S3cret"
        raise kafka.KafkaException(
            "SASL authentication error: Authentication failed for Kafka-S3cret"
        )

    monkeypatch.setattr(kt, "make_consumer", boom)
    code, data, err = run_util(kt, [], env, capsys=capsys)
    assert code == 3 and data["error"]["code"] == "LOGIN_FAILED"
    assert "Kafka-S3cret" not in json.dumps(data) + err


def test_login_failure_reported_through_error_callback(broker, capsys, monkeypatch):
    class Refused(FakeConsumer):
        def list_topics(self, topic, timeout):
            raise kafka.KafkaException("Local: Broker transport failure")

        def poll(self, timeout):  # librdkafka serves error_cb only while polling
            error = SimpleNamespace(
                name=lambda: "_AUTHENTICATION", str=lambda: "SASL authentication error"
            )
            self.config["error_cb"](error)

    monkeypatch.setattr(kt, "make_consumer", lambda config: Refused({}, config))
    code, data, _ = run_util(kt, [], ENV, capsys=capsys)
    assert code == 3 and data["error"]["code"] == "LOGIN_FAILED"


def test_group_authorization_error_is_only_a_warning(broker, capsys, monkeypatch):
    denied = kafka.KafkaError(kafka.KafkaError.GROUP_AUTHORIZATION_FAILED)

    class NoGroupRights(FakeConsumer):
        def assign(self, tps):
            super().assign(tps)
            self.queue.insert(0, SimpleNamespace(error=lambda: denied))

    monkeypatch.setattr(kt, "make_consumer", lambda config: NoGroupRights(broker.data, config))
    code, data, _ = run_util(kt, ["--from", "beginning", "--partitions", "0"], ENV, capsys=capsys)
    assert code == 0 and len(data["result"]["messages"]) == 3
    assert any("consumer groups" in w for w in data["warnings"])
