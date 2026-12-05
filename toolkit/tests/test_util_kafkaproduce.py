from __future__ import annotations

from types import SimpleNamespace as NS

import pytest

from tool_harness import load_util, run_util

kp = load_util("kafkaproduce")

ENV = {"KAFKAPRODUCE_BOOTSTRAP": "b:9092", "KAFKAPRODUCE_TOPIC": "orders"}


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(kp, "DEFAULT_ENV", tmp_path / "none")


class Error:
    def __init__(self, name):
        self._name = name

    def name(self):
        return self._name

    def str(self):
        return f"Broker: {self._name}"


class FakeProducer:
    def __init__(self, topics=None, fail_every=0):
        self.topics = topics if topics is not None else {"orders": NS(error=None)}
        self.fail_every, self.sent, self.pending, self.config = fail_every, [], [], None

    def list_topics(self, topic=None, timeout=None):
        assert topic is None, "naming the topic can auto-create it"
        return NS(topics=self.topics)

    def produce(self, topic, value=None, key=None, headers=None, on_delivery=None, **extra):
        self.sent.append({"topic": topic, "value": value, "key": key, "headers": headers, **extra})
        self.pending.append(on_delivery)

    def poll(self, timeout):
        return 0

    def flush(self, timeout=None):
        for n, callback in enumerate(self.pending, 1):
            if self.fail_every and n % self.fail_every == 0:
                callback(Error("MSG_TIMED_OUT"), None)
            else:
                callback(None, NS(partition=lambda: 0, offset=lambda n=n: 100 + n))
        self.pending = []
        return 0


def run(monkeypatch, capsys, argv, producer=None, environ=ENV):
    producer = producer or FakeProducer()

    def make(config):
        producer.config = config
        return producer

    monkeypatch.setattr(kp, "make_producer", make)
    code, data, _ = run_util(kp, argv, environ, capsys)
    return producer, code, data


def test_one_value_with_key_and_headers(monkeypatch, capsys):
    producer, code, data = run(monkeypatch, capsys, ["--value", '{"id": 1}', "--key", "k1",
                                                     "--header", "source=test"])  # fmt: skip
    assert code == 0, data
    assert producer.sent == [{"topic": "orders", "value": b'{"id": 1}', "key": b"k1",
                              "headers": [("source", "test")]}]  # fmt: skip
    assert producer.config["acks"] == "all"
    assert data["result"]["sent"] == 1 and data["result"]["deliveries"] == [
        {"partition": 0, "offset": 101}
    ]


def test_envelope_file(monkeypatch, capsys, tmp_path):
    path = tmp_path / "m.jsonl"
    path.write_text('{"key": 7, "value": {"id": 1}, "headers": {"h": "1"}, "partition": 2}\n\n'
                    '{"value": "plain"}\n', encoding="utf-8")  # fmt: skip
    producer, code, data = run(
        monkeypatch,
        capsys,
        [str(path), "--format", "envelope", "--header", "h=0", "--header", "src=x"],
    )
    assert code == 0, data
    assert producer.sent[0] == {"topic": "orders", "value": b'{"id":1}', "key": b"7",
                                "headers": [("h", "1"), ("src", "x")], "partition": 2}  # fmt: skip
    assert producer.sent[1]["value"] == b"plain" and producer.sent[1]["key"] is None


def test_lines_and_jsonl_by_extension_with_count(monkeypatch, capsys, tmp_path):
    lines = tmp_path / "m.txt"
    lines.write_text("a b\n{not json}\n", encoding="utf-8")
    producer, code, _ = run(monkeypatch, capsys, [str(lines), "--count", "3"])
    assert code == 0 and [m["value"] for m in producer.sent] == [b"a b", b"{not json}"] * 3
    jsonl = tmp_path / "m.ndjson"
    jsonl.write_text('{"a": 1}\n[1, 2]\n', encoding="utf-8")
    producer, code, _ = run(monkeypatch, capsys, [str(jsonl)])
    assert code == 0 and [m["value"] for m in producer.sent] == [b'{"a":1}', b"[1,2]"]


@pytest.mark.parametrize(
    ("content", "fmt"),
    [('{"a": 1}\nnot json\n', "jsonl"), ('{"key": 1}\n', "envelope"),
     ('{"value": 1, "extra": 2}\n', "envelope"), ('{"value": 1, "partition": -1}\n', "envelope")],
)  # fmt: skip
def test_bad_line_sends_nothing(content, fmt, monkeypatch, capsys, tmp_path):
    path = tmp_path / "m.jsonl"
    path.write_text(content, encoding="utf-8")
    producer, code, data = run(monkeypatch, capsys, [str(path), "--format", fmt])
    assert code == 2 and data["error"]["code"] == "BAD_LINE" and producer.sent == []


def test_dry_run_connects_to_nothing(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(kp, "make_producer", lambda config: pytest.fail("must not connect"))
    path = tmp_path / "m.txt"
    path.write_text("one\ntwo\n", encoding="utf-8")
    code, data, _ = run_util(kp, [str(path), "--dry-run", "--count", "2"], ENV, capsys)
    assert code == 0 and data["result"]["messages"] == 4


def test_failed_deliveries(monkeypatch, capsys):
    producer, code, data = run(monkeypatch, capsys, ["--value", "x", "--count", "4"],
                               FakeProducer(fail_every=2))  # fmt: skip
    assert code == 1 and data["error"]["code"] == "NOT_DELIVERED"
    assert data["result"]["sent"] == 2 and data["result"]["failed"] == 2
    assert data["warnings"] == ["Broker: MSG_TIMED_OUT"]


def test_unknown_and_denied_topic(monkeypatch, capsys):
    producer, code, data = run(monkeypatch, capsys, ["--value", "x"], FakeProducer(topics={}))
    assert code == 2 and data["error"]["code"] == "NO_TOPIC" and producer.sent == []
    denied = FakeProducer(topics={"orders": NS(error=Error("TOPIC_AUTHORIZATION_FAILED"))})
    producer, code, data = run(monkeypatch, capsys, ["--value", "x"], denied)
    assert code == 3 and data["error"]["code"] == "DENIED"


def test_inputs_checked(monkeypatch, capsys, tmp_path):
    _, code, data = run(monkeypatch, capsys, [])
    assert code == 2 and data["error"]["code"] == "MISSING_INPUT"
    _, code, data = run(monkeypatch, capsys, [str(tmp_path / "none.txt")])
    assert code == 2 and data["error"]["code"] == "FILE_NOT_FOUND"
    _, code, data = run(monkeypatch, capsys, ["--value", "x", "--header", "novalue"])
    assert code == 2 and data["error"]["code"] == "BAD_SETTING"
    _, code, data = run(
        monkeypatch, capsys, ["--value", "x"], environ={"KAFKAPRODUCE_BOOTSTRAP": "b"}
    )
    assert code == 2 and data["error"]["code"] == "MISSING_SETTING"
    _, code, data = run(monkeypatch, capsys, ["--value", "x", "--count", "100001"])
    assert code == 2 and data["error"]["code"] == "TOO_MANY"
    _, code, data = run(monkeypatch, capsys, ["--value", "x", "--count", "0"])
    assert code == 2 and data["error"]["code"] == "BAD_SETTING"


def test_write_denied_on_delivery(monkeypatch, capsys):
    producer = FakeProducer(fail_every=1)
    producer.flush = lambda timeout=None: (
        [cb(Error("TOPIC_AUTHORIZATION_FAILED"), None) for cb in producer.pending] and 0
    )
    _, code, data = run(monkeypatch, capsys, ["--value", "x"], producer)
    assert code == 3 and data["error"]["code"] == "DENIED"
