from __future__ import annotations

from types import SimpleNamespace as NS

import pytest
from confluent_kafka import KafkaException

from tool_harness import load_util, run_util

kt = load_util("kafkatopics")

ENV = {"KAFKATOPICS_BOOTSTRAP": "b:9092"}


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(kt, "DEFAULT_ENV", tmp_path / "none")


class Done:
    def __init__(self, value):
        self.value = value

    def result(self, timeout=None):
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


def part(pid, leader, replicas, isrs):
    return NS(id=pid, leader=leader, replicas=replicas, isrs=isrs)


def topic(*parts, error=None):
    return NS(partitions={p.id: p for p in parts}, error=error)


HEALTHY = {
    "orders": topic(part(0, 1, [1, 2, 3], [1, 2, 3]), part(1, 2, [2, 3, 1], [2, 3, 1]),
                    part(2, 3, [3, 1, 2], [3, 1, 2])),
    "payments": topic(part(0, 2, [2, 3], [2, 3])),
    "__consumer_offsets": topic(part(0, 1, [1, 2, 3], [1, 2, 3])),
}  # fmt: skip
CONFIGS = {"orders": {"retention.ms": NS(value="604800000", is_default=True),
                      "min.insync.replicas": NS(value="2", is_default=False),
                      "cleanup.policy": NS(value="delete", is_default=True)}}  # fmt: skip


class FakeAdmin:
    def __init__(self, topics, configs=None, brokers=(1, 2, 3)):
        self.topics, self.configs, self.brokers = topics, configs or {}, brokers

    def list_topics(self, timeout=None):
        return NS(topics=self.topics, brokers={b: NS(id=b) for b in self.brokers})

    def describe_configs(self, resources, request_timeout=None):
        return {r: Done(self.configs.get(r.name, {})) for r in resources}


def run(monkeypatch, capsys, admin, argv=()):
    monkeypatch.setattr(kt, "make_admin", lambda config: admin)
    return run_util(kt, list(argv), ENV, capsys)


def test_healthy_cluster(monkeypatch, capsys):
    code, data, _ = run(monkeypatch, capsys, FakeAdmin(HEALTHY, CONFIGS))
    assert code == 0, data
    rows = {r["topic"]: r for r in data["result"]["topics"]}
    assert set(rows) == {"orders", "payments"}
    assert rows["orders"]["partitions"] == 3 and rows["orders"]["replication"] == 3
    assert rows["orders"]["config"]["min.insync.replicas"] == "2"
    assert data["result"]["leaders"] == {"1": 1, "2": 2, "3": 1}
    assert data["warnings"] == []


def test_pattern_and_internal(monkeypatch, capsys):
    code, data, _ = run(monkeypatch, capsys, FakeAdmin(HEALTHY), ["__*", "--internal"])
    assert code == 0 and [r["topic"] for r in data["result"]["topics"]] == ["__consumer_offsets"]
    code, data, _ = run(monkeypatch, capsys, FakeAdmin(HEALTHY), ["nothing*"])
    assert code == 2 and data["error"]["code"] == "NO_TOPIC"


def test_offline_under_replicated_and_min_isr(monkeypatch, capsys):
    sick = {"orders": topic(part(0, -1, [1, 2, 3], []), part(1, 2, [2, 3, 1], [2]),
                            part(2, 1, [3, 1, 2], [1, 2]))}  # fmt: skip
    code, data, _ = run(monkeypatch, capsys, FakeAdmin(sick, CONFIGS))
    assert code == 1 and data["error"]["code"] == "UNHEALTHY"
    (row,) = data["result"]["topics"]
    assert row["offline"] == [0]
    assert row["under_replicated"] == [0, 1, 2]
    assert row["under_min_isr"] == [1]
    assert row["not_preferred_leader"] == [2]


def test_leader_skew_warned(monkeypatch, capsys):
    parts = [part(i, 1, [1, 2], [1, 2]) for i in range(8)] + [part(8, 2, [2, 1], [2, 1])]
    code, data, _ = run(monkeypatch, capsys, FakeAdmin({"t": topic(*parts)}, brokers=(1, 2, 3)))
    assert code == 0 and data["result"]["skewed_brokers"] == [1]
    assert any("leader skew" in w for w in data["warnings"])


def test_configs_denied_is_a_warning(monkeypatch, capsys):
    admin = FakeAdmin(HEALTHY)
    admin.describe_configs = lambda resources, request_timeout=None: {
        r: Done(KafkaException("TOPIC_AUTHORIZATION_FAILED: denied")) for r in resources
    }
    code, data, _ = run(monkeypatch, capsys, admin)
    assert code == 0 and len(data["warnings"]) == 2


def test_topic_error_listed(monkeypatch, capsys):
    error = NS(str=lambda: "Broker: Topic authorization failed")
    code, data, _ = run(monkeypatch, capsys, FakeAdmin({"x": topic(error=error)}))
    assert code == 0 and data["result"]["topics"] == [
        {"topic": "x", "error": "Broker: Topic authorization failed"}
    ]
