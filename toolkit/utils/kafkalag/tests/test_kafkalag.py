from __future__ import annotations

from types import SimpleNamespace as NS

import pytest
from confluent_kafka import KafkaException, TopicPartition

from tool_harness import load_util, run_util

kl = load_util("kafkalag")

ENV = {"KAFKALAG_BOOTSTRAP": "b:9092", "KAFKALAG_USER": "kit", "KAFKALAG_PASSWORD": "pw-" + "lag1",
       "KAFKALAG_SECURITY": "sasl_plaintext"}  # fmt: skip


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(kl, "DEFAULT_ENV", tmp_path / "none")


class Done:
    def __init__(self, value):
        self.value = value

    def result(self, timeout=None):
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


def member(client, host, *tps):
    return NS(client_id=client, host=host,
              assignment=NS(topic_partitions=[TopicPartition(t, p) for t, p in tps]))  # fmt: skip


class FakeAdmin:
    def __init__(self, groups, committed, ends, starts):
        self.groups, self.committed, self.ends, self.starts = groups, committed, ends, starts
        self.config = None

    def list_consumer_groups(self, request_timeout=None):
        return Done(NS(valid=[NS(group_id=g) for g in self.groups]))

    def describe_consumer_groups(self, names, request_timeout=None):
        return {n: Done(self.groups.get(n) or NS(state=NS(name="DEAD"), members=[]))
                for n in names}  # fmt: skip

    def list_consumer_group_offsets(self, request, request_timeout=None):
        group = request[0].group_id
        tps = [TopicPartition(t, p, o) for (t, p), o in self.committed.get(group, {}).items()]
        return {group: Done(NS(topic_partitions=tps))}

    def list_offsets(self, specs, request_timeout=None):
        table = self.ends if "Latest" in type(next(iter(specs.values()))).__name__ else self.starts
        return {tp: Done(NS(offset=table[(tp.topic, tp.partition)])) for tp in specs}


def fake(monkeypatch, admin):
    def make(config):
        admin.config = config
        return admin

    monkeypatch.setattr(kl, "make_admin", make)
    return admin


GROUPS = {
    "billing": NS(state=NS(name="STABLE"),
                  members=[member("svc-1", "/10.0.0.5", ("orders", 0), ("orders", 1))]),
    "audit": NS(state=NS(name="EMPTY"), members=[]),
}  # fmt: skip
COMMITTED = {"billing": {("orders", 0): 90, ("orders", 1): -1001},
             "audit": {("orders", 0): 100, ("payments", 0): 5}}  # fmt: skip
ENDS = {("orders", 0): 100, ("orders", 1): 50, ("payments", 0): 25}
STARTS = {("orders", 1): 20}


def test_lag_per_partition_with_owner_and_no_commit(monkeypatch, capsys):
    admin = fake(monkeypatch, FakeAdmin(GROUPS, COMMITTED, ENDS, STARTS))
    code, data, _ = run_util(kl, ["billing"], ENV, capsys)
    assert code == 0, data
    (group,) = data["result"]["groups"]
    assert group["state"] == "stable" and group["members"] == 1 and group["lag"] == 40
    assert group["partitions"] == [
        {"topic": "orders", "partition": 0, "committed": 90, "end": 100, "lag": 10,
         "owner": "svc-1@10.0.0.5"},
        {"topic": "orders", "partition": 1, "committed": None, "end": 50, "lag": 30,
         "owner": "svc-1@10.0.0.5"},
    ]  # fmt: skip
    assert admin.config["sasl.username"] == "kit"
    assert "pw-lag1" not in str(data)


def test_all_groups_topic_filter_and_warn(monkeypatch, capsys):
    fake(monkeypatch, FakeAdmin(GROUPS, COMMITTED, ENDS, STARTS))
    code, data, _ = run_util(kl, ["--topic", "payments", "--warn", "20"], ENV, capsys)
    assert code == 1 and data["error"]["code"] == "LAG_HIGH"
    by_name = {g["group"]: g for g in data["result"]["groups"]}
    assert set(by_name) == {"audit", "billing"}
    assert by_name["audit"]["lag"] == 20 and by_name["billing"]["partitions"] == []
    assert any("no running consumers" in w for w in data["warnings"])


def test_below_warn_passes(monkeypatch, capsys):
    fake(monkeypatch, FakeAdmin(GROUPS, COMMITTED, ENDS, STARTS))
    code, data, _ = run_util(kl, ["billing", "--warn", "31"], ENV, capsys)
    assert code == 0 and data["result"]["max_lag"] == 30


def test_unknown_group(monkeypatch, capsys):
    fake(monkeypatch, FakeAdmin(GROUPS, COMMITTED, ENDS, STARTS))
    code, data, _ = run_util(kl, ["ghost"], ENV, capsys)
    assert code == 2 and data["error"]["code"] == "NO_GROUP"


def test_no_groups_at_all(monkeypatch, capsys):
    fake(monkeypatch, FakeAdmin({}, {}, {}, {}))
    code, data, _ = run_util(kl, [], ENV, capsys)
    assert code == 2 and data["error"]["code"] == "NO_GROUP"


def test_denied_is_exit_3(monkeypatch, capsys):
    admin = FakeAdmin(GROUPS, COMMITTED, ENDS, STARTS)
    admin.describe_consumer_groups = lambda names, request_timeout=None: {
        n: Done(KafkaException("GROUP_AUTHORIZATION_FAILED: not authorized")) for n in names
    }
    fake(monkeypatch, admin)
    code, data, _ = run_util(kl, ["billing"], ENV, capsys)
    assert code == 3 and data["error"]["code"] == "DENIED"


def test_missing_bootstrap(capsys):
    code, data, _ = run_util(kl, [], {}, capsys)
    assert code == 2 and data["error"]["code"] == "MISSING_SETTING"
