from __future__ import annotations

import io
import json
import types
import urllib.error
import urllib.parse

import pytest

from tool_harness import load_util, run_util

qd = load_util("queuedepth")

PASSWORD = "mq-" + "pw1"
RABBIT = {"QUEUEDEPTH_TYPE": "rabbitmq", "QUEUEDEPTH_URL": "http://mq:15672",
          "QUEUEDEPTH_USER": "kit", "QUEUEDEPTH_PASSWORD": PASSWORD}  # fmt: skip
RABBIT_QUEUES = [
    {"name": "orders", "vhost": "/", "state": "running", "messages_ready": 120,
     "messages_unacknowledged": 5, "consumers": 2,
     "message_stats": {"publish_details": {"rate": 3.5}}},
    {"name": "orders.dlq", "vhost": "/", "messages_ready": 40, "messages_unacknowledged": 0,
     "consumers": 0},
    {"name": "audit", "vhost": "/", "messages_ready": 0, "messages_unacknowledged": 0,
     "consumers": 1},
]  # fmt: skip


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(qd, "DEFAULT_ENV", tmp_path / "none")


class Answer(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeHttp:
    def __init__(self, routes):
        self.routes, self.requests = routes, []

    def __call__(self, request, timeout, context):
        parts = urllib.parse.urlsplit(request.full_url)
        self.requests.append(request)
        answer = self.routes.get(parts.path)
        if answer is None:
            raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, io.BytesIO(b"{}"))
        if isinstance(answer, int):
            raise urllib.error.HTTPError(request.full_url, answer, "x", {}, io.BytesIO(b"{}"))
        if isinstance(answer, Exception):
            raise answer
        return Answer(json.dumps(answer).encode())


def depth(monkeypatch, capsys, routes, *argv, env=None):
    fake = FakeHttp(routes)
    monkeypatch.setattr(qd, "open_url", fake)
    code, data, err = run_util(qd, list(argv), RABBIT if env is None else env, capsys)
    return fake, code, data, err


def names(data):
    return [q["name"] for q in data["result"]["queues"]]


def test_rabbitmq_deepest_first(monkeypatch, capsys):
    fake, code, data, _ = depth(monkeypatch, capsys, {"/api/queues": RABBIT_QUEUES})
    assert code == 0, data
    assert names(data) == ["orders", "orders.dlq", "audit"]
    orders = data["result"]["queues"][0]
    assert (orders["waiting"], orders["in_flight"], orders["consumers"]) == (120, 5, 2)
    assert orders["publish_rate"] == 3.5
    assert data["result"]["without_consumers"] == ["orders.dlq"]
    assert "columns=" in fake.requests[0].full_url
    assert fake.requests[0].get_header("Authorization").startswith("Basic ")


def test_rabbitmq_vhost_and_missing_vhost(monkeypatch, capsys):
    env = {**RABBIT, "QUEUEDEPTH_VHOST": "prod/eu"}
    fake, code, _, _ = depth(monkeypatch, capsys, {"/api/queues/prod%2Feu": []}, env=env)
    assert code == 0
    _, code, data, _ = depth(monkeypatch, capsys, {}, env={**RABBIT, "QUEUEDEPTH_VHOST": "nope"})
    assert code == 2 and data["error"]["code"] == "NO_VHOST"


def test_pattern_hide_empty_and_sort(monkeypatch, capsys):
    routes = {"/api/queues": RABBIT_QUEUES}
    _, _, data, _ = depth(monkeypatch, capsys, routes, "orders*")
    assert names(data) == ["orders", "orders.dlq"] and data["result"]["count"] == 2
    _, _, data, _ = depth(monkeypatch, capsys, routes, "--hide-empty", "--sort", "name")
    assert names(data) == ["orders", "orders.dlq"]
    _, _, data, _ = depth(monkeypatch, capsys, routes, "--sort", "name")
    assert names(data) == ["audit", "orders", "orders.dlq"]


def test_thresholds_exit_1(monkeypatch, capsys):
    routes = {"/api/queues": RABBIT_QUEUES}
    _, code, data, _ = depth(monkeypatch, capsys, routes, "--warn", "100")
    assert code == 1 and data["error"]["code"] == "DEPTH"
    assert data["result"]["over_warn"] == ["orders"]
    _, code, data, _ = depth(monkeypatch, capsys, routes, "--require-consumers")
    assert code == 1 and data["error"]["code"] == "NO_CONSUMERS"
    _, code, _, _ = depth(monkeypatch, capsys, routes, "--warn", "500")
    assert code == 0


def test_human_table(monkeypatch, capsys):
    monkeypatch.setattr(qd, "open_url", FakeHttp({"/api/queues": RABBIT_QUEUES}))
    code = qd.main(["--warn", "100"], RABBIT)
    out = capsys.readouterr().out
    assert code == 1
    assert "orders.dlq" in out and "no consumer" in out and "over 100" in out
    assert "total 160 waiting, 5 in flight" in out and PASSWORD not in out


CLASSIC = {"status": 200, "value": {
    "org.apache.activemq:brokerName=localhost,destinationName=orders,destinationType=Queue,type=Broker":
        {"QueueSize": 7, "InFlightCount": 2, "ConsumerCount": 1, "EnqueueCount": 90,
         "DequeueCount": 83},
}}  # fmt: skip
ARTEMIS = {"status": 200, "value": {
    'org.apache.activemq.artemis:address="orders",broker="0.0.0.0",component=addresses,'
    'queue="orders",routing-type="anycast",subcomponent=queues':
        {"MessageCount": 10, "DeliveringCount": 3, "ConsumerCount": 0, "MessagesAdded": 50,
         "MessagesAcknowledged": 40},
}}  # fmt: skip


def test_activemq_classic(monkeypatch, capsys):
    env = {**RABBIT, "QUEUEDEPTH_TYPE": "activemq", "QUEUEDEPTH_URL": "http://amq:8161"}
    fake, code, data, _ = depth(monkeypatch, capsys, {"/api/jolokia/": CLASSIC}, env=env)
    assert code == 0, data
    (queue,) = data["result"]["queues"]
    assert (queue["name"], queue["scope"], queue["waiting"], queue["in_flight"]) == (
        "orders",
        "localhost",
        7,
        2,
    )
    body = json.loads(fake.requests[0].data)
    assert body["type"] == "read" and "destinationType=Queue" in body["mbean"]
    assert fake.requests[0].get_header("Origin") == "http://amq:8161"


def test_artemis_quoted_names_and_waiting(monkeypatch, capsys):
    env = {**RABBIT, "QUEUEDEPTH_TYPE": "artemis", "QUEUEDEPTH_URL": "http://amq:8161"}
    routes = {"/console/jolokia/": ARTEMIS}
    _, code, data, _ = depth(monkeypatch, capsys, routes, "--require-consumers", env=env)
    (queue,) = data["result"]["queues"]
    assert (queue["name"], queue["scope"], queue["address"]) == ("orders", "0.0.0.0", "orders")
    assert (queue["waiting"], queue["in_flight"], queue["consumers"]) == (7, 3, 0)
    assert code == 1 and data["error"]["code"] == "NO_CONSUMERS"


def test_jolokia_no_queues_and_errors(monkeypatch, capsys):
    env = {
        **RABBIT,
        "QUEUEDEPTH_TYPE": "artemis",
        "QUEUEDEPTH_URL": "http://amq:8161/console/jolokia",
    }
    _, code, data, _ = depth(
        monkeypatch, capsys, {"/console/jolokia/": {"status": 404, "error": "No MBean"}}, env=env
    )
    assert code == 0 and data["result"]["count"] == 0
    _, code, data, _ = depth(
        monkeypatch, capsys, {"/console/jolokia/": {"status": 403, "error": "Origin"}}, env=env
    )
    assert code == 3 and data["error"]["code"] == "DENIED"


@pytest.mark.parametrize(("answer", "code", "error"), [
    (401, 3, "LOGIN_FAILED"),
    (403, 3, "DENIED"),
    (500, 1, "BROKER_ERROR"),
    (urllib.error.URLError("refused"), 1, "UNREACHABLE"),
])  # fmt: skip
def test_http_failures(monkeypatch, capsys, answer, code, error):
    _, got, data, err = depth(monkeypatch, capsys, {"/api/queues": answer})
    assert (got, data["error"]["code"]) == (code, error)
    assert PASSWORD not in json.dumps(data) + err


class FakeSqs:
    def __init__(self, error=None):
        self.meta = types.SimpleNamespace(region_name="eu-west-1")
        self.error, self.prefixes = error, []

    def get_paginator(self, name):
        assert name == "list_queues"
        client = self

        class Pages:
            def paginate(self, **kwargs):
                if client.error:
                    raise client.error
                client.prefixes.append(kwargs.get("QueueNamePrefix"))
                base = "https://sqs.eu-west-1.amazonaws.com/123456789012/"
                return [{"QueueUrls": [base + "orders"]}, {"QueueUrls": [base + "orders-dlq"]}]

        return Pages()

    def get_queue_attributes(self, QueueUrl, AttributeNames):  # noqa: N803 - boto3 names
        waiting = {"orders": "12", "orders-dlq": "3"}[QueueUrl.rsplit("/", 1)[1]]
        return {"Attributes": {"ApproximateNumberOfMessages": waiting,
                               "ApproximateNumberOfMessagesNotVisible": "1",
                               "ApproximateNumberOfMessagesDelayed": "0"}}  # fmt: skip


def test_sqs(monkeypatch, capsys):
    fake = FakeSqs()
    monkeypatch.setattr(qd, "sqs_client", lambda conn: fake)
    code, data, _ = run_util(qd, ["orders-*", "--require-consumers"],
                             {"QUEUEDEPTH_TYPE": "sqs"}, capsys)  # fmt: skip
    assert code == 0, data  # SQS has no consumer count, so nothing to require
    assert names(data) == ["orders-dlq"] and fake.prefixes == ["orders-"]
    (queue,) = data["result"]["queues"]
    assert queue["consumers"] is None and queue["scope"] == "eu-west-1" and queue["delayed"] == 0


@pytest.mark.parametrize(("error", "code", "name"), [
    (type("NoCredentialsError", (Exception,), {})("Unable to locate credentials"), 2,
     "NO_CREDENTIALS"),
    (type("ClientError", (Exception,), {})("An error occurred (AccessDenied) when calling"), 3,
     "DENIED"),
    (type("ClientError", (Exception,), {})("(InvalidClientTokenId) The security token"), 3,
     "LOGIN_FAILED"),
])  # fmt: skip
def test_sqs_errors(monkeypatch, capsys, error, code, name):
    monkeypatch.setattr(qd, "sqs_client", lambda conn: FakeSqs(error))
    got, data, _ = run_util(qd, [], {"QUEUEDEPTH_TYPE": "sqs"}, capsys)
    assert (got, data["error"]["code"]) == (code, name)


@pytest.mark.parametrize("env", [
    {},
    {"QUEUEDEPTH_TYPE": "kafka"},
    {"QUEUEDEPTH_TYPE": "rabbitmq"},
    {"QUEUEDEPTH_TYPE": "rabbitmq", "QUEUEDEPTH_URL": "mq:15672"},
])  # fmt: skip
def test_bad_settings_exit_2(monkeypatch, capsys, env):
    _, code, _, _ = depth(monkeypatch, capsys, {}, env=env)
    assert code == 2


def test_type_flag_wins(monkeypatch, capsys):
    env = {**RABBIT, "QUEUEDEPTH_TYPE": "sqs"}
    _, code, data, _ = depth(monkeypatch, capsys, {"/api/queues": []}, "--type", "rabbitmq",
                             env=env)  # fmt: skip
    assert code == 0 and data["result"]["type"] == "rabbitmq"
