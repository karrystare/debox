"""Redis, Memcached, Kafka, RabbitMQ, MQTT, NATS, ZooKeeper, ActiveMQ and Pulsar."""

from __future__ import annotations

import json
import types

import pytest

from tool_harness import FakeRequests, FakeResponse, isolate, load_script, run_json

SECRET = "s3cret#pw x"
NS = types.SimpleNamespace


def items(data, section):
    return {i["name"]: i["value"] for i in data[section]}


def steps(data):
    return {s["name"]: s["detail"] for s in data["steps"]}


def run(module, env, driver, monkeypatch, tmp_path, *argv):
    isolate(monkeypatch, module, tmp_path)
    got, data = run_json(module, env, driver, *argv)
    assert SECRET not in json.dumps(data)
    return got, data


def expect(got, data, code, exit_code):
    assert (data["error"]["code"], got) == (code, exit_code), data


# -- Redis -----------------------------------------------------------------------------

redis = load_script("redis")
REDIS_ENV = {"REDIS_HOST": "cache.example", "REDIS_PASSWORD": SECRET}


def redis_driver(ping_error=None, server=None, acl_error=None):
    calls = []
    store = {}

    class Client:
        def __init__(self, **kwargs):
            calls.append(("client", kwargs))

        def ping(self):
            if ping_error:
                raise ping_error
            return True

        def info(self, section):
            return {
                "server": server or {"redis_version": "7.4.1", "redis_mode": "standalone"},
                "replication": {"role": "master", "connected_slaves": 1},
                "memory": {"used_memory_human": "1M", "maxmemory": 0, "maxmemory_policy": "x"},
                "keyspace": {"db0": {"keys": 3}},
            }[section]

        def set(self, key, value, px):
            store[key] = value
            calls.append(("set", key, px))

        def get(self, key):
            return store.get(key)

        def delete(self, key):
            calls.append(("delete", key))

        def acl_whoami(self):
            if acl_error:
                raise acl_error
            return "default"

        def acl_getuser(self, name):
            return {"flags": ["on"], "commands": "+@all", "keys": ["~*"]}

        def cluster_info(self):
            return {"cluster_state": "ok", "cluster_known_nodes": 3, "cluster_slots_ok": 16384}

        def close(self):
            calls.append("close")

    def make(**kwargs):
        return Client(**kwargs)

    class Sentinel:
        def __init__(self, endpoints, sentinel_kwargs, **kwargs):
            calls.append(("sentinel", endpoints, sentinel_kwargs))
            self.kwargs = kwargs

        def discover_master(self, name):
            return ("10.0.0.5", 6379)

        def master_for(self, name):
            return Client(**self.kwargs)

    return NS(
        __version__="5.2",
        Redis=make,
        RedisCluster=lambda startup_nodes, **kw: make(nodes=startup_nodes, **kw),
        ClusterNode=lambda host, port: (host, port),
        Sentinel=Sentinel,
        calls=calls,
    )


def test_redis_ping_info_acl_and_write(monkeypatch, tmp_path):
    driver = redis_driver()
    env = REDIS_ENV | {"REDIS_WRITE_TEST": "1"}
    got, data = run(redis, env, driver, monkeypatch, tmp_path, "--all")
    assert got == 0, data
    assert "server 7.4.1" in steps(data)["ping"]
    assert "debox-kit:" in steps(data)["write test"]
    info = items(data, "info")
    assert info["role"] == "primary, 1 replicas"
    assert "max no limit" in info["memory"]
    assert info["keyspace"] == {"db0": "3 keys"}
    assert items(data, "permissions")["acl_rules"] == ["flags: on", "commands: +@all", "keys: ~*"]
    assert any(c[0] == "delete" for c in driver.calls if type(c) is tuple)
    assert any("unencrypted" in w for w in data["warnings"])


def test_redis_tls_settings(monkeypatch, tmp_path):
    driver = redis_driver()
    env = REDIS_ENV | {"REDIS_TLS": "1", "REDIS_VERIFY": "0", "REDIS_USER": "app"}
    got, data = run(redis, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    kwargs = driver.calls[0][1]
    assert kwargs["ssl"] is True and kwargs["ssl_check_hostname"] is False
    assert kwargs["username"] == "app"


def test_redis_cluster_and_sentinel(monkeypatch, tmp_path):
    driver = redis_driver()
    env = REDIS_ENV | {"REDIS_MODE": "cluster", "REDIS_HOST": "a:7000,b:7001"}
    got, data = run(redis, env, driver, monkeypatch, tmp_path, "--info")
    assert got == 0, data
    assert driver.calls[0][1]["nodes"] == [("a", 7000), ("b", 7001)]
    assert items(data, "info")["cluster"] == "ok, 3 nodes, 16384 slots ok"
    driver = redis_driver()
    env = REDIS_ENV | {
        "REDIS_MODE": "sentinel",
        "REDIS_HOST": "s1,s2",
        "REDIS_SENTINEL_MASTER": "m",
    }
    got, data = run(redis, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    assert steps(data)["sentinel"] == "primary of m is 10.0.0.5:6379"
    assert driver.calls[0][1] == [("s1", 26379), ("s2", 26379)]


def test_redis_cluster_node_in_standalone_mode_warns(monkeypatch, tmp_path):
    driver = redis_driver(server={"redis_version": "7", "redis_mode": "cluster"})
    got, data = run(redis, REDIS_ENV, driver, monkeypatch, tmp_path)
    assert got == 0 and any("REDIS_MODE=cluster" in w for w in data["warnings"])


def test_redis_acl_hidden_is_not_visible(monkeypatch, tmp_path):
    driver = redis_driver(acl_error=RuntimeError("NOPERM this user has no permissions"))
    got, data = run(redis, REDIS_ENV, driver, monkeypatch, tmp_path, "--perms")
    assert got == 0 and "not visible" in json.dumps(data["permissions"])


@pytest.mark.parametrize(
    ("error", "code", "exit_code"),
    [
        (RuntimeError("WRONGPASS invalid username-password pair"), "AUTH_FAILED", 3),
        (RuntimeError("NOAUTH Authentication required."), "AUTH_REQUIRED", 3),
        (RuntimeError("ERR DB index is out of range"), "BAD_DB", 2),
        (RuntimeError("MOVED 3999 127.0.0.1:6381"), "CLUSTER_MODE", 2),
        (RuntimeError("LOADING Redis is loading the dataset in memory"), "SERVER_BUSY", 1),
    ],
)
def test_redis_errors(error, code, exit_code, monkeypatch, tmp_path):
    got, data = run(redis, REDIS_ENV, redis_driver(error), monkeypatch, tmp_path)
    expect(got, data, code, exit_code)


def test_redis_tls_against_plain_port(monkeypatch, tmp_path):
    driver = redis_driver(TimeoutError("Timeout connecting to server"))
    got, data = run(redis, REDIS_ENV | {"REDIS_TLS": "1"}, driver, monkeypatch, tmp_path)
    expect(got, data, "TLS_MISMATCH", 2)


@pytest.mark.parametrize(
    "env",
    [
        {"REDIS_HOST": "a,b"},
        {"REDIS_MODE": "sentinel"},
        {"REDIS_MODE": "cluster", "REDIS_DB": "2"},
        {"REDIS_USER": "app", "REDIS_PASSWORD": ""},
    ],
)
def test_redis_settings(env, monkeypatch, tmp_path):
    got, data = run(redis, REDIS_ENV | env, redis_driver(), monkeypatch, tmp_path)
    assert got == 2, data


# -- Memcached -------------------------------------------------------------------------

memcached = load_script("memcached")
MC_ENV = {"MEMCACHED_HOST": "mc1,mc2:11212"}


def mc_driver(error=None, store_ok=True):
    calls = []

    class Client:
        def __init__(self, server, **kwargs):
            calls.append(("client", server, kwargs.get("tls_context") is not None))
            self.store = {}

        def set(self, key, value, expire=0, noreply=True):
            calls.append(("set", key, value))
            if error:
                raise error
            self.store[key] = value
            return store_ok

        def get(self, key):
            return self.store.get(key)

        def delete(self, key, noreply=True):
            calls.append(("delete", key))

        def stats(self):
            if error:
                raise error
            return {
                b"version": b"1.6.29",
                b"curr_items": b"5",
                b"limit_maxbytes": b"67108864",
                b"bytes": b"1048576",
                b"get_hits": b"3",
                b"get_misses": b"1",
            }

        def close(self):
            pass

    return NS(Client=Client, calls=calls)


def test_memcached_each_server_stats_and_write(monkeypatch, tmp_path):
    driver = mc_driver()
    env = MC_ENV | {"MEMCACHED_WRITE_TEST": "1"}
    got, data = run(memcached, env, driver, monkeypatch, tmp_path, "--info")
    assert got == 0, data
    assert "memcached 1.6.29, 5 items, wrote and deleted debox-kit:" in steps(data)["mc2:11212"]
    info = items(data, "info")
    assert info["mc1:11211 hit_rate"] == "75.0%"
    assert info["mc1:11211 memory"] == "1.0 of 64 MB"


def test_memcached_login_is_sent_first(monkeypatch, tmp_path):
    driver = mc_driver()
    env = {"MEMCACHED_HOST": "mc1", "MEMCACHED_USER": "kit", "MEMCACHED_PASSWORD": SECRET}
    got, data = run(memcached, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    assert ("set", "debox-kit-auth", f"kit {SECRET}".encode()) in driver.calls


@pytest.mark.parametrize(
    ("error", "code", "exit_code"),
    [
        (RuntimeError("b'authentication failure'"), "AUTH_FAILED", 3),
        (RuntimeError("b'unauthenticated'"), "AUTH_REQUIRED", 3),
        (RuntimeError("MemcacheUnexpectedCloseError"), "CONNECTION_CLOSED", 1),
    ],
)
def test_memcached_errors(error, code, exit_code, monkeypatch, tmp_path):
    env = {"MEMCACHED_HOST": "mc1", "MEMCACHED_USER": "kit", "MEMCACHED_PASSWORD": SECRET}
    got, data = run(memcached, env, mc_driver(error), monkeypatch, tmp_path)
    expect(got, data, code, exit_code)


def test_memcached_needs_user_and_password(monkeypatch, tmp_path):
    env = {"MEMCACHED_HOST": "mc1", "MEMCACHED_USER": "kit"}
    got, data = run(memcached, env, mc_driver(), monkeypatch, tmp_path)
    expect(got, data, "MISSING_SETTING", 2)


# -- Kafka -----------------------------------------------------------------------------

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


# -- RabbitMQ --------------------------------------------------------------------------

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


# -- MQTT ------------------------------------------------------------------------------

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


# -- NATS ------------------------------------------------------------------------------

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


# -- ZooKeeper -------------------------------------------------------------------------

zookeeper = load_script("zookeeper")
ZK_ENV = {"ZK_HOSTS": "zk1,zk2:2182", "ZK_PATH": "/app"}


def zk_driver(get_error=None, start_error=None):
    calls = []

    class KazooClient:
        client_id = (0x1234, b"pw")

        def __init__(self, **kwargs):
            calls.append(("client", kwargs))

        def start(self, timeout):
            if start_error:
                raise start_error

        def get(self, path):
            if get_error:
                raise get_error
            return b"data", NS(version=3)

        def get_children(self, path):
            return ["b", "a"]

        def create(self, path, value, ephemeral, sequence):
            calls.append(("create", path, ephemeral))
            return path + "0000000001"

        def delete(self, path):
            calls.append(("delete", path))

        def server_version(self):
            return (3, 9, 2)

        def command(self, word):
            return "Zookeeper version: 3.9.2\nMode: leader\n"

        def get_acls(self, path):
            acl = NS(perms=31, id=NS(scheme="digest", id="app:HASHEDPW"))
            return [acl, NS(perms=1, id=NS(scheme="world", id="anyone"))], None

        def stop(self):
            calls.append("stop")

        def close(self):
            pass

    return NS(__version__="2.10", KazooClient=KazooClient, calls=calls)


def test_zookeeper_read_write_info_and_acl(monkeypatch, tmp_path):
    driver = zk_driver()
    env = ZK_ENV | {
        "ZK_USER": "app",
        "ZK_PASSWORD": SECRET,
        "ZK_WRITE_TEST": "1",
        "ZK_CHROOT": "/kafka",
    }
    got, data = run(zookeeper, env, driver, monkeypatch, tmp_path, "--all")
    assert got == 0, data
    s = steps(data)
    assert s["read"] == "/app: 4 bytes, 2 children, version 3"
    assert "/app/debox-kit-0000000001" in s["write test"]
    info = items(data, "info")
    assert info["server_version"] == "3.9.2" and info["mode"] == "leader"
    assert info["children"] == ["a", "b"]
    assert items(data, "permissions")["acl"] == [
        "digest:app READ,WRITE,CREATE,DELETE,ADMIN",
        "world:anyone READ",
    ]
    kwargs = driver.calls[0][1]
    assert kwargs["hosts"] == "zk1:2181,zk2:2182/kafka"
    assert kwargs["auth_data"] == [("digest", f"app:{SECRET}")]


@pytest.mark.parametrize(
    ("kwargs", "code", "exit_code"),
    [
        ({"get_error": RuntimeError("NoAuthError")}, "ACCESS_DENIED", 3),
        ({"get_error": RuntimeError("NoNodeError")}, "NO_NODE", 2),
        ({"start_error": RuntimeError("AuthFailedError")}, "AUTH_FAILED", 3),
        (
            {"start_error": RuntimeError("KazooTimeoutError: Connection time-out")},
            "CANNOT_CONNECT",
            1,
        ),
    ],
)
def test_zookeeper_errors(kwargs, code, exit_code, monkeypatch, tmp_path):
    got, data = run(zookeeper, ZK_ENV, zk_driver(**kwargs), monkeypatch, tmp_path)
    expect(got, data, code, exit_code)


@pytest.mark.parametrize("env", [{"ZK_PATH": "app"}, {"ZK_USER": "app"}, {"ZK_SASL": "digest-md5"}])
def test_zookeeper_settings(env, monkeypatch, tmp_path):
    got, data = run(zookeeper, ZK_ENV | env, zk_driver(), monkeypatch, tmp_path)
    assert got == 2, data


# -- ActiveMQ --------------------------------------------------------------------------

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


# -- Pulsar ----------------------------------------------------------------------------

pulsar = load_script("pulsar")
TOPIC = "persistent://acme/orders/new"
PULSAR_ENV = {"PULSAR_URL": "pulsar+ssl://p1:6651", "PULSAR_TOPIC": TOPIC, "PULSAR_TOKEN": SECRET}


def pulsar_driver(lookup_error=None, routes=None, partitions=1):
    calls = []

    class Client:
        def __init__(self, url, **kwargs):
            calls.append(("client", url, kwargs))

        def get_topic_partitions(self, topic):
            if lookup_error:
                raise lookup_error
            return [f"{topic}-partition-{i}" for i in range(partitions)]

        def create_producer(self, topic, producer_name):
            return NS(
                send=lambda data: calls.append(("send", data)) or "(1,2,-1,-1)", close=lambda: None
            )

        def create_reader(self, topic, message_id, start_message_id_inclusive):
            sent = next(c[1] for c in calls if c[0] == "send")
            return NS(read_next=lambda timeout_millis: NS(data=lambda: sent), close=lambda: None)

        def close(self):
            calls.append("close")

    return NS(
        __version__="3.5",
        Client=Client,
        AuthenticationToken=lambda token: ("token",),
        AuthenticationOauth2=lambda params: ("oauth2", json.loads(params)),
        AuthenticationBasic=lambda user, password: ("basic", user),
        AuthenticationTLS=lambda cert, key: ("tls",),
        requests=FakeRequests(routes or {}),
        calls=calls,
    )


def test_pulsar_lookup_write_and_admin(monkeypatch, tmp_path):
    routes = {
        "/admin/v2/clusters": FakeResponse(200, ["c1"]),
        "/admin/v2/persistent/acme/orders": FakeResponse(200, []),
        "/admin/v2/persistent/acme/orders/partitioned": FakeResponse(200, [TOPIC]),
        "/admin/v2/persistent/acme/orders/new/stats": FakeResponse(
            200, {"publishers": [{}], "subscriptions": {"s": {}}, "storageSize": 10}
        ),
        "/admin/v2/namespaces/acme/orders/permissions": FakeResponse(403, {}),
    }
    driver = pulsar_driver(routes=routes, partitions=3)
    env = PULSAR_ENV | {"PULSAR_WRITE_TEST": "1", "PULSAR_ADMIN_URL": "https://p1:8443"}
    got, data = run(pulsar, env, driver, monkeypatch, tmp_path, "--all")
    assert got == 0, data
    assert steps(data)["lookup"].startswith(f"{TOPIC} (3 partitions)")
    assert "read back one message" in steps(data)["write test"]
    info = items(data, "info")
    assert info["clusters"] == ["c1"]
    assert info["topic_stats"] == "1 producers, 1 subscriptions, 10 bytes stored"
    assert "not visible" in json.dumps(data["permissions"])
    assert not data["warnings"]
    admin_call = driver.requests.calls[0]
    assert admin_call[2]["headers"]["Authorization"] == f"Bearer {SECRET}"


def test_pulsar_missing_topic_warns_with_admin(monkeypatch, tmp_path):
    routes = {
        "/admin/v2/persistent/acme/orders": FakeResponse(200, []),
        "/admin/v2/persistent/acme/orders/partitioned": FakeResponse(200, []),
    }
    env = PULSAR_ENV | {"PULSAR_ADMIN_URL": "https://p1:8443"}
    got, data = run(pulsar, env, pulsar_driver(routes=routes), monkeypatch, tmp_path)
    assert got == 0 and any("does not exist yet" in w for w in data["warnings"])


def test_pulsar_oauth2(monkeypatch, tmp_path):
    creds = tmp_path / "c.json"
    creds.write_text("{}")
    driver = pulsar_driver()
    env = {
        "PULSAR_URL": "pulsar+ssl://p1",
        "PULSAR_TOPIC": TOPIC,
        "PULSAR_AUTH": "oauth2",
        "PULSAR_OAUTH_ISSUER_URL": "https://auth.example",
        "PULSAR_OAUTH_CREDENTIALS": str(creds),
        "PULSAR_OAUTH_AUDIENCE": "urn:x",
    }
    got, data = run(pulsar, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    auth = driver.calls[0][2]["authentication"]
    assert auth[0] == "oauth2" and auth[1]["audience"] == "urn:x"


@pytest.mark.parametrize(
    ("error", "code", "exit_code"),
    [
        (RuntimeError("AuthenticationError: Pulsar error"), "AUTH_FAILED", 3),
        (RuntimeError("AuthorizationError: Pulsar error"), "ACCESS_DENIED", 3),
        (RuntimeError("TopicNotFound: Pulsar error: TopicNotFound"), "NO_TOPIC", 2),
        (RuntimeError("Timeout: Pulsar error: TimeOut"), "CANNOT_CONNECT", 1),
    ],
)
def test_pulsar_errors(error, code, exit_code, monkeypatch, tmp_path):
    got, data = run(pulsar, PULSAR_ENV, pulsar_driver(error), monkeypatch, tmp_path)
    expect(got, data, code, exit_code)


@pytest.mark.parametrize(
    "env",
    [{"PULSAR_URL": "http://p1"}, {"PULSAR_TOPIC": "orders"}, {"PULSAR_AUTH": "basic"}],
)
def test_pulsar_settings(env, monkeypatch, tmp_path):
    got, data = run(pulsar, PULSAR_ENV | env, pulsar_driver(), monkeypatch, tmp_path)
    assert got == 2, data


def test_pulsar_exits_without_running_the_client_library_teardown(monkeypatch, capsys):
    # pulsar-client's C++ threads can abort the interpreter at exit (exit 134,
    # "terminate called without an active exception") after a passing check.
    calls = []
    monkeypatch.setattr(pulsar.os, "_exit", calls.append)
    print("report line", end="")
    pulsar.exit_now(3)
    assert calls == [3]
    assert capsys.readouterr().out == "report line"
