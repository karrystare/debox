"""MongoDB, Cassandra, Elasticsearch, Neo4j, Couchbase, DynamoDB, Cosmos DB and InfluxDB."""

from __future__ import annotations

import base64
import types
from collections import namedtuple

import pytest

from tool_harness import FakeRequests, FakeResponse, isolate, load_script, run_json

SECRET = "s3cret#pw x"


def rule_case(module, env, driver_factory, text, code, exit_code, monkeypatch, tmp_path):
    isolate(monkeypatch, module, tmp_path)
    got, data = run_json(module, env, driver_factory(RuntimeError(text)))
    assert (data["error"]["code"], got) == (code, exit_code)
    assert SECRET not in str(data)


# -- MongoDB ---------------------------------------------------------------------------

mongo = load_script("mongodb")
MONGO_ENV = {"MONGO_HOST": "h1,h2:27018", "MONGO_USER": "app", "MONGO_PASSWORD": SECRET}
STATUS = {
    "authInfo": {
        "authenticatedUsers": [{"user": "app", "db": "admin"}],
        "authenticatedUserRoles": [{"role": "readWrite", "db": "shop"}],
        "authenticatedUserPrivileges": [
            {"resource": {"db": "shop", "collection": ""}, "actions": ["find", "insert"]},
            {"resource": {"cluster": True}, "actions": [f"a{i}" for i in range(20)]},
        ],
    }
}


def mongo_driver(error=None):
    calls = []

    class Admin:
        def command(self, name, **kw):
            calls.append((name, kw))
            if error:
                raise error
            return {
                "ping": {"ok": 1},
                "buildInfo": {"version": "7.0.1", "gitVersion": "abc"},
                "connectionStatus": STATUS,
                "hello": {"setName": "rs0", "isWritablePrimary": True},
                "serverStatus": {"storageEngine": {"name": "wiredTiger"}},
                "listDatabases": {"databases": [{"name": "shop"}]},
            }[name]

    class Client:
        def __init__(self, **kw):
            calls.append(("client", kw))

        def __getitem__(self, name):
            return Admin()

        def close(self):
            calls.append(("close", {}))

    return types.SimpleNamespace(__version__="4.9", MongoClient=Client, calls=calls)


def test_mongodb_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, mongo, tmp_path)
    driver = mongo_driver()
    code, data = run_json(mongo, MONGO_ENV, driver, "--all")
    assert code == 0, data
    params = driver.calls[0][1]
    assert params["host"] == ["h1:27017", "h2:27018"] and params["password"] == SECRET
    info = {i["name"]: i["value"] for i in data["info"]}
    perms = {i["name"]: i["value"] for i in data["permissions"]}
    assert info["user"] == ["app@admin"] and info["topology"] == "replica set rs0 (primary)"
    assert perms["roles"] == ["readWrite@shop"] and perms["visible_databases"] == ["shop"]
    assert perms["privileges"][0] == "shop.*: find, insert"
    assert perms["privileges"][1].endswith("(+8 more)")
    assert ("close", {}) in driver.calls


def test_mongodb_uri_password_is_scrubbed(monkeypatch, tmp_path):
    isolate(monkeypatch, mongo, tmp_path)
    env = {"MONGO_URI": "mongodb+srv://u:p%40ssw0rd@cluster0.example.net/"}
    driver = mongo_driver(RuntimeError("bad auth for p@ssw0rd"))
    code, data = run_json(mongo, env, driver)
    assert code == 3 and "p@ssw0rd" not in str(data)
    assert data["steps"][0]["detail"] == "(no user) @ mongodb+srv://cluster0.example.net"


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"MONGO_URI": "http://x"}, "BAD_URI"),
        ({"MONGO_HOST": "h", "MONGO_AUTH_MECHANISM": "GSSAPI"}, "BAD_SETTING"),
        ({}, "MISSING_SETTING"),
    ],
)
def test_mongodb_bad_settings(env, code, monkeypatch, tmp_path):
    isolate(monkeypatch, mongo, tmp_path)
    got, data = run_json(mongo, env, mongo_driver())
    assert (got, data["error"]["code"]) == (2, code)


def test_mongodb_plain_mechanism_uses_external(monkeypatch, tmp_path):
    isolate(monkeypatch, mongo, tmp_path)
    driver = mongo_driver()
    run_json(mongo, MONGO_ENV | {"MONGO_AUTH_MECHANISM": "plain"}, driver)
    assert driver.calls[0][1]["authMechanism"] == "PLAIN"
    assert driver.calls[0][1]["authSource"] == "$external"


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        ("OperationFailure: Authentication failed.", "AUTH_FAILED", 3),
        ("Command buildInfo requires authentication", "NOT_AUTHORIZED", 3),
        ("ServerSelectionTimeoutError: h1:27017: timed out", "CANNOT_CONNECT", 1),
        ("SSL handshake failed: certificate verify failed", "TLS_FAILED", 2),
    ],
)
def test_mongodb_rules(text, code, exit_code, monkeypatch, tmp_path):
    rule_case(mongo, MONGO_ENV, mongo_driver, text, code, exit_code, monkeypatch, tmp_path)


# -- Cassandra -------------------------------------------------------------------------

cass = load_script("cassandra")
CASS_ENV = {"CASSANDRA_HOST": "n1,n2", "CASSANDRA_USER": "app", "CASSANDRA_PASSWORD": SECRET}
Role = namedtuple("Role", "role")
Perm = namedtuple("Perm", "resource permission")


def cass_driver(error=None, answers=None):
    calls = []
    answers = {
        "release_version": [("5.0.1",)],
        "cluster_name": [("Test",)],
        "count(*)": [(2,)],
        "LIST ROLES": [Role("app")],
        "LIST ALL PERMISSIONS": [Perm("<keyspace shop>", "SELECT")],
        "system_schema.keyspaces": [("shop",), ("system",)],
    } | (answers or {})

    class Session:
        def execute(self, cql, params=None):
            calls.append(("execute", cql))
            for key, rows in answers.items():
                if key in cql:
                    if isinstance(rows, Exception):
                        raise rows
                    return rows
            return [("x",)]

    class Cluster:
        def __init__(self, **kw):
            calls.append(("cluster", kw))

        def connect(self, keyspace=None):
            if error:
                raise error
            calls.append(("connect", keyspace))
            return Session()

        def shutdown(self):
            calls.append(("shutdown", None))

    return types.SimpleNamespace(
        __version__="3.29",
        cluster=types.SimpleNamespace(Cluster=Cluster),
        auth=types.SimpleNamespace(PlainTextAuthProvider=lambda **kw: ("auth", kw["username"])),
        policies=types.SimpleNamespace(DCAwareRoundRobinPolicy=lambda local_dc: ("dc", local_dc)),
        calls=calls,
    )


def test_cassandra_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, cass, tmp_path)
    driver = cass_driver()
    env = CASS_ENV | {"CASSANDRA_DC": "dc1", "CASSANDRA_KEYSPACE": "shop"}
    code, data = run_json(cass, env, driver, "--all")
    assert code == 0, data
    kw = driver.calls[0][1]
    assert kw["contact_points"] == ["n1", "n2"] and kw["port"] == 9042
    assert kw["auth_provider"] == ("auth", "app") and kw["load_balancing_policy"] == ("dc", "dc1")
    assert ("connect", "shop") in driver.calls and ("shutdown", None) in driver.calls
    perms = {i["name"]: i["value"] for i in data["permissions"]}
    assert perms["roles"] == ["app"] and perms["permissions"] == ["<keyspace shop>: SELECT"]
    assert ("execute", 'LIST ROLES OF "app"') in driver.calls


def test_cassandra_bundle_skips_hosts(monkeypatch, tmp_path):
    isolate(monkeypatch, cass, tmp_path)
    bundle = tmp_path / "secure-connect.zip"
    bundle.write_bytes(b"zip")
    driver = cass_driver()
    env = {"CASSANDRA_BUNDLE": str(bundle), "CASSANDRA_USER": "token", "CASSANDRA_PASSWORD": SECRET}
    code, data = run_json(cass, env, driver)
    assert code == 0 and driver.calls[0][1]["cloud"]["secure_connect_bundle"] == str(bundle)
    assert "contact_points" not in driver.calls[0][1]


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"CASSANDRA_HOST": "h", "CASSANDRA_PASSWORD": "x"}, "MISSING_SETTING"),
        ({"CASSANDRA_HOST": "h", "CASSANDRA_CERT": "{tmp}/c"}, "MISSING_SETTING"),
    ],
)
def test_cassandra_bad_settings(env, code, monkeypatch, tmp_path):
    isolate(monkeypatch, cass, tmp_path)
    (tmp_path / "c").write_text("c")
    env = {k: v.replace("{tmp}", str(tmp_path)) for k, v in env.items()}
    got, data = run_json(cass, env, cass_driver())
    assert (got, data["error"]["code"]) == (2, code)


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        (
            "NoHostAvailable: {'n1': AuthenticationFailed('Provided username app and/or "
            "password are incorrect')}",
            "AUTH_FAILED",
            3,
        ),
        ("AuthenticationFailed('Remote end requires authentication')", "AUTH_REQUIRED", 3),
        ("InvalidRequest: Keyspace 'x' does not exist", "NO_KEYSPACE", 2),
        ("NoHostAvailable: ('Unable to connect to any servers', {})", "CANNOT_CONNECT", 1),
    ],
)
def test_cassandra_rules(text, code, exit_code, monkeypatch, tmp_path):
    rule_case(cass, CASS_ENV, cass_driver, text, code, exit_code, monkeypatch, tmp_path)


# -- Elasticsearch / OpenSearch --------------------------------------------------------

es = load_script("elasticsearch")
ES_ENV = {"ES_URL": "https://es.example:9200", "ES_USER": "app", "ES_PASSWORD": SECRET}


def es_routes(distribution=None, health="green"):
    version = {"number": "8.15.0", "lucene_version": "9.11"}
    if distribution:
        version["distribution"] = distribution
    return {
        "/": FakeResponse(200, {"cluster_name": "c1", "name": "n1", "version": version}),
        "/_cluster/health": FakeResponse(
            200, {"status": health, "number_of_nodes": 3, "active_shards": 10}
        ),
        "/_security/_authenticate": FakeResponse(
            200,
            {"username": "app", "roles": ["reader"], "authentication_realm": {"name": "native1"}},
        ),
        "/_security/user/_has_privileges": FakeResponse(
            200, {"cluster": {"monitor": True, "manage": False}}
        ),
        "/_cat/indices": FakeResponse(200, [{"index": "logs"}, {"index": ".kibana"}]),
        "/_plugins/_security/api/account": FakeResponse(
            200, {"user_name": "admin", "roles": ["all_access"], "backend_roles": ["admin"]}
        ),
    }


def test_elasticsearch_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, es, tmp_path)
    driver = FakeRequests(es_routes())
    code, data = run_json(es, ES_ENV, driver, "--all")
    assert code == 0, data
    info = {i["name"]: i["value"] for i in data["info"]}
    perms = {i["name"]: i["value"] for i in data["permissions"]}
    assert info["user"] == "app (realm native1)" and info["nodes"] == 3
    assert perms["roles"] == ["reader"] and perms["cluster_privileges"] == ["monitor"]
    assert perms["visible_indices"] == ["logs"]
    method, url, kwargs = driver.calls[0]
    assert url == "https://es.example:9200/" and kwargs["verify"] is True
    assert sum(1 for c in driver.calls if "_authenticate" in c[1]) == 1


def test_opensearch_account_and_red_health(monkeypatch, tmp_path):
    isolate(monkeypatch, es, tmp_path)
    driver = FakeRequests(es_routes("opensearch", "red"))
    code, data = run_json(es, ES_ENV, driver, "--all")
    perms = {i["name"]: i["value"] for i in data["permissions"]}
    assert code == 0 and perms["roles"] == ["admin", "all_access"]
    assert "cluster_privileges" not in perms and any("red" in w for w in data["warnings"])


def test_elasticsearch_apikey_and_cloud_id(monkeypatch, tmp_path):
    isolate(monkeypatch, es, tmp_path)
    cloud = "dep:" + base64.b64encode(b"eu-west-1.aws.found.io:443$abc$kib").decode()
    driver = FakeRequests(es_routes())
    code, data = run_json(es, {"ES_CLOUD_ID": cloud, "ES_API_KEY": SECRET}, driver)
    _, url, kwargs = driver.calls[0]
    assert code == 0 and url == "https://abc.eu-west-1.aws.found.io:443/"
    assert kwargs["headers"]["Authorization"] == f"ApiKey {SECRET}"


@pytest.mark.parametrize(
    ("status", "code", "exit_code"),
    [(401, "AUTH_FAILED", 3), (403, "ACCESS_DENIED", 3), (502, "HTTP_ERROR", 1)],
)
def test_elasticsearch_http_errors(status, code, exit_code, monkeypatch, tmp_path):
    isolate(monkeypatch, es, tmp_path)
    got, data = run_json(es, ES_ENV, FakeRequests({"/": FakeResponse(status)}))
    assert (got, data["error"]["code"]) == (exit_code, code)


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"ES_URL": "es.example:9200"}, "BAD_SETTING"),
        ({"ES_URL": "https://u:p@es.example"}, "BAD_SETTING"),
        ({"ES_CLOUD_ID": "x:!!!"}, "BAD_SETTING"),
        ({"ES_URL": "https://es", "ES_AUTH": "bearer"}, "MISSING_SETTING"),
    ],
)
def test_elasticsearch_bad_settings(env, code, monkeypatch, tmp_path):
    isolate(monkeypatch, es, tmp_path)
    got, data = run_json(es, env, FakeRequests({}))
    assert (got, data["error"]["code"]) == (2, code)


def test_elasticsearch_network_rule(monkeypatch, tmp_path):
    isolate(monkeypatch, es, tmp_path)
    error = RuntimeError("HTTPSConnectionPool: Max retries exceeded (NewConnectionError)")
    got, data = run_json(es, ES_ENV, FakeRequests({}, error))
    assert (got, data["error"]["code"]) == (1, "CANNOT_CONNECT")


# -- Neo4j -----------------------------------------------------------------------------

neo = load_script("neo4j")
NEO_ENV = {"NEO4J_URI": "neo4j://g1:7687", "NEO4J_USER": "neo4j", "NEO4J_PASSWORD": SECRET}


def neo_driver(error=None):
    calls = []
    answers = {
        "RETURN 1": [{"one": 1}],
        "dbms.components": [
            {"name": "Neo4j Kernel", "versions": ["5.26"], "edition": "enterprise"}
        ],
        "SHOW CURRENT USER YIELD roles": [{"roles": ["reader", "PUBLIC"]}],
        "SHOW CURRENT USER": [{"user": "neo4j"}],
        "SHOW HOME DATABASE": [{"name": "neo4j"}],
        "SHOW USER PRIVILEGES": [{"command": "GRANT ACCESS ON DATABASE * TO $role"}],
        "SHOW DATABASES": [{"name": "neo4j"}, {"name": "system"}],
    }

    class Client:
        def verify_connectivity(self):
            if error:
                raise error

        def execute_query(self, cypher, database_=None, routing_=None):
            calls.append((cypher, database_))
            for key, rows in answers.items():
                if key in cypher:
                    return rows, None, None
            return [], None, None

        def close(self):
            calls.append(("close", None))

    def driver(uri, **kw):
        calls.append(("driver", uri, kw))
        return Client()

    return types.SimpleNamespace(
        __version__="5.20",
        GraphDatabase=types.SimpleNamespace(driver=driver),
        basic_auth=lambda u, p: ("basic", u),
        bearer_auth=lambda t: ("bearer",),
        TrustCustomCAs=lambda path: ("ca", path),
        calls=calls,
    )


def test_neo4j_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, neo, tmp_path)
    driver = neo_driver()
    code, data = run_json(neo, NEO_ENV, driver, "--all")
    assert code == 0, data
    assert driver.calls[0][2]["auth"] == ("basic", "neo4j")
    info = {i["name"]: i["value"] for i in data["info"]}
    perms = {i["name"]: i["value"] for i in data["permissions"]}
    assert info["Neo4j Kernel"] == "5.26 enterprise" and info["user"] == "neo4j"
    assert perms["roles"] == ["reader", "PUBLIC"] and perms["visible_databases"] == [
        "neo4j",
        "system",
    ]
    assert ("close", None) in driver.calls


def test_neo4j_token_and_ca(monkeypatch, tmp_path):
    isolate(monkeypatch, neo, tmp_path)
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    driver = neo_driver()
    env = {"NEO4J_URI": "bolt://g1", "NEO4J_TOKEN": SECRET, "NEO4J_CA": str(ca)}
    code, _ = run_json(neo, env, driver)
    kw = driver.calls[0][2]
    assert code == 0 and kw["auth"] == ("bearer",) and kw["trusted_certificates"] == ("ca", str(ca))


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"NEO4J_URI": "http://g1:7474"}, "BAD_SETTING"),
        ({"NEO4J_URI": "neo4j://g1", "NEO4J_USER": "u", "NEO4J_TOKEN": "t"}, "BAD_SETTING"),
        ({"NEO4J_URI": "neo4j+s://g1", "NEO4J_CA": "{ca}"}, "BAD_SETTING"),
    ],
)
def test_neo4j_bad_settings(env, code, monkeypatch, tmp_path):
    isolate(monkeypatch, neo, tmp_path)
    (tmp_path / "ca").write_text("x")
    env = {k: v.replace("{ca}", str(tmp_path / "ca")) for k, v in env.items()}
    got, data = run_json(neo, env, neo_driver())
    assert (got, data["error"]["code"]) == (2, code)


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        ("AuthError: {neo4j_code: Neo.ClientError.Security.Unauthorized}", "AUTH_FAILED", 3),
        ("Neo.ClientError.Security.CredentialsExpired", "PASSWORD_EXPIRED", 3),
        ("ServiceUnavailable: Couldn't connect to g1:7687", "CANNOT_CONNECT", 1),
        ("Neo.ClientError.Database.DatabaseNotFound", "NO_DATABASE", 2),
    ],
)
def test_neo4j_rules(text, code, exit_code, monkeypatch, tmp_path):
    rule_case(neo, NEO_ENV, neo_driver, text, code, exit_code, monkeypatch, tmp_path)


# -- Couchbase -------------------------------------------------------------------------

cb = load_script("couchbase")
CB_ENV = {
    "COUCHBASE_URL": "couchbases://cb1,cb2",
    "COUCHBASE_USER": "app",
    "COUCHBASE_PASSWORD": SECRET,
}


Kind = namedtuple("Kind", "value")


def cb_driver(error=None, services=("kv", "query")):
    calls = []
    State = types.SimpleNamespace

    class Cluster:
        def __init__(self, url, options):
            calls.append(("cluster", url, options))

        def wait_until_ready(self, timeout):
            if error:
                raise error

        def ping(self):
            endpoints = {Kind(name.upper()): [State(state=State(value="ok"))] for name in services}
            return types.SimpleNamespace(endpoints=endpoints)

        def query(self, statement):
            calls.append(("query", statement))
            return types.SimpleNamespace(rows=lambda: [{"one": 1}])

        def bucket(self, name):
            collection = types.SimpleNamespace(exists=lambda key: calls.append(("exists", name)))
            return types.SimpleNamespace(default_collection=lambda: collection)

        def users(self):
            role = types.SimpleNamespace(
                role=types.SimpleNamespace(name="data_reader", bucket="b1")
            )
            return types.SimpleNamespace(
                get_user=lambda name: types.SimpleNamespace(effective_roles=[role])
            )

        def buckets(self):
            return types.SimpleNamespace(get_all_buckets=lambda: [types.SimpleNamespace(name="b1")])

        def close(self):
            calls.append(("close",))

    options = types.SimpleNamespace(
        ClusterOptions=lambda auth, timeout_options: ("options", auth),
        ClusterTimeoutOptions=lambda **kw: kw,
    )
    auth = types.SimpleNamespace(PasswordAuthenticator=lambda u, p, **kw: ("auth", u, kw))
    return types.SimpleNamespace(
        __version__="4.3",
        auth=auth,
        options=options,
        cluster=types.SimpleNamespace(Cluster=Cluster),
        calls=calls,
    )


def test_couchbase_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, cb, tmp_path)
    driver = cb_driver()
    code, data = run_json(cb, CB_ENV | {"COUCHBASE_BUCKET": "b1"}, driver, "--all")
    assert code == 0, data
    assert ("exists", "b1") in driver.calls and ("query", "SELECT 1 AS one") in driver.calls
    steps = {s["name"]: s["detail"] for s in data["steps"]}
    assert steps["network"] == "cb1:11207, cb2:11207 reachable"
    perms = {i["name"]: i["value"] for i in data["permissions"]}
    assert perms["roles"] == ["data_reader[b1]"] and perms["visible_buckets"] == ["b1"]
    assert ("close",) in driver.calls


def test_couchbase_without_query_service_warns(monkeypatch, tmp_path):
    isolate(monkeypatch, cb, tmp_path)
    driver = cb_driver(services=("kv",))
    code, data = run_json(cb, CB_ENV, driver)
    assert code == 0 and any("query" in w for w in data["warnings"])


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"COUCHBASE_URL": "http://cb", "COUCHBASE_USER": "u"}, "BAD_SETTING"),
        ({"COUCHBASE_URL": "couchbase://u:p@cb", "COUCHBASE_USER": "u"}, "BAD_SETTING"),
        ({"COUCHBASE_URL": "couchbase://cb"}, "MISSING_SETTING"),
    ],
)
def test_couchbase_bad_settings(env, code, monkeypatch, tmp_path):
    isolate(monkeypatch, cb, tmp_path)
    got, data = run_json(cb, env, cb_driver())
    assert (got, data["error"]["code"]) == (2, code)


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        ("AuthenticationException(<ec=6, message=Failed to connect>)", "AUTH_FAILED", 3),
        ("UnAmbiguousTimeoutException(<ec=14>)", "TIMEOUT", 1),
        ("BucketNotFoundException(<ec=10>)", "NO_BUCKET", 2),
    ],
)
def test_couchbase_rules(text, code, exit_code, monkeypatch, tmp_path):
    rule_case(cb, CB_ENV, cb_driver, text, code, exit_code, monkeypatch, tmp_path)


# -- DynamoDB --------------------------------------------------------------------------

ddb = load_script("dynamodb")
DDB_ENV = {
    "DYNAMODB_REGION": "eu-west-1",
    "DYNAMODB_ACCESS_KEY_ID": "AKIAEXAMPLE",
    "DYNAMODB_SECRET_ACCESS_KEY": SECRET,
}


def ddb_driver(error=None):
    calls = []

    class Client:
        def __init__(self, name, kw):
            calls.append(("client", name, kw))

        def list_tables(self, Limit):  # noqa: N803 - boto3 names
            if error:
                raise error
            return {"TableNames": ["orders"]}

        def describe_table(self, TableName):  # noqa: N803
            return {
                "Table": {
                    "TableStatus": "ACTIVE",
                    "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
                    "ItemCount": 3,
                }
            }

        def describe_limits(self):
            return {"TableMaxReadCapacityUnits": 40000, "ResponseMetadata": {}}

        def get_caller_identity(self):
            return {"Arn": "arn:aws:iam::1:user/app"}

        def close(self):
            calls.append(("close",))

    class Session:
        def __init__(self, **kw):
            calls.append(("session", kw))
            self.region_name = kw.get("region_name")

        def client(self, name, **kw):
            return Client(name, kw)

    config = types.SimpleNamespace(Config=lambda **kw: ("config", kw["connect_timeout"]))
    return types.SimpleNamespace(__version__="1.34", Session=Session, config=config, calls=calls)


def test_dynamodb_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, ddb, tmp_path)
    driver = ddb_driver()
    code, data = run_json(ddb, DDB_ENV | {"DYNAMODB_TABLE": "orders"}, driver, "--all")
    assert code == 0, data
    session_kw = driver.calls[0][1]
    assert (
        session_kw["aws_secret_access_key"] == SECRET and session_kw["region_name"] == "eu-west-1"
    )
    steps = {s["name"]: s["detail"] for s in data["steps"]}
    assert steps["network"] == "dynamodb.eu-west-1.amazonaws.com:443 reachable"
    info = {i["name"]: i["value"] for i in data["info"]}
    perms = {i["name"]: i["value"] for i in data["permissions"]}
    assert info["identity"] == "arn:aws:iam::1:user/app" and info["table_keys"] == "id (HASH)"
    assert perms["visible_tables"] == ["orders"]
    assert perms["account_limits"] == {"TableMaxReadCapacityUnits": 40000}


def test_dynamodb_local_endpoint_and_profile(monkeypatch, tmp_path):
    isolate(monkeypatch, ddb, tmp_path)
    driver = ddb_driver()
    env = {
        "DYNAMODB_REGION": "us-east-1",
        "DYNAMODB_PROFILE": "dev",
        "DYNAMODB_ENDPOINT": "http://localhost:8000",
    }
    code, data = run_json(ddb, env, driver, "--info")
    assert code == 0 and driver.calls[0][1] == {"profile_name": "dev", "region_name": "us-east-1"}
    assert driver.calls[1][2]["endpoint_url"] == "http://localhost:8000"
    assert "identity" not in {i["name"] for i in data["info"]}


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"DYNAMODB_ACCESS_KEY_ID": "AKIA"}, "MISSING_SETTING"),
        ({"DYNAMODB_ENDPOINT": "localhost:8000"}, "BAD_SETTING"),
    ],
)
def test_dynamodb_bad_settings(env, code, monkeypatch, tmp_path):
    isolate(monkeypatch, ddb, tmp_path)
    got, data = run_json(ddb, env, ddb_driver())
    assert (got, data["error"]["code"]) == (2, code)


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        (
            "An error occurred (UnrecognizedClientException): The security token included in the "
            "request is invalid.",
            "AUTH_FAILED",
            3,
        ),
        (
            "An error occurred (ExpiredTokenException): The security token has expired",
            "TOKEN_EXPIRED",
            3,
        ),
        (
            "(AccessDeniedException): not authorized to perform: dynamodb:ListTables",
            "ACCESS_DENIED",
            3,
        ),
        ("NoCredentialsError: Unable to locate credentials", "NO_CREDENTIALS", 2),
        ("EndpointConnectionError: Could not connect to the endpoint URL", "CANNOT_CONNECT", 1),
    ],
)
def test_dynamodb_rules(text, code, exit_code, monkeypatch, tmp_path):
    rule_case(ddb, DDB_ENV, ddb_driver, text, code, exit_code, monkeypatch, tmp_path)


# -- Cosmos DB -------------------------------------------------------------------------

cosmos = load_script("cosmosdb")
COSMOS_ENV = {"COSMOS_URL": "https://acct.documents.azure.com:443/", "COSMOS_KEY": SECRET}


def cosmos_driver(error=None):
    calls = []

    class Container:
        def read(self):
            return {"partitionKey": {"paths": ["/id"]}, "defaultTtl": None}

        def query_items(self, query, enable_cross_partition_query):
            calls.append(("query", query))
            return iter([1])

    class Database:
        def read(self):
            return {}

        def get_container_client(self, name):
            return Container()

        def list_containers(self):
            return [{"id": "items"}]

    class Client:
        def __init__(self, url, credential, **kw):
            calls.append(("client", url, credential, kw))

        def get_database_account(self):
            if error:
                raise error
            return types.SimpleNamespace(
                ReadableLocations=[{"name": "West Europe"}],
                WritableLocations=[{"name": "West Europe"}],
                ConsistencyPolicy={"defaultConsistencyLevel": "Session"},
            )

        def list_databases(self, max_item_count):
            return [{"id": "shop"}]

        def get_database_client(self, name):
            return Database()

    identity = types.SimpleNamespace(
        ClientSecretCredential=lambda t, c, s: ("sp", t, c),
        DefaultAzureCredential=lambda **kw: ("default",),
    )
    return types.SimpleNamespace(
        __version__="4.7", CosmosClient=Client, identity=lambda: identity, calls=calls
    )


def test_cosmosdb_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, cosmos, tmp_path)
    driver = cosmos_driver()
    env = COSMOS_ENV | {"COSMOS_DATABASE": "shop", "COSMOS_CONTAINER": "items"}
    code, data = run_json(cosmos, env, driver, "--all")
    assert code == 0, data
    assert driver.calls[0][2] == SECRET and ("query", "SELECT VALUE 1") in driver.calls
    info = {i["name"]: i["value"] for i in data["info"]}
    perms = {i["name"]: i["value"] for i in data["permissions"]}
    assert info["consistency"] == "Session" and info["partition_key"] == ["/id"]
    assert perms["visible_databases"] == ["shop"] and perms["visible_containers"] == ["items"]


def test_cosmosdb_entra_service_principal(monkeypatch, tmp_path):
    isolate(monkeypatch, cosmos, tmp_path)
    driver = cosmos_driver()
    env = {
        "COSMOS_URL": "https://acct.documents.azure.com/",
        "COSMOS_TENANT_ID": "t",
        "COSMOS_CLIENT_ID": "c",
        "COSMOS_CLIENT_SECRET": SECRET,
    }
    code, _ = run_json(cosmos, env, driver)
    assert code == 0 and driver.calls[0][2] == ("sp", "t", "c")


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"COSMOS_URL": "http://acct"}, "BAD_SETTING"),
        ({"COSMOS_URL": "https://acct", "COSMOS_CLIENT_ID": "c"}, "MISSING_SETTING"),
        (
            {"COSMOS_URL": "https://acct", "COSMOS_KEY": "k", "COSMOS_CONTAINER": "c"},
            "MISSING_SETTING",
        ),
    ],
)
def test_cosmosdb_bad_settings(env, code, monkeypatch, tmp_path):
    isolate(monkeypatch, cosmos, tmp_path)
    got, data = run_json(cosmos, env, cosmos_driver())
    assert (got, data["error"]["code"]) == (2, code)


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        ("(Unauthorized) The input authorization token can't serve the request", "AUTH_FAILED", 3),
        (
            "Request originated from IP 1.2.3.4 through public internet. This is blocked by your "
            "Cosmos DB account firewall settings.",
            "FIREWALL",
            3,
        ),
        (
            "(Forbidden) Status code: 403 does not have required RBAC permissions",
            "ACCESS_DENIED",
            3,
        ),
        ("ServiceRequestError: Failed to establish a new connection", "CANNOT_CONNECT", 1),
    ],
)
def test_cosmosdb_rules(text, code, exit_code, monkeypatch, tmp_path):
    rule_case(cosmos, COSMOS_ENV, cosmos_driver, text, code, exit_code, monkeypatch, tmp_path)


# -- InfluxDB --------------------------------------------------------------------------

influx = load_script("influxdb")


def ping(version):
    return FakeResponse(204, None, {"X-Influxdb-Version": version, "X-Influxdb-Build": "OSS"})


def test_influxdb_v2(monkeypatch, tmp_path):
    isolate(monkeypatch, influx, tmp_path)
    driver = FakeRequests(
        {
            "/ping": ping("v2.7.1"),
            "/api/v2/orgs": FakeResponse(200, {"orgs": [{"name": "demo"}]}),
            "/api/v2/buckets": FakeResponse(200, {"buckets": [{"name": "metrics"}]}),
            "/health": FakeResponse(200, {"status": "pass", "version": "v2.7.1"}),
        }
    )
    env = {"INFLUX_URL": "http://i:8086", "INFLUX_TOKEN": SECRET, "INFLUX_DATABASE": "metrics"}
    code, data = run_json(influx, env, driver, "--all")
    assert code == 0, data
    assert driver.calls[1][2]["headers"]["Authorization"] == f"Token {SECRET}"
    perms = {i["name"]: i["value"] for i in data["permissions"]}
    assert perms["visible_buckets"] == ["metrics"]
    env["INFLUX_DATABASE"] = "other"
    assert run_json(influx, env, driver)[1]["error"]["code"] == "NO_BUCKET"
    del env["INFLUX_TOKEN"]
    assert run_json(influx, env, driver)[1]["error"]["code"] == "MISSING_SETTING"


def test_influxdb_v1(monkeypatch, tmp_path):
    isolate(monkeypatch, influx, tmp_path)
    query = {"results": [{"series": [{"values": [["demo"], ["_internal"]]}]}]}
    driver = FakeRequests({"/ping": ping("1.8.10"), "/query": FakeResponse(200, query)})
    env = {"INFLUX_URL": "http://i:8086", "INFLUX_USER": "u", "INFLUX_PASSWORD": SECRET}
    code, data = run_json(influx, env | {"INFLUX_DATABASE": "demo"}, driver, "--perms")
    assert code == 0, data
    assert driver.calls[1][2]["auth"] == ("u", SECRET)
    code, data = run_json(influx, env | {"INFLUX_DATABASE": "nope"}, driver)
    assert (code, data["error"]["code"]) == (2, "NO_DATABASE")


def test_influxdb_v1_query_error(monkeypatch, tmp_path):
    isolate(monkeypatch, influx, tmp_path)
    query = {"results": [{"error": "user not authorized to execute statement"}]}
    driver = FakeRequests({"/ping": ping("1.8.10"), "/query": FakeResponse(200, query)})
    code, data = run_json(influx, {"INFLUX_URL": "http://i:8086"}, driver)
    assert (code, data["error"]["code"]) == (3, "ACCESS_DENIED")


def test_influxdb_v3(monkeypatch, tmp_path):
    isolate(monkeypatch, influx, tmp_path)
    driver = FakeRequests(
        {
            "/ping": ping("3.1.0"),
            "/api/v3/configure/database": FakeResponse(200, [{"iox::database": "demo"}]),
            "/api/v3/query_sql": FakeResponse(200, [{"one": 1}]),
        }
    )
    env = {"INFLUX_URL": "http://i:8181", "INFLUX_TOKEN": SECRET, "INFLUX_DATABASE": "demo"}
    code, data = run_json(influx, env, driver, "--perms")
    assert code == 0, data
    assert driver.calls[1][2]["headers"]["Authorization"] == f"Bearer {SECRET}"
    steps = {s["name"]: s["detail"] for s in data["steps"]}
    assert steps["SELECT 1"] == "1"


@pytest.mark.parametrize(
    ("version", "api"), [("1.8", "v1"), ("v2.7", "v2"), ("", "v2"), ("3.0", "v3")]
)
def test_influxdb_detect_api(version, api):
    assert influx.detect_api(version, "auto") == api
    assert influx.detect_api(version, "v1") == "v1"


def test_influxdb_auth_failure(monkeypatch, tmp_path):
    isolate(monkeypatch, influx, tmp_path)
    driver = FakeRequests({"/ping": ping("2.7"), "/api/v2/orgs": FakeResponse(401, {})})
    env = {"INFLUX_URL": "https://i", "INFLUX_TOKEN": SECRET}
    code, data = run_json(influx, env, driver)
    assert (code, data["error"]["code"]) == (3, "AUTH_FAILED")
