"""Spark (REST), Spark Connect and Flink."""

from __future__ import annotations

import json
import types

import pytest

from tool_harness import FakeRequests, FakeResponse, isolate, load_script, run_json

SECRET = "s3cret#pw x"


def items(data, section):
    return {i["name"]: i["value"] for i in data[section]}


def steps(data):
    return {s["name"]: s["detail"] for s in data["steps"]}


def run(module, env, driver, monkeypatch, tmp_path, *argv):
    isolate(monkeypatch, module, tmp_path)
    monkeypatch.setattr(module.time, "sleep", lambda _s: None)
    got, data = run_json(module, env, driver, *argv)
    assert SECRET not in json.dumps(data)
    return got, data


# -- Spark (REST) ----------------------------------------------------------------------

spark = load_script("spark")
MASTER_STATE = {
    "url": "spark://m:7077",
    "status": "ALIVE",
    "cores": 8,
    "coresused": 2,
    "memory": 4096,
    "memoryused": 1024,
    "workers": [{"host": "w1", "state": "ALIVE"}, {"host": "w2", "state": "DEAD"}],
    "activeapps": [{"name": "etl", "state": "RUNNING"}],
}


def test_spark_master_with_info(monkeypatch, tmp_path):
    fake = FakeRequests({"/json/": FakeResponse(200, MASTER_STATE)})
    env = {"SPARK_URL": "https://m:8080", "SPARK_USER": "kit", "SPARK_PASSWORD": SECRET}
    env["SPARK_AUTH"] = "basic"
    got, data = run(spark, env, fake, monkeypatch, tmp_path, "--info")
    assert got == 0, data
    assert steps(data)["master"].startswith("ALIVE, 1 of 2 workers alive, 2/8 cores")
    info = items(data, "info")
    assert info["active_apps"] == ["etl (RUNNING)"] and info["memory"] == "1024 / 4096 MB used"
    method, url, kwargs = fake.calls[0]
    assert (method, url) == ("GET", "https://m:8080/json/")
    assert kwargs["headers"]["X-Requested-By"] == "debox-kit"
    assert data["warnings"] == []


def test_spark_standby_master_and_no_workers(monkeypatch, tmp_path):
    standby = FakeRequests({"/json/": FakeResponse(200, {"status": "STANDBY"})})
    got, data = run(spark, {"SPARK_URL": "m"}, standby, monkeypatch, tmp_path)
    assert got == 1 and data["error"]["code"] == "MASTER_NOT_ALIVE"
    idle = FakeRequests({"/json/": FakeResponse(200, {"status": "ALIVE", "workers": []})})
    got, data = run(spark, {"SPARK_URL": "m"}, idle, monkeypatch, tmp_path)
    assert got == 0 and any("No worker is alive" in w for w in data["warnings"])


def test_spark_history(monkeypatch, tmp_path):
    apps = [{"name": "etl", "attempts": [{"completed": True, "sparkUser": "ann"}]}]
    fake = FakeRequests(
        {
            "/api/v1/version": FakeResponse(200, {"spark": "3.5.5"}),
            "/api/v1/applications": FakeResponse(200, apps),
        }
    )
    env = {"SPARK_URL": "http://h:18080", "SPARK_MODE": "history", "SPARK_TOKEN": SECRET}
    got, data = run(spark, env, fake, monkeypatch, tmp_path, "--info")
    assert got == 0, data
    assert steps(data)["history"] == "Spark 3.5.5, 1 recent applications listed"
    assert items(data, "info")["applications"] == ["etl (completed, ann)"]
    assert fake.calls[0][2]["headers"]["Authorization"] == f"Bearer {SECRET}"
    assert any("unencrypted" in w for w in data["warnings"])


def livy_routes(statement_output=None, session_state="idle"):
    return {
        "GET /sessions": FakeResponse(200, {"total": 1, "sessions": [{"id": 0, "state": "idle"}]}),
        "/batches": FakeResponse(200, {"total": 0, "sessions": []}),
        "/version": FakeResponse(200, {"version": "0.8.0"}),
        "POST /sessions": FakeResponse(201, {"id": 7}),
        "GET /sessions/7": FakeResponse(200, {"state": session_state, "kind": "pyspark"}),
        "POST /sessions/7/statements": FakeResponse(201, {"id": 0}),
        "/sessions/7/statements/0": FakeResponse(
            200, {"state": "available", "output": statement_output or {"status": "ok"}}
        ),
        "DELETE /sessions/7": FakeResponse(200, {"msg": "deleted"}),
    }


def test_spark_livy_session_test(monkeypatch, tmp_path):
    fake = FakeRequests(livy_routes())
    env = {
        "SPARK_URL": "http://l:8998",
        "SPARK_MODE": "livy",
        "SPARK_SESSION_TEST": "1",
        "SPARK_PROXY_USER": "ann",
    }
    got, data = run(spark, env, fake, monkeypatch, tmp_path, "--info")
    assert got == 0, data
    assert steps(data)["livy"] == "1 sessions, 0 batches visible"
    assert steps(data)["session test"].startswith("session #7 (pyspark) ran 1 + 1")
    assert items(data, "info")["livy_version"] == "0.8.0"
    posted = [c for c in fake.calls if c[0] == "POST" and c[1].endswith("/sessions")]
    assert posted[0][2]["json"] == {"kind": "pyspark", "name": "debox-kit", "proxyUser": "ann"}
    assert ("DELETE", "http://l:8998/sessions/7") in [(c[0], c[1]) for c in fake.calls]


def test_spark_livy_failed_statement_still_deletes(monkeypatch, tmp_path):
    output = {"status": "error", "ename": "NameError", "evalue": "x"}
    fake = FakeRequests(livy_routes(statement_output=output))
    env = {"SPARK_URL": "l", "SPARK_MODE": "livy", "SPARK_SESSION_TEST": "1"}
    got, data = run(spark, env, fake, monkeypatch, tmp_path)
    assert got == 1 and "NameError" in data["error"]["message"]
    assert any(c[0] == "DELETE" for c in fake.calls)


def test_spark_livy_dead_session(monkeypatch, tmp_path):
    fake = FakeRequests(livy_routes(session_state="dead"))
    env = {"SPARK_URL": "l", "SPARK_MODE": "livy", "SPARK_SESSION_TEST": "1"}
    got, data = run(spark, env, fake, monkeypatch, tmp_path)
    assert got == 1 and data["error"]["code"] == "SESSION_FAILED"


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({}, "MISSING_SETTING"),
        ({"SPARK_URL": "ftp://x"}, "BAD_SETTING"),
        ({"SPARK_URL": "http://u:p@x"}, "BAD_SETTING"),
        ({"SPARK_URL": "x", "SPARK_MODE": "yarn"}, "BAD_SETTING"),
        ({"SPARK_URL": "x", "SPARK_AUTH": "basic"}, "MISSING_SETTING"),
        ({"SPARK_URL": "x", "SPARK_SESSION_TEST": "1"}, "BAD_SETTING"),
    ],
)
def test_spark_bad_settings(monkeypatch, tmp_path, env, code):
    got, data = run(spark, env, FakeRequests({}), monkeypatch, tmp_path)
    assert got == 2 and data["error"]["code"] == code, data


@pytest.mark.parametrize(
    ("status", "data", "code", "exit_code"),
    [
        (401, {}, "AUTH_FAILED", 3),
        (403, {}, "ACCESS_DENIED", 3),
        (404, {}, "NOT_FOUND", 2),
        (200, None, "NOT_JSON", 2),
    ],
)
def test_spark_http_errors(monkeypatch, tmp_path, status, data, code, exit_code):
    fake = FakeRequests({"/json/": FakeResponse(status, data)})
    got, out = run(spark, {"SPARK_URL": "x"}, fake, monkeypatch, tmp_path)
    assert got == exit_code and out["error"]["code"] == code


def test_spark_kerberos_without_gssapi(monkeypatch, tmp_path):
    def missing(name, script):
        raise spark.CheckError("DRIVER_MISSING", spark.EXIT_DRIVER, "x")

    monkeypatch.setattr(spark, "require_driver", missing)
    env = {"SPARK_URL": "x", "SPARK_AUTH": "kerberos"}
    got, data = run(spark, env, FakeRequests({}), monkeypatch, tmp_path)
    assert got == 4 and "requests-gssapi" in data["error"]["hint"]


# -- Spark Connect ---------------------------------------------------------------------

sparkconnect = load_script("sparkconnect")


def connect_driver(error=None, denied=False):
    seen = {}

    class Catalog:
        current = ["spark_catalog", "default"]

        def setCurrentCatalog(self, name):  # noqa: N802 - mirrors pyspark
            self.current[0] = name

        def setCurrentDatabase(self, name):  # noqa: N802
            if name == "missing":
                raise RuntimeError("[SCHEMA_NOT_FOUND] The schema `missing` cannot be found.")
            self.current[1] = name

        def currentCatalog(self):  # noqa: N802
            return self.current[0]

        def currentDatabase(self):  # noqa: N802
            return self.current[1]

        def listCatalogs(self):  # noqa: N802
            return [types.SimpleNamespace(name="spark_catalog")]

        def listDatabases(self):  # noqa: N802
            if denied:
                raise RuntimeError("PERMISSION_DENIED: no")
            return [types.SimpleNamespace(name="default"), types.SimpleNamespace(name="sales")]

    class Session:
        version = "4.0.0"
        catalog = Catalog()
        stopped = False

        def sql(self, query):
            answer = "kit" if "current_user" in query else 1
            return types.SimpleNamespace(collect=lambda: [[answer]])

        def stop(self):
            seen["stopped"] = True

    class Builder:
        def remote(self, url):
            seen["url"] = url
            return self

        def getOrCreate(self):  # noqa: N802
            if error:
                raise error
            return Session()

    return types.SimpleNamespace(__version__="4.0.1", builder=Builder, seen=seen)


CONNECT_ENV = {"SPARK_CONNECT_HOST": "sc.example"}


def test_connect_ok_with_info_and_perms(monkeypatch, tmp_path):
    driver = connect_driver()
    got, data = run(sparkconnect, CONNECT_ENV, driver, monkeypatch, tmp_path, "--all")
    assert got == 0, data
    assert steps(data)["query"].startswith("SELECT 1 returned 1 in")
    assert "Spark 4.0.0, client 4.0.1" in steps(data)["query"]
    assert items(data, "info")["user"] == "kit"
    assert items(data, "permissions")["databases"] == ["default", "sales"]
    assert driver.seen["url"] == "sc://sc.example:15002/;user_id=debox-kit"
    assert driver.seen["stopped"]


def test_connect_url_with_token_and_headers(monkeypatch, tmp_path):
    driver = connect_driver()
    env = {
        **CONNECT_ENV,
        "SPARK_CONNECT_TOKEN": SECRET,
        "SPARK_CONNECT_HEADERS": "x-tenant: a b",
        "SPARK_CONNECT_USER": "ann",
    }
    got, data = run(sparkconnect, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    assert driver.seen["url"] == (
        "sc://sc.example:15002/;user_id=ann;use_ssl=true;token=s3cret%23pw%20x;x-tenant=a%20b"
    )
    assert "(token, TLS)" in steps(data)["settings"]


def test_connect_namespace_and_missing_database(monkeypatch, tmp_path):
    env = {**CONNECT_ENV, "SPARK_CONNECT_DATABASE": "sales"}
    got, data = run(sparkconnect, env, connect_driver(), monkeypatch, tmp_path)
    assert got == 0 and steps(data)["namespace"] == "spark_catalog.sales"
    env["SPARK_CONNECT_DATABASE"] = "missing"
    got, data = run(sparkconnect, env, connect_driver(), monkeypatch, tmp_path)
    assert got == 2 and data["error"]["code"] == "NO_DATABASE"


def test_connect_denied_listing_is_not_visible(monkeypatch, tmp_path):
    driver = connect_driver(denied=True)
    got, data = run(sparkconnect, CONNECT_ENV, driver, monkeypatch, tmp_path, "--perms")
    assert got == 0 and items(data, "permissions")["databases"] is None


@pytest.mark.parametrize(
    ("message", "code"),
    [
        ("<_InactiveRpcError: StatusCode.UNAVAILABLE failed to connect>", "CANNOT_CONNECT"),
        ("ssl_transport_security.cc: handshake failed", "TLS_FAILED"),
        ("StatusCode.UNAUTHENTICATED: invalid token", "AUTH_FAILED"),
    ],
)
def test_connect_errors(monkeypatch, tmp_path, message, code):
    driver = connect_driver(error=RuntimeError(message))
    got, data = run(sparkconnect, CONNECT_ENV, driver, monkeypatch, tmp_path)
    assert got != 0 and data["error"]["code"] == code, data


def test_connect_deadline(monkeypatch, tmp_path):
    import threading

    gate = threading.Event()

    class Slow:
        def remote(self, url):
            return self

        def getOrCreate(self):  # noqa: N802
            gate.wait(5)
            raise RuntimeError("late")

    driver = types.SimpleNamespace(__version__="4", builder=Slow)
    env = {**CONNECT_ENV, "SPARK_CONNECT_TIMEOUT": "0.2"}
    got, data = run(sparkconnect, env, driver, monkeypatch, tmp_path)
    gate.set()
    assert got == 1 and data["error"]["code"] == "TIMEOUT"


@pytest.mark.parametrize(
    "env",
    [
        {},
        {"SPARK_CONNECT_HOST": "sc://x"},
        {"SPARK_CONNECT_HOST": "a,b"},
        {"SPARK_CONNECT_HOST": "x", "SPARK_CONNECT_HEADERS": "nocolon"},
    ],
)
def test_connect_bad_settings(monkeypatch, tmp_path, env):
    got, data = run(sparkconnect, env, connect_driver(), monkeypatch, tmp_path)
    assert got == 2, data


# -- Flink -----------------------------------------------------------------------------

flink = load_script("flink")
OVERVIEW = {
    "taskmanagers": 1,
    "slots-total": 2,
    "slots-available": 2,
    "jobs-running": 1,
    "jobs-failed": 0,
    "flink-version": "1.20.5",
}


RESULT = "/v1/sessions/S/operations/O/result"


def flink_routes(overview=None, sql_rows=None):
    rows = [{"kind": "INSERT", "fields": [1]}] if sql_rows is None else sql_rows
    return {
        "/config": FakeResponse(200, {"flink-version": "1.20.5", "features": {"web-submit": True}}),
        "/overview": FakeResponse(200, overview or OVERVIEW),
        "/jobs/overview": FakeResponse(
            200, {"jobs": [{"name": "wordcount", "jid": "abcdef0123456789", "state": "RUNNING"}]}
        ),
        "/taskmanagers": FakeResponse(
            200, {"taskmanagers": [{"id": "tm-1", "freeSlots": 2, "slotsNumber": 2}]}
        ),
        "/v1/info": FakeResponse(200, {"productName": "Apache Flink", "version": "1.20.5"}),
        "/v1/sessions": FakeResponse(200, {"sessionHandle": "S"}),
        "/v1/sessions/S/statements": FakeResponse(200, {"operationHandle": "O"}),
        "/v1/sessions/S/operations/O/result/0": FakeResponse(
            200, {"resultType": "NOT_READY", "nextResultUri": f"{RESULT}/1"}
        ),
        "/v1/sessions/S/operations/O/result/1": FakeResponse(
            200, {"resultType": "PAYLOAD", "results": {"data": rows}}
        ),
        "DELETE /v1/sessions/S": FakeResponse(200, {"status": "CLOSED"}),
    }


FLINK_ENV = {"FLINK_URL": "https://jm.example:8081"}


def test_flink_cluster_with_info(monkeypatch, tmp_path):
    fake = FakeRequests(flink_routes())
    got, data = run(flink, FLINK_ENV, fake, monkeypatch, tmp_path, "--info")
    assert got == 0, data
    assert steps(data)["cluster"] == (
        "Flink 1.20.5, 1 task managers, 2/2 slots free, 1 jobs running"
    )
    info = items(data, "info")
    assert info["running_jobs"] == ["wordcount (abcdef01)"]
    assert info["task_managers"] == ["tm-1: 2/2 slots free"]
    assert info["features"] == ["web-submit"]
    assert data["warnings"] == []


def test_flink_sql_test_closes_session(monkeypatch, tmp_path):
    fake = FakeRequests(flink_routes())
    env = {
        **FLINK_ENV,
        "FLINK_SQL_GATEWAY_URL": "https://gw.example:8083",
        "FLINK_SQL_TEST": "1",
        "FLINK_USER": "kit",
        "FLINK_PASSWORD": SECRET,
        "FLINK_AUTH": "basic",
    }
    got, data = run(flink, env, fake, monkeypatch, tmp_path)
    assert got == 0, data
    assert steps(data)["sql gateway"] == "Apache Flink 1.20.5"
    assert steps(data)["sql test"].startswith("SELECT 1 returned 1 in")
    assert ("DELETE", "https://gw.example:8083/v1/sessions/S") in [(c[0], c[1]) for c in fake.calls]
    assert data["warnings"] == []


def test_flink_sql_no_rows(monkeypatch, tmp_path):
    routes = flink_routes()
    routes["/v1/sessions/S/operations/O/result/1"] = FakeResponse(200, {"resultType": "EOS"})
    env = {**FLINK_ENV, "FLINK_SQL_GATEWAY_URL": "gw", "FLINK_SQL_TEST": "1"}
    got, data = run(flink, env, FakeRequests(routes), monkeypatch, tmp_path)
    assert got == 1 and data["error"]["code"] == "SQL_NO_ROWS"


def test_flink_capacity_warnings(monkeypatch, tmp_path):
    full = {**OVERVIEW, "slots-available": 0, "jobs-failed": 2}
    got, data = run(flink, FLINK_ENV, FakeRequests(flink_routes(full)), monkeypatch, tmp_path)
    assert got == 0
    assert any("No free task slot" in w for w in data["warnings"])
    assert any("2 jobs have failed" in w for w in data["warnings"])
    empty = {**OVERVIEW, "taskmanagers": 0}
    got, data = run(flink, FLINK_ENV, FakeRequests(flink_routes(empty)), monkeypatch, tmp_path)
    assert any("No task manager" in w for w in data["warnings"])


def test_flink_mtls_and_bearer(monkeypatch, tmp_path):
    for name in ("c.pem", "k.pem", "ca.pem"):
        (tmp_path / name).write_text("x")
    env = {
        "FLINK_URL": "http://jm:8081",
        "FLINK_TOKEN": SECRET,
        "FLINK_CLIENT_CERT": str(tmp_path / "c.pem"),
        "FLINK_CLIENT_KEY": str(tmp_path / "k.pem"),
        "FLINK_CA": str(tmp_path / "ca.pem"),
    }
    fake = FakeRequests(flink_routes())
    got, data = run(flink, env, fake, monkeypatch, tmp_path)
    assert got == 0, data
    kwargs = fake.calls[0][2]
    assert kwargs["cert"] == (str(tmp_path / "c.pem"), str(tmp_path / "k.pem"))
    assert kwargs["verify"] == str(tmp_path / "ca.pem")
    assert kwargs["headers"]["Authorization"] == f"Bearer {SECRET}"
    assert any("unencrypted" in w for w in data["warnings"])


def test_flink_gateway_url_given_as_rest_url(monkeypatch, tmp_path):
    routes = {"/config": FakeResponse(404, {"errors": ["Not found: /config"]})}
    got, data = run(flink, FLINK_ENV, FakeRequests(routes), monkeypatch, tmp_path)
    assert got == 2 and data["error"]["code"] == "NOT_FOUND"
    assert "Not found: /config" in data["error"]["message"]


@pytest.mark.parametrize(
    ("status", "code", "exit_code"),
    [(401, "AUTH_FAILED", 3), (403, "ACCESS_DENIED", 3)],
)
def test_flink_http_errors(monkeypatch, tmp_path, status, code, exit_code):
    fake = FakeRequests({"/config": FakeResponse(status, {})})
    got, data = run(flink, FLINK_ENV, fake, monkeypatch, tmp_path)
    assert got == exit_code and data["error"]["code"] == code


def test_flink_tls_error(monkeypatch, tmp_path):
    fake = FakeRequests({}, error=OSError("SSLError: [SSL: WRONG_VERSION_NUMBER] wrong version"))
    got, data = run(flink, FLINK_ENV, fake, monkeypatch, tmp_path)
    assert got == 2 and data["error"]["code"] == "TLS_FAILED"


@pytest.mark.parametrize(
    "env",
    [
        {},
        {"FLINK_URL": "ftp://x"},
        {"FLINK_URL": "http://u:p@x"},
        {"FLINK_URL": "x", "FLINK_AUTH": "basic"},
        {"FLINK_URL": "x", "FLINK_SQL_TEST": "1"},
        {"FLINK_URL": "x", "FLINK_CLIENT_CERT": "/c.pem"},
    ],
)
def test_flink_bad_settings(monkeypatch, tmp_path, env):
    got, data = run(flink, env, FakeRequests({}), monkeypatch, tmp_path)
    assert got == 2, data
