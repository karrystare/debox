"""Spark (REST) tool tests."""

from __future__ import annotations

import pytest

from tool_checks import SECRET, items, run_no_sleep, steps
from tool_harness import FakeRequests, FakeResponse, load_script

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
    got, data = run_no_sleep(spark, env, fake, monkeypatch, tmp_path, "--info")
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
    got, data = run_no_sleep(spark, {"SPARK_URL": "m"}, standby, monkeypatch, tmp_path)
    assert got == 1 and data["error"]["code"] == "MASTER_NOT_ALIVE"
    idle = FakeRequests({"/json/": FakeResponse(200, {"status": "ALIVE", "workers": []})})
    got, data = run_no_sleep(spark, {"SPARK_URL": "m"}, idle, monkeypatch, tmp_path)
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
    got, data = run_no_sleep(spark, env, fake, monkeypatch, tmp_path, "--info")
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
    got, data = run_no_sleep(spark, env, fake, monkeypatch, tmp_path, "--info")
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
    got, data = run_no_sleep(spark, env, fake, monkeypatch, tmp_path)
    assert got == 1 and "NameError" in data["error"]["message"]
    assert any(c[0] == "DELETE" for c in fake.calls)


def test_spark_livy_dead_session(monkeypatch, tmp_path):
    fake = FakeRequests(livy_routes(session_state="dead"))
    env = {"SPARK_URL": "l", "SPARK_MODE": "livy", "SPARK_SESSION_TEST": "1"}
    got, data = run_no_sleep(spark, env, fake, monkeypatch, tmp_path)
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
    got, data = run_no_sleep(spark, env, FakeRequests({}), monkeypatch, tmp_path)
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
    got, out = run_no_sleep(spark, {"SPARK_URL": "x"}, fake, monkeypatch, tmp_path)
    assert got == exit_code and out["error"]["code"] == code


def test_spark_kerberos_without_gssapi(monkeypatch, tmp_path):
    def missing(name, script):
        raise spark.CheckError("DRIVER_MISSING", spark.EXIT_DRIVER, "x")

    monkeypatch.setattr(spark, "require_driver", missing)
    env = {"SPARK_URL": "x", "SPARK_AUTH": "kerberos"}
    got, data = run_no_sleep(spark, env, FakeRequests({}), monkeypatch, tmp_path)
    assert got == 4 and "requests-gssapi" in data["error"]["hint"]
