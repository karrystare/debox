"""Flink tool tests."""

from __future__ import annotations

import pytest

from tool_checks import SECRET, items, run_no_sleep, steps
from tool_harness import FakeRequests, FakeResponse, load_script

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
    got, data = run_no_sleep(flink, FLINK_ENV, fake, monkeypatch, tmp_path, "--info")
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
    got, data = run_no_sleep(flink, env, fake, monkeypatch, tmp_path)
    assert got == 0, data
    assert steps(data)["sql gateway"] == "Apache Flink 1.20.5"
    assert steps(data)["sql test"].startswith("SELECT 1 returned 1 in")
    assert ("DELETE", "https://gw.example:8083/v1/sessions/S") in [(c[0], c[1]) for c in fake.calls]
    assert data["warnings"] == []


def test_flink_sql_no_rows(monkeypatch, tmp_path):
    routes = flink_routes()
    routes["/v1/sessions/S/operations/O/result/1"] = FakeResponse(200, {"resultType": "EOS"})
    env = {**FLINK_ENV, "FLINK_SQL_GATEWAY_URL": "gw", "FLINK_SQL_TEST": "1"}
    got, data = run_no_sleep(flink, env, FakeRequests(routes), monkeypatch, tmp_path)
    assert got == 1 and data["error"]["code"] == "SQL_NO_ROWS"


def test_flink_capacity_warnings(monkeypatch, tmp_path):
    full = {**OVERVIEW, "slots-available": 0, "jobs-failed": 2}
    got, data = run_no_sleep(
        flink, FLINK_ENV, FakeRequests(flink_routes(full)), monkeypatch, tmp_path
    )
    assert got == 0
    assert any("No free task slot" in w for w in data["warnings"])
    assert any("2 jobs have failed" in w for w in data["warnings"])
    empty = {**OVERVIEW, "taskmanagers": 0}
    got, data = run_no_sleep(
        flink, FLINK_ENV, FakeRequests(flink_routes(empty)), monkeypatch, tmp_path
    )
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
    got, data = run_no_sleep(flink, env, fake, monkeypatch, tmp_path)
    assert got == 0, data
    kwargs = fake.calls[0][2]
    assert kwargs["cert"] == (str(tmp_path / "c.pem"), str(tmp_path / "k.pem"))
    assert kwargs["verify"] == str(tmp_path / "ca.pem")
    assert kwargs["headers"]["Authorization"] == f"Bearer {SECRET}"
    assert any("unencrypted" in w for w in data["warnings"])


def test_flink_gateway_url_given_as_rest_url(monkeypatch, tmp_path):
    routes = {"/config": FakeResponse(404, {"errors": ["Not found: /config"]})}
    got, data = run_no_sleep(flink, FLINK_ENV, FakeRequests(routes), monkeypatch, tmp_path)
    assert got == 2 and data["error"]["code"] == "NOT_FOUND"
    assert "Not found: /config" in data["error"]["message"]


@pytest.mark.parametrize(
    ("status", "code", "exit_code"),
    [(401, "AUTH_FAILED", 3), (403, "ACCESS_DENIED", 3)],
)
def test_flink_http_errors(monkeypatch, tmp_path, status, code, exit_code):
    fake = FakeRequests({"/config": FakeResponse(status, {})})
    got, data = run_no_sleep(flink, FLINK_ENV, fake, monkeypatch, tmp_path)
    assert got == exit_code and data["error"]["code"] == code


def test_flink_tls_error(monkeypatch, tmp_path):
    fake = FakeRequests({}, error=OSError("SSLError: [SSL: WRONG_VERSION_NUMBER] wrong version"))
    got, data = run_no_sleep(flink, FLINK_ENV, fake, monkeypatch, tmp_path)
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
    got, data = run_no_sleep(flink, env, FakeRequests({}), monkeypatch, tmp_path)
    assert got == 2, data
