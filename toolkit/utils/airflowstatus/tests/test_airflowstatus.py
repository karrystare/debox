from __future__ import annotations

import base64
import io
import json
import urllib.error
import urllib.parse

import pytest

from tool_harness import load_util, run_util

af = load_util("airflowstatus")

BASE = "http://airflow:8080"
PASSWORD = "af-" + "pw1"
TOKEN = "tok-" + "abc123"
SINCE = "2026-12-01T00:00:00+00:00"
ENV = {"AIRFLOW_URL": BASE, "AIRFLOW_USER": "admin", "AIRFLOW_PASSWORD": PASSWORD}


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(af, "DEFAULT_ENV", tmp_path / "none")


class Answer(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def http_error(url, status, detail="nope"):
    return urllib.error.HTTPError(url, status, detail, {}, io.BytesIO(json.dumps(
        {"detail": detail}).encode()))  # fmt: skip


class FakeAirflow:
    """Routes by (method, path without query); records every request."""

    def __init__(self, routes):
        self.routes, self.requests = routes, []

    def __call__(self, request, timeout, context):
        parts = urllib.parse.urlsplit(request.full_url)
        key = (request.get_method(), parts.path)
        self.requests.append({"key": key, "query": urllib.parse.parse_qs(parts.query),
                              "auth": request.get_header("Authorization"),
                              "body": request.data})  # fmt: skip
        answer = self.routes.get(key)
        if answer is None:
            raise http_error(request.full_url, 404)
        if isinstance(answer, int):
            raise http_error(request.full_url, answer)
        if isinstance(answer, Exception):
            raise answer
        return Answer(json.dumps(answer).encode())

    def find(self, path):
        return [r for r in self.requests if r["key"][1] == path]


HEALTHY = {"metadatabase": {"status": "healthy"}, "scheduler": {"status": "healthy"},
           "triggerer": {"status": None}, "dag_processor": {"status": "healthy"}}  # fmt: skip
RUN = {
    "dag_id": "orders_daily",
    "dag_run_id": "scheduled__2026-12-05",
    "state": "failed",
    "start_date": "2026-12-05T00:01:00+00:00",
    "end_date": "2026-12-05T00:04:30+00:00",
}
TASKS = {"task_instances": [
    {"task_id": "load", "state": "failed", "try_number": 3, "map_index": -1},
    {"task_id": "publish", "state": "upstream_failed", "try_number": 0, "map_index": -1},
    {"task_id": "split", "state": "failed", "try_number": 1, "map_index": 2},
]}  # fmt: skip


def v2_routes(extra=None):
    routes = {
        ("GET", "/api/v2/version"): {"version": "3.0.2"},
        ("POST", "/auth/token"): {"access_token": TOKEN},
        ("GET", "/api/v2/monitor/health"): HEALTHY,
        ("GET", "/api/v2/importErrors"): {"import_errors": [], "total_entries": 0},
        ("GET", "/api/v2/dags/~/dagRuns"): {"dag_runs": [], "total_entries": 0},
    }
    routes.update(extra or {})
    return routes


def v1_routes(extra=None):
    routes = {
        ("GET", "/api/v1/version"): {"version": "2.10.4"},
        ("GET", "/api/v1/health"): HEALTHY,
        ("GET", "/api/v1/importErrors"): {"import_errors": [], "total_entries": 0},
        ("GET", "/api/v1/dags/~/dagRuns"): {"dag_runs": [], "total_entries": 0},
    }
    routes.update(extra or {})
    return routes


def check(monkeypatch, capsys, routes, *argv, env=None):
    fake = FakeAirflow(routes)
    monkeypatch.setattr(af, "open_url", fake)
    code, data, err = run_util(af, ["--since", SINCE, *argv], ENV if env is None else env, capsys)
    return fake, code, data, err


def test_airflow3_all_well(monkeypatch, capsys):
    fake, code, data, _ = check(monkeypatch, capsys, v2_routes())
    assert code == 0, data
    assert data["result"]["api"] == "v2"
    assert data["result"]["health"]["triggerer"] == "not running"
    assert any("triggerer" in w for w in data["warnings"])
    (token_call,) = fake.find("/auth/token")
    assert json.loads(token_call["body"]) == {"username": "admin", "password": PASSWORD}
    assert fake.find("/api/v2/monitor/health")[0]["auth"] == f"Bearer {TOKEN}"
    query = fake.find("/api/v2/dags/~/dagRuns")[0]["query"]
    assert query["state"] == ["failed"] and query["start_date_gte"] == [SINCE]


def test_failed_runs_with_tasks_exit_1(monkeypatch, capsys):
    routes = v2_routes({
        ("GET", "/api/v2/dags/~/dagRuns"): {"dag_runs": [RUN], "total_entries": 1},
        ("GET", "/api/v2/dags/orders_daily/dagRuns/scheduled__2026-12-05/taskInstances"): TASKS,
    })  # fmt: skip
    fake, code, data, _ = check(monkeypatch, capsys, routes)
    assert code == 1 and data["error"]["code"] == "FAILED_RUNS"
    (run,) = data["result"]["failed_runs"]
    assert run["dag"] == "orders_daily"
    assert [(t["task"], t["state"]) for t in run["tasks"]] == [
        ("load", "failed"),
        ("publish", "upstream_failed"),
        ("split", "failed"),
    ]
    states = fake.find("/api/v2/dags/orders_daily/dagRuns/scheduled__2026-12-05/taskInstances")
    assert states[0]["query"]["state"] == ["failed", "upstream_failed"]


def test_human_output(monkeypatch, capsys):
    routes = v2_routes({
        ("GET", "/api/v2/dags/~/dagRuns"): {"dag_runs": [RUN], "total_entries": 3},
        ("GET", "/api/v2/dags/orders_daily/dagRuns/scheduled__2026-12-05/taskInstances"): TASKS,
    })  # fmt: skip
    monkeypatch.setattr(af, "open_url", FakeAirflow(routes))
    code = af.main(["--since", SINCE, "--limit", "1"], ENV)
    out = capsys.readouterr().out
    assert code == 1
    assert "orders_daily  scheduled__2026-12-05  started 2026-12-05 00:01, took 3.5 min" in out
    assert "load failed (try 3)" in out and "split[2] failed" in out
    assert "and 2 more" in out and PASSWORD not in out and TOKEN not in out


def test_pattern_filters_runs(monkeypatch, capsys):
    other = {**RUN, "dag_id": "billing", "dag_run_id": "manual__1"}
    routes = v2_routes({
        ("GET", "/api/v2/dags/~/dagRuns"): {"dag_runs": [RUN, other], "total_entries": 2},
        ("GET", "/api/v2/dags/billing/dagRuns/manual__1/taskInstances"): {"task_instances": []},
    })  # fmt: skip
    _, code, data, _ = check(monkeypatch, capsys, routes, "bill*")
    assert code == 1 and [r["dag"] for r in data["result"]["failed_runs"]] == ["billing"]
    assert data["result"]["failed_run_count"] == 1


def test_exact_dag_and_missing_dag(monkeypatch, capsys):
    routes = v2_routes({("GET", "/api/v2/dags/orders_daily/dagRuns"): {"dag_runs": []}})
    _, code, data, _ = check(monkeypatch, capsys, routes, "orders_daily")
    assert code == 0, data
    _, code, data, _ = check(monkeypatch, capsys, v2_routes(), "nope")
    assert code == 2 and data["error"]["code"] == "NO_DAG"


def test_airflow2_falls_back_to_v1_with_basic_auth(monkeypatch, capsys):
    fake, code, data, _ = check(monkeypatch, capsys, v1_routes())
    assert code == 0, data
    assert data["result"]["api"] == "v1"
    basic = "Basic " + base64.b64encode(f"admin:{PASSWORD}".encode()).decode()
    assert fake.find("/api/v1/health")[0]["auth"] == basic
    assert not fake.find("/auth/token")


def test_token_setting_and_forced_api(monkeypatch, capsys):
    env = {"AIRFLOW_URL": BASE + "/", "AIRFLOW_TOKEN": TOKEN, "AIRFLOW_API": "v1"}
    fake, code, _, _ = check(monkeypatch, capsys, v1_routes(), env=env)
    assert code == 0
    assert not fake.find("/api/v2/version")
    assert fake.find("/api/v1/importErrors")[0]["auth"] == f"Bearer {TOKEN}"


def test_unhealthy_and_import_errors(monkeypatch, capsys):
    sick = {**HEALTHY, "scheduler": {"status": "unhealthy"}}
    broken = {"import_errors": [{"filename": "/dags/broken.py", "stack_trace":
              "Traceback...\n  File x\nModuleNotFoundError: No module named 'foo'\n"}],
              "total_entries": 1}  # fmt: skip
    _, code, data, _ = check(
        monkeypatch,
        capsys,
        v2_routes(
            {("GET", "/api/v2/monitor/health"): sick, ("GET", "/api/v2/importErrors"): broken}
        ),
    )
    assert code == 1 and data["error"]["code"] == "UNHEALTHY"
    assert data["result"]["import_errors"] == [
        {"file": "/dags/broken.py", "error": "ModuleNotFoundError: No module named 'foo'"}
    ]
    _, code, data, _ = check(
        monkeypatch, capsys, v2_routes({("GET", "/api/v2/importErrors"): broken})
    )
    assert code == 1 and data["error"]["code"] == "IMPORT_ERRORS"


@pytest.mark.parametrize(("route", "status", "error"), [
    (("POST", "/auth/token"), 401, "LOGIN_FAILED"),
    (("GET", "/api/v2/monitor/health"), 403, "DENIED"),
    (("GET", "/api/v2/monitor/health"), 500, "API_ERROR"),
])  # fmt: skip
def test_refusals_and_errors(monkeypatch, capsys, route, status, error):
    _, code, data, err = check(monkeypatch, capsys, v2_routes({route: status}))
    assert data["error"]["code"] == error
    assert code == (3 if status in (401, 403) else 1)
    assert PASSWORD not in json.dumps(data) + err


def test_not_airflow_and_unreachable(monkeypatch, capsys):
    _, code, data, _ = check(monkeypatch, capsys, {})
    assert code == 2 and data["error"]["code"] == "NOT_AIRFLOW"
    down = urllib.error.URLError("connection refused")
    _, code, data, _ = check(monkeypatch, capsys, {("GET", "/api/v2/version"): down})
    assert code == 1 and data["error"]["code"] == "UNREACHABLE"


@pytest.mark.parametrize("env", [
    {},
    {"AIRFLOW_URL": "airflow:8080"},
    {"AIRFLOW_URL": BASE, "AIRFLOW_USER": "admin"},
    {"AIRFLOW_URL": BASE, "AIRFLOW_API": "v3"},
])  # fmt: skip
def test_bad_settings_exit_2(monkeypatch, capsys, env):
    _, code, _, _ = check(monkeypatch, capsys, v2_routes(), env=env)
    assert code == 2


def test_since_forms():
    now = af.dt.datetime(2026, 12, 6, 12, tzinfo=af.dt.UTC)
    assert af.since_time("90m", now).hour == 10
    assert af.since_time("7d", now).day == 29
    assert af.since_time("2026-12-01", now).tzinfo == af.dt.UTC
    with pytest.raises(af.UtilError):
        af.since_time("yesterday", now)
