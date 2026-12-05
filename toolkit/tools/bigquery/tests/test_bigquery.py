"""BigQuery tool tests."""

from __future__ import annotations

import types

import pytest

from tool_harness import isolate, load_script, run_json

bq = load_script("bigquery")


class Job:
    location = "EU"
    total_bytes_processed = 0

    def result(self, timeout=None):
        return [(1,)]


class Response:
    status_code = 200

    def raise_for_status(self):
        pass

    def json(self):
        return {"permissions": ["bigquery.jobs.create"]}


class BqClient:
    def __init__(self, project, credentials, location, error=None):
        self.error = error
        self._credentials = credentials or types.SimpleNamespace(
            service_account_email="sa@p.iam.gserviceaccount.com"
        )
        self._http = types.SimpleNamespace(post=lambda *a, **k: Response())

    def query(self, sql, timeout=None):
        if self.error:
            raise self.error
        return Job()

    def list_datasets(self, max_results=None):
        return [types.SimpleNamespace(dataset_id="sales")]

    def close(self):
        pass


def bq_driver(error=None):
    created = []

    def client(**kw):
        created.append(kw)
        return BqClient(error=error, **kw)

    return types.SimpleNamespace(
        bigquery=types.SimpleNamespace(Client=client),
        service_account=types.SimpleNamespace(
            Credentials=types.SimpleNamespace(
                from_service_account_file=lambda path, scopes: types.SimpleNamespace(
                    service_account_email="key@p.iam.gserviceaccount.com"
                )
            )
        ),
        created=created,
    )


def test_bigquery_ok_with_permissions(monkeypatch, tmp_path):
    isolate(monkeypatch, bq, tmp_path)
    key = tmp_path / "key.json"
    key.write_text("{}")
    driver = bq_driver()
    code, data = run_json(
        bq, {"BIGQUERY_PROJECT": "p", "BIGQUERY_CREDENTIALS": str(key)}, driver, "--all"
    )
    assert code == 0 and data["steps"][-2]["detail"] == "key@p.iam.gserviceaccount.com"
    perms = {i["name"]: i["value"] for i in data["permissions"]}
    assert perms["visible_datasets"] == ["sales"]
    assert "bigquery.jobs.create: yes" in perms["project_iam_permissions"]
    assert "bigquery.datasets.create: no" in perms["project_iam_permissions"]


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        (
            "DefaultCredentialsError: Could not automatically determine credentials",
            "NO_CREDENTIALS",
            2,
        ),
        ("RefreshError: ('invalid_grant: Invalid JWT Signature.')", "CREDENTIALS_REJECTED", 3),
        (
            "403 Access Denied: Project p: User does not have bigquery.jobs.create permission",
            "NO_PERMISSION",
            3,
        ),
        (
            "403 BigQuery API has not been used in project 1 before or it is disabled "
            "(accessNotConfigured)",
            "API_DISABLED",
            2,
        ),
        ("404 Not found: Project nope", "NO_PROJECT", 2),
    ],
)
def test_bigquery_rules(text, code, exit_code, monkeypatch, tmp_path):
    isolate(monkeypatch, bq, tmp_path)
    got, data = run_json(bq, {"BIGQUERY_PROJECT": "p"}, bq_driver(error=RuntimeError(text)))
    assert (data["error"]["code"], got) == (code, exit_code)
