from __future__ import annotations

import datetime as dt
import io
import json
import urllib.error

import pytest

from tool_harness import load_util, run_util

cp = load_util("costpeek")
TOKEN = "eyJ" + "fake.token"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(cp, "DEFAULT_ENV", tmp_path / "none")
    monkeypatch.setattr(cp, "today", lambda: dt.date(2026, 11, 10))


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeCE:
    def __init__(self, pages):
        self.pages, self.requests = pages, []

    def get_cost_and_usage(self, **request):
        self.requests.append(request)
        return self.pages[len(self.requests) - 1]


def ce_page(groups, token=None):
    page = {"ResultsByTime": [{"Groups": [
        {"Keys": [k], "Metrics": {"UnblendedCost": {"Amount": str(v), "Unit": "USD"}}}
        for k, v in groups.items()]}]}  # fmt: skip
    if token:
        page["NextPageToken"] = token
    return page


def test_aws_this_month_with_estimate(capsys, monkeypatch):
    ce = FakeCE([ce_page({"Amazon EC2": 600, "Amazon S3": 50}, "p2"), ce_page({"AWS Lambda": 10})])
    monkeypatch.setattr(cp, "aws_client", lambda env: ce)
    code, data, out = run_util(cp, ["aws"], {}, capsys)
    assert code == 0, data
    result = data["result"]
    assert result["total"] == 660 and result["groups"][0] == {"name": "Amazon EC2", "cost": 600}
    assert result["period"] == {"start": "2026-11-01", "end": "2026-11-10"}
    assert result["estimate"] == 1980  # 660 over 10 days (today included), times 30
    assert result["aws_requests"] == 2
    assert ce.requests[0]["TimePeriod"] == {"Start": "2026-11-01", "End": "2026-11-11"}
    assert ce.requests[1]["NextPageToken"] == "p2"


def test_budget_check_uses_the_estimate(capsys, monkeypatch):
    monkeypatch.setattr(cp, "aws_client", lambda env: FakeCE([ce_page({"EC2": 660})]))
    code, data, _ = run_util(cp, ["aws", "--budget", "1000"], {}, capsys)
    assert code == 1 and data["error"]["code"] == "OVER_BUDGET"
    assert "will pass" in data["error"]["message"]
    monkeypatch.setattr(cp, "aws_client", lambda env: FakeCE([ce_page({"EC2": 660})]))
    code, data, _ = run_util(cp, ["aws", "--budget", "3000"], {}, capsys)
    assert code == 0 and data["result"]["budget"] == 3000


def test_aws_by_tag_last_month(capsys, monkeypatch):
    ce = FakeCE([ce_page({"team$web": 5, "team$": 2})])
    monkeypatch.setattr(cp, "aws_client", lambda env: ce)
    code, data, _ = run_util(cp, ["aws", "--period", "last-month", "--by", "tag:team"], {}, capsys)
    assert code == 0, data
    assert ce.requests[0]["GroupBy"] == [{"Type": "TAG", "Key": "team"}]
    assert ce.requests[0]["TimePeriod"] == {"Start": "2026-10-01", "End": "2026-11-01"}
    assert [g["name"] for g in data["result"]["groups"]] == ["web", "(none)"]
    assert data["result"]["estimate"] is None


def test_aws_errors_are_classified(capsys, monkeypatch):
    botocore = pytest.importorskip("botocore.exceptions")

    class Broken:
        def get_cost_and_usage(self, **request):
            raise botocore.ClientError({"Error": {"Code": "DataUnavailableException",
                                                  "Message": "x"}}, "GetCostAndUsage")  # fmt: skip

    monkeypatch.setattr(cp, "aws_client", lambda env: Broken())
    code, data, _ = run_util(cp, ["aws"], {}, capsys)
    assert code == 2 and data["error"]["code"] == "NOT_ENABLED"


def azure_answer(rows, next_link=None):
    columns = [{"name": "Cost"}, {"name": "ServiceName"}, {"name": "Currency"}]
    return {"properties": {"columns": columns, "rows": rows, "nextLink": next_link}}


def test_azure_query_pages(capsys, monkeypatch):
    answers = [azure_answer([[100.5, "Virtual Machines", "EUR"]], "https://next"),
               azure_answer([[20, "Storage", "EUR"]])]  # fmt: skip
    sent = []

    def fake(request, timeout):
        sent.append(
            (request.full_url, json.loads(request.data), request.get_header("Authorization"))
        )
        return Response(json.dumps(answers[len(sent) - 1]).encode())

    monkeypatch.setattr(cp, "azure_token", lambda report: report.add_secret(TOKEN) or TOKEN)
    monkeypatch.setattr(cp, "open_url", fake)
    env = {"COSTPEEK_AZURE_SCOPE": "/subscriptions/1111/"}
    code, data, out = run_util(cp, ["azure", "--period", "2026-10"], env, capsys)
    assert code == 0, data
    assert sent[0][0].startswith("https://management.azure.com/subscriptions/1111/providers/")
    assert sent[0][1]["timePeriod"] == {
        "from": "2026-10-01T00:00:00Z",
        "to": "2026-10-31T23:59:59Z",
    }
    assert sent[1][0] == "https://next" and sent[0][2] == f"Bearer {TOKEN}"
    assert data["result"]["total"] == 120.5 and data["result"]["currency"] == "EUR"
    assert TOKEN not in json.dumps(data) + out


@pytest.mark.parametrize(("status", "code", "exit_code"), [
    (403, "DENIED", 3), (429, "RATE_LIMITED", 1), (404, "NO_SCOPE", 2)])  # fmt: skip
def test_azure_http_errors(capsys, monkeypatch, status, code, exit_code):
    def fake(request, timeout):
        raise urllib.error.HTTPError(request.full_url, status, "x", {}, io.BytesIO(b""))

    monkeypatch.setattr(cp, "azure_token", lambda report: TOKEN)
    monkeypatch.setattr(cp, "open_url", fake)
    got, data, _ = run_util(cp, ["azure"], {"COSTPEEK_AZURE_SCOPE": "subscriptions/1"}, capsys)
    assert got == exit_code and data["error"]["code"] == code


@pytest.mark.parametrize("scope", ["", "tenants/1", "subscriptions/1 or 1=1"])
def test_azure_scope_checked(capsys, scope):
    code, data, _ = run_util(cp, ["azure"], {"COSTPEEK_AZURE_SCOPE": scope}, capsys)
    assert code == 2 and data["error"]["code"] in ("MISSING_SETTING", "BAD_SETTING")


def test_gcp_billing_export(capsys, monkeypatch):
    sent = []

    def fake(request, timeout):
        sent.append((request.full_url, json.loads(request.data)))
        rows = [{"f": [{"v": "Compute Engine"}, {"v": "USD"}, {"v": "80.25"}]},
                {"f": [{"v": None}, {"v": "USD"}, {"v": "-5"}]}]  # fmt: skip
        return Response(json.dumps({"jobComplete": True, "rows": rows,
                                    "totalBytesProcessed": "2048"}).encode())  # fmt: skip

    monkeypatch.setattr(cp, "gcp_token", lambda report: (TOKEN, "billing-proj"))
    monkeypatch.setattr(cp, "open_url", fake)
    env = {"COSTPEEK_GCP_TABLE": "billing-proj.billing.gcp_billing_export_v1_01AB"}
    code, data, _ = run_util(cp, ["gcp", "--period", "2026-11-01..2026-11-05", "--by", "tag:team"],
                             env, capsys)  # fmt: skip
    assert code == 0, data
    url, body = sent[0]
    assert url == "https://bigquery.googleapis.com/bigquery/v2/projects/billing-proj/queries"
    assert "`billing-proj.billing.gcp_billing_export_v1_01AB`" in body["query"]
    assert "key = @tag" in body["query"]
    params = {p["name"]: p["parameterValue"]["value"] for p in body["queryParameters"]}
    assert params == {"start": "2026-11-01", "end": "2026-11-06", "tag": "team"}
    assert data["result"]["total"] == 75.25 and data["result"]["gcp_bytes_processed"] == 2048


@pytest.mark.parametrize("table", ["", "proj.ds.t`; DROP TABLE x; --", "only.two"])
def test_gcp_table_checked(capsys, table):
    code, data, _ = run_util(cp, ["gcp"], {"COSTPEEK_GCP_TABLE": table}, capsys)
    assert code == 2 and data["error"]["code"] in ("MISSING_SETTING", "BAD_SETTING")


@pytest.mark.parametrize(("text", "start", "end"), [
    ("this-month", "2026-11-01", "2026-11-11"), ("last-7d", "2026-11-04", "2026-11-11"),
    ("2026-02", "2026-02-01", "2026-03-01"), ("2026-11", "2026-11-01", "2026-11-11"),
    ("2026-10-30..2026-11-02", "2026-10-30", "2026-11-03")])  # fmt: skip
def test_periods(text, start, end):
    period = cp.parse_period(text, dt.date(2026, 11, 10))
    assert (period.start.isoformat(), period.end.isoformat()) == (start, end)


@pytest.mark.parametrize("text", ["yesterday", "2026-13", "last-0d", "2026-11-05..2026-11-01",
                                  "2027-01"])  # fmt: skip
def test_bad_periods(capsys, monkeypatch, text):
    monkeypatch.setattr(cp, "aws_client", lambda env: FakeCE([ce_page({})]))
    code, data, _ = run_util(cp, ["aws", "--period", text], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_PERIOD"


def test_cloud_and_group_checked(capsys):
    code, data, _ = run_util(cp, [], {}, capsys)
    assert code == 2 and "aws, azure or gcp" in data["error"]["message"]
    code, data, _ = run_util(cp, ["aws", "--by", "colour"], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"


def test_self_test(capsys):
    code, data, _ = run_util(cp, ["--self-test"], {}, capsys)
    assert code == 0, data
