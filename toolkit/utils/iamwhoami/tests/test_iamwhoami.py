from __future__ import annotations

import base64
import json
import types
import urllib.error

import pytest

from tool_harness import load_util, run_util

iw = load_util("iamwhoami")

AZ_TOKEN_SECRET = "sig-" + "azure1"
GCP_TOKEN = "ya29." + "gcp-token1"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(iw, "DEFAULT_ENV", tmp_path / "none")
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(name, raising=False)


def jwt(claims):
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJub25lIn0.{body}.{AZ_TOKEN_SECRET}"


@pytest.fixture
def aws_keys(monkeypatch):
    moto = pytest.importorskip("moto")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAKIT")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "moto-" + "secret1")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "eu-west-1")
    with moto.mock_aws():
        yield


def whoami(capsys, *argv, env=None):
    return run_util(iw, list(argv), env or {}, capsys)


def by_cloud(data):
    return {c["cloud"]: c for c in data["result"]["clouds"]}


def test_aws_identity_and_probes(capsys, aws_keys):
    code, data, _ = whoami(capsys, "aws")
    assert code == 0, data
    aws = by_cloud(data)["aws"]
    assert aws["identity"]["account"] == "123456789012"
    assert aws["identity"]["kind"] == "IAM user" and aws["identity"]["source"] == "env"
    assert {p["probe"]: p["result"] for p in aws["probes"]} == {
        "iam:ListAccountAliases": "ok",
        "s3:ListAllMyBuckets": "ok",
        "ec2:DescribeRegions": "ok",
    }


@pytest.mark.parametrize(("arn", "kind"), [
    ("arn:aws:iam::1:root", "root user"),
    ("arn:aws:sts::1:assumed-role/Admin/me", "assumed role"),
    ("arn:aws:iam::1:user/kit", "IAM user"),
    ("arn:aws:sts::1:federated-user/bob", "federated user"),
])  # fmt: skip
def test_aws_kinds(arn, kind):
    assert iw.aws_kind(arn) == kind


def test_aws_denied_probe_is_a_result_not_a_failure():
    class Denied(Exception):
        response = {"Error": {"Code": "AccessDenied"}}

    def call():
        raise Denied()

    assert iw.aws_probe("s3:ListAllMyBuckets", call, str) == {
        "probe": "s3:ListAllMyBuckets",
        "result": "denied",
        "detail": "AccessDenied",
    }


class FakeAzure:
    def __init__(self, token=None, error=None):
        self.token, self.error = token, error

    def get_token(self, scope):
        if self.error:
            raise self.error
        return types.SimpleNamespace(token=self.token)


def test_azure_user_and_subscriptions(capsys, monkeypatch):
    token = jwt({"tid": "tenant-1", "oid": "obj-1", "upn": "kit@contoso.com", "idtyp": "user"})
    monkeypatch.setattr(iw, "azure_credential", lambda: FakeAzure(token))
    calls = []

    def fake_http(url, bearer, timeout, body=None, form=False):
        calls.append((url, bearer))
        return {"value": [{"displayName": "Prod", "subscriptionId": "s-1", "state": "Enabled"}]}

    monkeypatch.setattr(iw, "http_json", fake_http)
    code, data, err = whoami(capsys, "azure")
    assert code == 0, data
    azure = by_cloud(data)["azure"]
    assert azure["identity"]["who"] == "kit@contoso.com" and azure["identity"]["kind"] == "user"
    assert azure["identity"]["tenant"] == "tenant-1"
    assert azure["identity"]["subscriptions"] == ["Prod (s-1, Enabled)"]
    assert calls[0][0].startswith("https://management.azure.com/subscriptions")
    assert AZ_TOKEN_SECRET not in json.dumps(data) + err


def test_azure_app_and_managed_identity(capsys, monkeypatch):
    monkeypatch.setattr(iw, "http_json", lambda *a, **k: {"value": []})
    monkeypatch.setattr(
        iw,
        "azure_credential",
        lambda: FakeAzure(jwt({"tid": "t", "oid": "o", "appid": "app-1", "idtyp": "app"})),
    )
    _, data, _ = whoami(capsys, "azure")
    assert by_cloud(data)["azure"]["identity"]["kind"] == "app"
    monkeypatch.setattr(
        iw,
        "azure_credential",
        lambda: FakeAzure(
            jwt({"tid": "t", "oid": "o", "appid": "a", "xms_mirid": "/subscriptions/x/vm"})
        ),
    )
    _, data, _ = whoami(capsys, "azure")
    assert by_cloud(data)["azure"]["identity"]["kind"] == "managed identity"


def test_azure_without_and_with_bad_credentials(capsys, monkeypatch):
    exceptions = pytest.importorskip("azure.core.exceptions")
    monkeypatch.setattr(
        iw,
        "azure_credential",
        lambda: FakeAzure(
            error=exceptions.ClientAuthenticationError(
                "DefaultAzureCredential failed to retrieve a token from the included credentials."
            )
        ),
    )
    code, data, _ = whoami(capsys, "azure")
    assert code == 2 and data["error"]["code"] == "NO_CREDENTIALS"
    monkeypatch.setattr(
        iw,
        "azure_credential",
        lambda: FakeAzure(
            error=exceptions.ClientAuthenticationError(
                "ClientSecretCredential.get_token failed: AADSTS7000215: Invalid client secret"
            )
        ),
    )
    code, data, _ = whoami(capsys, "azure")
    assert code == 3 and data["error"]["code"] == "LOGIN_FAILED"


class FakeGcpCredentials:
    token = GCP_TOKEN
    service_account_email = "etl@proj-1.iam.gserviceaccount.com"
    quota_project_id = None


FakeGcpCredentials.__module__ = "google.oauth2.service_account"


def test_gcp_service_account_and_permissions(capsys, monkeypatch):
    monkeypatch.setattr(iw, "gcp_default", lambda scopes: (FakeGcpCredentials(), "proj-1"))
    monkeypatch.setattr(iw, "gcp_refresh", lambda creds: None)
    asked = {}

    def fake_http(url, bearer, timeout, body=None, form=False):
        asked.update(url=url, bearer=bearer, body=body)
        return {"permissions": ["resourcemanager.projects.get", "storage.buckets.list"]}

    monkeypatch.setattr(iw, "http_json", fake_http)
    code, data, err = whoami(capsys, "gcp")
    assert code == 0, data
    gcp = by_cloud(data)["gcp"]
    assert gcp["identity"] == {"who": "etl@proj-1.iam.gserviceaccount.com",
                               "kind": "service account", "project": "proj-1"}  # fmt: skip
    granted = {p["probe"]: p["result"] for p in gcp["probes"]}
    assert granted["storage.buckets.list"] == "ok" and granted["compute.instances.list"] == "denied"
    assert asked["url"].endswith("/projects/proj-1:testIamPermissions")
    assert GCP_TOKEN not in json.dumps(data) + err


def test_gcp_project_setting_and_denied_test(capsys, monkeypatch):
    monkeypatch.setattr(iw, "gcp_default", lambda scopes: (FakeGcpCredentials(), None))
    monkeypatch.setattr(iw, "gcp_refresh", lambda creds: None)

    def denied(url, bearer, timeout, body=None, form=False):
        raise urllib.error.HTTPError(url, 403, "Forbidden", {}, None)

    monkeypatch.setattr(iw, "http_json", denied)
    code, data, _ = whoami(capsys, "gcp", env={"IAMWHOAMI_GCP_PROJECT": "other"})
    assert code == 0
    gcp = by_cloud(data)["gcp"]
    assert gcp["identity"]["project"] == "other"
    assert gcp["probes"] == [{"probe": "testIamPermissions", "result": "denied", "detail": "other"}]


def test_gcp_no_credentials(capsys, monkeypatch):
    exceptions = pytest.importorskip("google.auth.exceptions")

    def none(scopes):
        raise exceptions.DefaultCredentialsError("Could not automatically determine credentials")

    monkeypatch.setattr(iw, "gcp_default", none)
    code, data, _ = whoami(capsys, "gcp")
    assert code == 2 and data["error"]["code"] == "NO_CREDENTIALS"


def test_all_clouds_some_missing_is_fine(capsys, monkeypatch, aws_keys):
    monkeypatch.setitem(
        iw.ASK, "azure", lambda env, report: (_ for _ in ()).throw(iw.no_credentials("Azure", ""))
    )
    monkeypatch.setitem(
        iw.ASK, "gcp", lambda env, report: (_ for _ in ()).throw(iw.no_credentials("GCP", ""))
    )
    code, data, _ = whoami(capsys)
    assert code == 0, data
    clouds = by_cloud(data)
    assert clouds["aws"]["error"] is None and clouds["gcp"]["error"]["code"] == "NO_CREDENTIALS"


def test_no_cloud_at_all_exit_2(capsys, monkeypatch):
    for cloud in ("aws", "azure", "gcp"):
        monkeypatch.setitem(
            iw.ASK,
            cloud,
            lambda env, report, c=cloud: (_ for _ in ()).throw(iw.no_credentials(c, "")),
        )
    code, data, _ = whoami(capsys, env={"IAMWHOAMI_CLOUDS": "aws,azure,gcp"})
    assert code == 2 and data["error"]["code"] == "NO_CREDENTIALS"


def test_unknown_cloud_exit_2(capsys):
    code, data, _ = whoami(capsys, "oracle")
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"


def test_jwt_claims_tolerate_garbage():
    assert iw.jwt_claims("not-a-jwt") == {}
    assert iw.jwt_claims(jwt({"tid": "t"}))["tid"] == "t"
