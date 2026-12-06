from __future__ import annotations

import base64
import io
import json
import os
import urllib.error
import urllib.parse

import pytest

from s3_fixtures import ENV as S3_ENV
from s3_fixtures import put, s3  # noqa: F401 - s3 is a fixture
from tool_harness import load_util, run_util

ps = load_util("presign")
ENV = {f"PRESIGN_{k}": v for k, v in S3_ENV.items()}
SECRET = S3_ENV["S3_SECRET_ACCESS_KEY"]


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(ps, "DEFAULT_ENV", tmp_path / "none")


class Response(io.BytesIO):
    def __init__(self, body=b"", headers=None):
        super().__init__(body)
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def through(client):
    """open_url that serves a path-style S3 link from the moto bucket, like the real one would."""
    seen = []

    def fake(request, timeout, context):
        url = urllib.parse.urlsplit(request.full_url)
        seen.append(request.full_url)
        assert "X-Amz-Signature" in url.query and request.get_header("Range") == "bytes=0-0"
        bucket, _, key = urllib.parse.unquote(url.path).lstrip("/").partition("/")
        try:
            body = client.get_object(Bucket=bucket, Key=key)["Body"].read()
        except client.exceptions.NoSuchKey:
            raise urllib.error.HTTPError(request.full_url, 404, "x", {}, io.BytesIO(b"")) from None
        return Response(body[:1], {"Content-Range": f"bytes 0-0/{len(body)}",
                                   "Content-Type": "text/csv"})  # fmt: skip

    fake.seen = seen
    return fake


def test_s3_download_link_is_tried(capsys, monkeypatch, s3):  # noqa: F811
    put(s3, "exports", {"2026/report.csv": 2048})
    fake = through(s3)
    monkeypatch.setattr(ps, "open_url", fake)
    env = {**ENV, "PRESIGN_S3_ENDPOINT": "http://s3.local:9000"}
    code, data, err = run_util(ps, ["s3://exports/2026/report.csv", "--expires", "2h"], env, capsys)
    assert code == 0, data
    result = data["result"]
    assert result["url"] == fake.seen[0] and result["url"].startswith(
        "http://s3.local:9000/exports/"
    )
    assert (result["size"], result["method"], result["expires_in"]) == (2048, "GET", 7200)
    assert "X-Amz-Expires=7200" in result["url"]
    assert SECRET not in json.dumps(data) + err


def test_s3_missing_object_gives_no_link(capsys, monkeypatch, s3):  # noqa: F811
    put(s3, "exports", {"a.csv": 1})
    monkeypatch.setattr(ps, "open_url", through(s3))
    code, data, _ = run_util(
        ps, ["s3://exports/b.csv"], {**ENV, "PRESIGN_S3_ENDPOINT": "http://s"}, capsys
    )
    assert code == 2 and data["error"]["code"] == "NO_OBJECT"
    assert "url" not in data.get("result", {})


def test_s3_upload_link_and_session_token(capsys, s3):  # noqa: F811
    token = "session-" + "tok3n"
    env = {**ENV, "PRESIGN_S3_SESSION_TOKEN": token}
    code, data, err = run_util(ps, ["s3://drops/in/data.zip", "--put"], env, capsys)
    assert code == 0, data
    assert data["result"]["method"] == "PUT" and "X-Amz-Security-Token" in data["result"]["url"]
    assert "session token" in " ".join(data["warnings"])
    assert SECRET not in json.dumps(data) + err


@pytest.mark.parametrize(("status", "code", "exit_code"), [
    (403, "LINK_DENIED", 3), (500, "LINK_FAILED", 1), (None, "LINK_FAILED", 1)])  # fmt: skip
def test_link_failures(capsys, monkeypatch, status, code, exit_code):
    def fake(request, timeout, context):
        if status is None:
            raise urllib.error.URLError("timed out")
        raise urllib.error.HTTPError(request.full_url, status, "x", {}, io.BytesIO(b""))

    monkeypatch.setattr(ps, "open_url", fake)
    got, data, _ = run_util(ps, ["s3://b/k"], ENV, capsys)
    assert got == exit_code and data["error"]["code"] == code


def test_no_try_warns(capsys):
    code, data, _ = run_util(ps, ["s3://b/k", "--no-try"], ENV, capsys)
    assert code == 0 and "Not tried" in data["warnings"][0]


def service_account(tmp_path):
    rsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.rsa")
    serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()  # fmt: skip
    path = tmp_path / "sa.json"
    path.write_text(json.dumps({
        "type": "service_account", "project_id": "kit", "private_key_id": "1",
        "private_key": pem, "client_email": "kit@kit.iam.gserviceaccount.com",
        "client_id": "1", "token_uri": "https://oauth2.googleapis.com/token"}))  # fmt: skip
    return path


def test_gcs_signed_with_key_file(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(ps, "open_url", lambda r, t, c: Response(b"x", {"Content-Length": "1"}))
    env = {"PRESIGN_GCS_KEY_FILE": str(service_account(tmp_path))}
    code, data, _ = run_util(ps, ["gs://drops/in/a b.csv", "--expires", "30m"], env, capsys)
    assert code == 0, data
    url = data["result"]["url"]
    assert url.startswith("https://storage.googleapis.com/drops/in/a%20b.csv?")
    assert "X-Goog-Expires=1800" in url and "X-Goog-Signature=" in url
    assert "PRIVATE KEY" not in json.dumps(data)


def test_gcs_login_without_key_signs_through_iam(capsys, monkeypatch):
    class Login:  # a user or VM login: no sign_bytes
        service_account_email, token = "vm@kit.iam.gserviceaccount.com", None

        def refresh(self, request):
            self.token = "ya29." + "fake"

    captured = {}

    def sign(blob, **options):
        captured.update(options)
        return "https://storage.googleapis.com/b/k?X-Goog-Signature=abc"

    monkeypatch.setattr(ps, "gcs_credentials", lambda env: Login())
    monkeypatch.setattr(ps.need("google.cloud.storage").Blob, "generate_signed_url", sign)
    code, data, _ = run_util(ps, ["gs://b/k", "--no-try"], {}, capsys)
    assert code == 0, data
    assert captured["service_account_email"] == "vm@kit.iam.gserviceaccount.com"
    assert "ya29." not in json.dumps(data)


def azure_key():
    return base64.b64encode(os.urandom(64)).decode()


def test_azure_with_connection_string(capsys, monkeypatch):
    key = azure_key()
    connection = ("DefaultEndpointsProtocol=http;AccountName=kitacct;AccountKey=" + key
                  + ";BlobEndpoint=http://127.0.0.1:10000/kitacct;")  # fmt: skip
    seen = []
    monkeypatch.setattr(ps, "open_url", lambda r, t, c: seen.append(r.full_url) or Response(
        b"x", {"Content-Range": "bytes 0-0/10"}))  # fmt: skip
    code, data, err = run_util(
        ps, ["az://exports/r 1.csv"], {"PRESIGN_AZURE_CONNECTION_STRING": connection}, capsys
    )
    assert code == 0, data
    url = data["result"]["url"]
    assert url.startswith("http://127.0.0.1:10000/kitacct/exports/r%201.csv?") and "sig=" in url
    assert "sp=r" in url and data["result"]["size"] == 10 and seen == [url]
    assert key not in json.dumps(data) + err


def test_azure_url_with_account_key_upload(capsys):
    key = azure_key()
    code, data, _ = run_util(ps, ["https://kitacct.blob.core.windows.net/drops/in.zip", "--put"],
                             {"PRESIGN_AZURE_KEY": key}, capsys)  # fmt: skip
    assert code == 0, data
    url = data["result"]["url"]
    assert url.startswith("https://kitacct.blob.core.windows.net/drops/in.zip?") and "sp=cw" in url
    assert key not in json.dumps(data)


def test_azure_needs_an_account(capsys):
    code, data, _ = run_util(ps, ["az://c/b"], {}, capsys)
    assert code == 2 and data["error"]["code"] == "MISSING_SETTING"


@pytest.mark.parametrize("target", ["", "ftp://x/y", "s3://bucket", "s3://bucket/dir/", "gs:///k"])
def test_bad_targets(capsys, target):
    code, data, _ = run_util(ps, [target] if target else [], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_TARGET"


@pytest.mark.parametrize(
    ("text", "seconds"), [("90", 90), ("15m", 900), ("2H", 7200), ("7d", 604800)]
)
def test_expiry(text, seconds):
    assert ps.parse_expiry(text) == seconds


@pytest.mark.parametrize("text", ["8d", "0", "1w", "soon"])
def test_bad_expiry(capsys, text):
    code, data, _ = run_util(ps, ["s3://b/k", "--expires", text], ENV, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_EXPIRY"


def test_self_test(capsys):
    code, data, _ = run_util(ps, ["--self-test"], {}, capsys)
    assert code == 0, data


@pytest.mark.parametrize(("url", "account"), [
    ("https://kitacct.blob.core.windows.net", "kitacct"),
    ("http://127.0.0.1:10000/devstoreaccount1", "devstoreaccount1"),
    ("http://localhost:10000/kit/", "kit")])  # fmt: skip
def test_account_name(url, account):
    assert ps.account_name(url) == account


def test_azure_emulator_url_with_key(capsys):
    env = {
        "PRESIGN_AZURE_ACCOUNT_URL": "http://127.0.0.1:10000/kitacct",
        "PRESIGN_AZURE_KEY": azure_key(),
    }
    code, data, _ = run_util(ps, ["az://c/b.txt", "--no-try"], env, capsys)
    assert code == 0, data
    assert data["result"]["url"].startswith("http://127.0.0.1:10000/kitacct/c/b.txt?")
