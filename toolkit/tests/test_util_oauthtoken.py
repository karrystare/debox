from __future__ import annotations

import base64
import json
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tool_harness import load_util, run_util

ot = load_util("oauthtoken")

SECRET = "cl1ent-Secret-xyz"
PASSWORD = "us3r-Pass-abc"


def b64(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


EXP = int(time.time()) + 3600
CLAIMS = {"aud": "api://orders", "roles": ["Read"], "exp": EXP}
JWT = f"{b64({'alg': 'RS256', 'kid': 'k1'})}.{b64(CLAIMS)}.c2ln"


@pytest.fixture(autouse=True)
def _isolate(monkeypatch, tmp_path):
    monkeypatch.setattr(ot, "DEFAULT_ENV", tmp_path / "none")
    monkeypatch.setattr(ot, "sleep", lambda seconds: None)
    for name in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ):
        monkeypatch.delenv(name, raising=False)


class Fake:
    def __init__(self):
        self.requests = []
        self.token = JWT
        self.fail = None
        self.pending = 0

    def answer(self, path, form, headers):
        self.requests.append((path, form, headers))
        base = f"http://127.0.0.1:{self.port}"
        if path == "/.well-known/openid-configuration":
            return 200, {
                "token_endpoint": base + "/token",
                "device_authorization_endpoint": base + "/device",
            }
        if path == "/device":
            return 200, {
                "device_code": "dev-code-123456",
                "user_code": "ABCD-EFGH",
                "verification_uri": base + "/activate",
                "interval": 1,
                "expires_in": 60,
            }
        if self.fail:
            return self.fail
        if form.get("grant_type", [""])[0] == ot.DEVICE_GRANT and self.pending:
            self.pending -= 1
            return 400, {"error": "authorization_pending"}
        return 200, {
            "access_token": self.token,
            "token_type": "Bearer",
            "expires_in": 3599,
            "scope": "orders.read",
            "refresh_token": "refresh-tok-999",
        }


@pytest.fixture
def fake():
    state = Fake()

    class Handler(BaseHTTPRequestHandler):
        def respond(self, form):
            status, body = state.answer(self.path, form, dict(self.headers))
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            self.respond({})

        def do_POST(self):  # noqa: N802
            size = int(self.headers.get("Content-Length", 0))
            self.respond(urllib.parse.parse_qs(self.rfile.read(size).decode()))

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    state.port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield state
    server.shutdown()


def env(fake, **more):
    base = {
        "OAUTHTOKEN_TOKEN_URL": f"http://127.0.0.1:{fake.port}/token",
        "OAUTHTOKEN_CLIENT_ID": "kit-client",
        "OAUTHTOKEN_CLIENT_SECRET": SECRET,
    }
    return base | more


def test_client_credentials_with_basic_auth(fake, capsys):
    code, data, err = run_util(ot, [], env(fake, OAUTHTOKEN_SCOPE="orders.read"), capsys)
    assert code == 0, err
    path, form, headers = fake.requests[-1]
    assert form["grant_type"] == ["client_credentials"] and form["scope"] == ["orders.read"]
    assert headers["Authorization"].startswith("Basic ") and "client_secret" not in form
    result = data["result"]
    assert result["token_type"] == "Bearer" and result["refresh_token"] is True
    assert result["access_token_jwt"]["claims"]["aud"] == "api://orders"
    assert "access_token" not in result
    out = json.dumps(data) + err
    assert SECRET not in out and JWT not in out and "refresh-tok-999" not in out


def test_post_auth_sends_the_secret_in_the_form(fake, capsys):
    code, _, _ = run_util(ot, [], env(fake, OAUTHTOKEN_AUTH="post"), capsys)
    assert code == 0
    _, form, headers = fake.requests[-1]
    assert form["client_secret"] == [SECRET] and "Authorization" not in headers


def test_show_token_prints_it(fake, capsys):
    code, data, _ = run_util(ot, ["--show-token"], env(fake), capsys)
    assert code == 0
    assert data["result"]["access_token"] == JWT


def test_password_flow(fake, capsys):
    environ = env(
        fake, OAUTHTOKEN_FLOW="password", OAUTHTOKEN_USER="ana", OAUTHTOKEN_PASSWORD=PASSWORD
    )
    code, data, err = run_util(ot, [], environ, capsys)
    assert code == 0
    _, form, _ = fake.requests[-1]
    assert form["username"] == ["ana"] and form["password"] == [PASSWORD]
    assert PASSWORD not in json.dumps(data) + err


def test_discovery_and_device_flow(fake, capsys):
    environ = {
        "OAUTHTOKEN_ISSUER": f"http://127.0.0.1:{fake.port}",
        "OAUTHTOKEN_CLIENT_ID": "kit-client",
        "OAUTHTOKEN_FLOW": "device",
    }
    fake.pending = 2
    code, data, err = run_util(ot, [], environ, capsys)
    assert code == 0, err
    grants = [f.get("grant_type", [""])[0] for p, f, _ in fake.requests if p == "/token"]
    assert grants == [ot.DEVICE_GRANT] * 3
    assert data["result"]["token_url"].endswith("/token")


def test_opaque_token(fake, capsys):
    fake.token = "opaque-token-value-123"
    code, data, _ = run_util(ot, [], env(fake), capsys)
    assert code == 0
    assert data["result"]["access_token_jwt"] is None


def test_invalid_client_exits_3(fake, capsys):
    fake.fail = (401, {"error": "invalid_client", "error_description": "Bad secret"})
    code, data, err = run_util(ot, [], env(fake), capsys)
    assert code == 3
    assert data["error"]["code"] == "REFUSED" and "invalid_client" in data["error"]["message"]
    assert SECRET not in json.dumps(data) + err


def test_invalid_scope_exits_1(fake, capsys):
    fake.fail = (400, {"error": "invalid_scope"})
    code, data, _ = run_util(ot, [], env(fake), capsys)
    assert code == 1 and data["error"]["code"] == "TOKEN_FAILED"


def test_missing_secret_exits_2(fake, capsys):
    code, data, _ = run_util(ot, [], env(fake, OAUTHTOKEN_CLIENT_SECRET=""), capsys)
    assert code == 2 and data["error"]["code"] == "MISSING_SETTING"


def test_unreachable_endpoint_exits_1(capsys):
    environ = {
        "OAUTHTOKEN_TOKEN_URL": "http://127.0.0.1:9/token",
        "OAUTHTOKEN_CLIENT_ID": "c",
        "OAUTHTOKEN_CLIENT_SECRET": SECRET,
    }
    code, data, _ = run_util(ot, [], environ, capsys)
    assert code == 1 and data["error"]["code"] == "CONNECT_FAILED"
