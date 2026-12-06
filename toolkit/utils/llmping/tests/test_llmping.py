from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tool_harness import load_util, run_util

lp = load_util("llmping")
KEY = "sk-" + "test" + "key1"
SEEN = []


class Api(BaseHTTPRequestHandler):
    def reply(self, status, body):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(raw)

    def authorised(self):
        headers = {k.lower(): v for k, v in self.headers.items()}
        SEEN.append({"path": self.path, "headers": headers})
        return KEY in (headers.get("authorization", ""), headers.get("x-api-key"),
                       headers.get("api-key"), headers.get("authorization", "")[7:])  # fmt: skip

    def do_GET(self):  # noqa: N802
        if not self.authorised():
            return self.reply(401, {"error": {"message": "Incorrect API key"}})
        return self.reply(200, {"data": [{"id": "model-a"}, {"id": "model-b"}]})

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if not self.authorised():
            return self.reply(401, {"error": {"message": "bad key"}})
        SEEN[-1]["body"] = body
        model = body.get("model", self.path)
        if "ratelimited" in str(model):
            return self.reply(429, {"error": {"message": "quota exceeded"}})
        if self.path.startswith("/v1/messages"):
            return self.reply(200, {"content": [{"type": "text", "text": "pong"}],
                                    "usage": {"output_tokens": 1}})  # fmt: skip
        return self.reply(200, {"choices": [{"message": {"content": "pong"}}]})

    def log_message(self, *args):
        pass


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(lp, "DEFAULT_ENV", tmp_path / "none")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(name, "127.0.0.1,localhost")
    SEEN.clear()


@pytest.fixture
def api():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_openai_compatible_lists_and_calls_first_model(api, capsys):
    env = {"LLMPING_API_KEY": KEY, "LLMPING_BASE_URL": f"{api}/v1"}
    code, data, err = run_util(lp, [], env, capsys)
    assert code == 0, data["error"]
    assert data["result"]["models"] == ["model-a", "model-b"]
    assert data["result"]["model"] == "model-a" and data["result"]["reply"] == "pong"
    assert SEEN[-1]["body"]["max_completion_tokens"] == 16
    assert KEY not in str(data) + err


def test_anthropic_headers_and_messages_call(api, capsys):
    env = {"LLMPING_API_KEY": KEY, "LLMPING_BASE_URL": api, "LLMPING_PROVIDER": "anthropic",
           "LLMPING_MODEL": "model-b"}  # fmt: skip
    code, data, _ = run_util(lp, [], env, capsys)
    assert code == 0, data["error"]
    assert SEEN[0]["path"] == "/v1/models?limit=100"
    assert SEEN[0]["headers"]["anthropic-version"] == "2026-10-21"
    assert SEEN[-1]["path"] == "/v1/messages" and SEEN[-1]["body"]["model"] == "model-b"


def test_azure_uses_deployment_and_api_key(api, capsys):
    env = {"LLMPING_API_KEY": KEY, "LLMPING_BASE_URL": api, "LLMPING_PROVIDER": "azure",
           "LLMPING_MODEL": "gpt-prod"}  # fmt: skip
    code, data, _ = run_util(lp, [], env, capsys)
    assert code == 0, data["error"]
    assert (
        SEEN[-1]["path"] == "/openai/deployments/gpt-prod/chat/completions?api-version=2024-10-21"
    )
    assert "model" not in SEEN[-1]["body"]


def test_bad_key_explained(api, capsys):
    env = {"LLMPING_API_KEY": "sk-wrong-key", "LLMPING_BASE_URL": f"{api}/v1"}
    code, data, _ = run_util(lp, [], env, capsys)
    assert code == 1 and data["error"]["code"] == "BAD_KEY"
    assert "Incorrect API key" in data["error"]["message"]


def test_rate_limit_and_unknown_model_warning(api, capsys):
    env = {"LLMPING_API_KEY": KEY, "LLMPING_BASE_URL": f"{api}/v1", "LLMPING_MODEL": "ratelimited"}
    code, data, _ = run_util(lp, [], env, capsys)
    assert code == 1 and data["error"]["code"] == "RATE_LIMITED"
    assert any("not in the model list" in w for w in data["warnings"])


def test_no_call_spends_nothing(api, capsys):
    env = {"LLMPING_API_KEY": KEY, "LLMPING_BASE_URL": f"{api}/v1"}
    code, data, _ = run_util(lp, ["--no-call"], env, capsys)
    assert code == 0 and len(SEEN) == 1 and "call_status" not in data["result"]


@pytest.mark.parametrize(
    "env",
    [
        {},
        {
            "LLMPING_API_KEY": "k",
            "LLMPING_PROVIDER": "azure",
            "LLMPING_BASE_URL": "https://r.openai.azure.com",
        },
        {"LLMPING_API_KEY": "k", "LLMPING_BASE_URL": "ftp://x"},
    ],
)
def test_bad_input(env, capsys):
    code, data, _ = run_util(lp, [], env, capsys)
    assert code == 2 and data["error"]["code"] in ("BAD_INPUT", "BAD_SETTING")


def test_network_error(capsys):
    env = {"LLMPING_API_KEY": KEY, "LLMPING_BASE_URL": "http://127.0.0.1:1/v1"}
    code, data, _ = run_util(lp, [], env, capsys)
    assert code == 1 and data["error"]["code"] == "FAILED"
