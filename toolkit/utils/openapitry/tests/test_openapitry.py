from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tool_harness import load_util, run_util

oa = load_util("openapitry")
SEEN = []
SPEC_YAML = """
openapi: 3.0.3
info: {title: Pets}
servers: [{url: "{base}"}]
paths:
  /pets:
    get:
      operationId: listPets
      summary: List pets
      parameters: [{name: limit, in: query}]
    post:
      operationId: addPet
      requestBody: {content: {application/json: {}}}
  /pets/{petId}:
    parameters: [{$ref: "#/components/parameters/PetId"}]
    get:
      operationId: getPet
      parameters: [{name: X-Trace, in: header}]
components:
  parameters:
    PetId: {name: petId, in: path, required: true}
"""


class Api(BaseHTTPRequestHandler):
    def answer(self):
        length = int(self.headers.get("Content-Length") or 0)
        SEEN.append({"method": self.command, "path": self.path, "headers": dict(self.headers),
                     "body": self.rfile.read(length)})  # fmt: skip
        status = 404 if "missing" in self.path else 200
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"path": self.path}).encode())

    do_GET = do_POST = answer

    def log_message(self, *args):
        pass


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(oa, "DEFAULT_ENV", tmp_path / "none")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(name, "127.0.0.1,localhost")
    SEEN.clear()


@pytest.fixture
def api(tmp_path):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}/v1"
    spec = tmp_path / "pets.yaml"
    spec.write_text(SPEC_YAML.replace("{base}", base), encoding="utf-8")
    yield spec, base
    server.shutdown()


def test_lists_endpoints_from_yaml(api, capsys):
    spec, _ = api
    code, data, _ = run_util(oa, [str(spec)], {}, capsys)
    assert code == 0, data["error"]
    ops = {e["operation_id"]: e for e in data["result"]["endpoints"]}
    assert set(ops) == {"listPets", "addPet", "getPet"}
    assert ops["addPet"]["has_body"] is True
    assert {"name": "petId", "where": "path", "required": True} in ops["getPet"]["params"]


def test_grep(api, capsys):
    spec, _ = api
    code, data, _ = run_util(oa, [str(spec), "--grep", "petid"], {}, capsys)
    assert [e["operation_id"] for e in data["result"]["endpoints"]] == ["getPet"]


def test_call_by_operation_id_with_token(api, capsys):
    spec, _ = api
    secret = "tok-" + "oa1"
    argv = [str(spec), "--call", "getPet", "-p", "petId=7 x", "-p", "X-Trace=t1", "-p", "q=1"]
    code, data, err = run_util(oa, argv, {"OPENAPITRY_TOKEN": secret}, capsys)
    assert code == 0, data["error"]
    sent = SEEN[0]
    assert sent["path"] == "/v1/pets/7%20x?q=1" and sent["headers"]["X-Trace"] == "t1"
    assert sent["headers"]["Authorization"] == f"Bearer {secret}"
    assert secret not in str(data) + err


def test_call_post_with_body_and_api_key_header(api, capsys):
    spec, _ = api
    env = {"OPENAPITRY_TOKEN": "k-" + "abc", "OPENAPITRY_AUTH_HEADER": "X-API-Key"}
    code, _, _ = run_util(oa, [str(spec), "--call", "POST /pets", "-d", '{"name": "Rex"}'], env,
                          capsys)  # fmt: skip
    assert code == 0
    assert SEEN[0]["body"] == b'{"name": "Rex"}' and SEEN[0]["headers"]["X-Api-Key"] == "k-abc"


def test_missing_required_param(api, capsys):
    spec, _ = api
    code, data, _ = run_util(oa, [str(spec), "--call", "getPet"], {}, capsys)
    assert code == 2 and data["error"]["code"] == "MISSING_PARAM" and not SEEN


def test_http_error_fails(api, capsys):
    spec, _ = api
    code, data, _ = run_util(oa, [str(spec), "--call", "getPet", "-p", "petId=missing"], {},
                             capsys)  # fmt: skip
    assert code == 1 and data["error"]["code"] == "HTTP_ERROR" and data["result"]["status"] == 404


def test_swagger2_json(tmp_path, capsys):
    spec = tmp_path / "s.json"
    spec.write_text(
        json.dumps(
            {
                "swagger": "2.0",
                "host": "h.test",
                "basePath": "/api",
                "paths": {"/a": {"post": {"parameters": [{"in": "body", "name": "b"}]}}},
            }
        ),
        encoding="utf-8",
    )
    code, data, _ = run_util(oa, [str(spec)], {}, capsys)
    assert code == 0 and data["result"]["endpoints"][0]["has_body"] is True
    assert oa.base_url(json.loads(spec.read_text()), str(spec), "") == "https://h.test/api"


@pytest.mark.parametrize(("text", "error"), [("{}", "BAD_SPEC"), (": : :", "BAD_SPEC")])
def test_bad_spec(tmp_path, text, error, capsys):
    spec = tmp_path / "bad.yaml"
    spec.write_text(text, encoding="utf-8")
    code, data, _ = run_util(oa, [str(spec)], {}, capsys)
    assert code == 2 and data["error"]["code"] == error


def test_unknown_endpoint(api, capsys):
    spec, _ = api
    code, data, _ = run_util(oa, [str(spec), "--call", "nope"], {}, capsys)
    assert code == 2 and data["error"]["code"] == "NO_ENDPOINT"
