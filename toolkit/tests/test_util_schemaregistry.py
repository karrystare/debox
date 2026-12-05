from __future__ import annotations

import base64
import io
import json
import urllib.error

import pytest

from tool_harness import load_util, run_util

sr = load_util("schemaregistry")

ENV = {"SCHEMAREGISTRY_URL": "http://registry:8081", "SCHEMAREGISTRY_USER": "key",
       "SCHEMAREGISTRY_PASSWORD": "pw-" + "reg1"}  # fmt: skip
ORDER_V1 = {"type": "record", "name": "Order", "fields": [{"name": "id", "type": "long"}]}


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(sr, "DEFAULT_ENV", tmp_path / "none")


class Answer(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def http_error(url, status, code, message):
    body = io.BytesIO(json.dumps({"error_code": code, "message": message}).encode())
    return urllib.error.HTTPError(url, status, message, {}, body)


class FakeRegistry:
    def __init__(self, routes):
        self.routes, self.requests = routes, []

    def __call__(self, request, timeout, context):
        path = request.full_url.removeprefix("http://registry:8081")
        self.requests.append((request.get_method(), path, request.data, dict(request.headers)))
        answer = self.routes.get((request.get_method(), path))
        if answer is None:
            raise http_error(request.full_url, 404, 40401, f"Subject not found: {path}")
        if isinstance(answer, Exception):
            raise answer
        return Answer(json.dumps(answer).encode())


ROUTES = {
    ("GET", "/subjects"): ["orders-value", "payments-value", "orders-key"],
    ("GET", "/subjects/orders-value/versions/latest"): {
        "subject": "orders-value", "version": 2, "id": 11, "schema": json.dumps(ORDER_V1)},
    ("GET", "/subjects/orders-key/versions/latest"): {
        "subject": "orders-key", "version": 1, "id": 3, "schema": '"string"'},
    ("GET", "/subjects/payments-value/versions/latest"): {
        "subject": "payments-value", "version": 1, "id": 7, "schemaType": "PROTOBUF",
        "schema": "syntax = \"proto3\";\nmessage Payment { int64 id = 1; }"},
    ("GET", "/subjects/orders-value/versions"): [1, 2],
    ("GET", "/subjects/orders-value/versions/1"): {
        "subject": "orders-value", "version": 1, "id": 10, "schema": json.dumps(ORDER_V1)},
    ("GET", "/config"): {"compatibilityLevel": "BACKWARD"},
    ("GET", "/config/orders-value?defaultToGlobal=true"): {"compatibilityLevel": "FULL"},
}  # fmt: skip


def run(monkeypatch, capsys, argv, routes=None):
    fake = FakeRegistry({**ROUTES, **(routes or {})})
    monkeypatch.setattr(sr, "open_url", fake)
    code, data, _ = run_util(sr, argv, ENV, capsys)
    return fake, code, data


def test_list_all_subjects(monkeypatch, capsys):
    fake, code, data = run(monkeypatch, capsys, [])
    assert code == 0, data
    assert data["result"]["subjects"] == [
        {"subject": "orders-key", "version": 1, "id": 3, "type": "AVRO"},
        {"subject": "orders-value", "version": 2, "id": 11, "type": "AVRO"},
        {"subject": "payments-value", "version": 1, "id": 7, "type": "PROTOBUF"},
    ]
    assert data["result"]["compatibility"] == "BACKWARD"
    token = base64.b64encode(b"key:pw-reg1").decode()
    assert fake.requests[0][3]["Authorization"] == f"Basic {token}"
    assert "pw-reg1" not in json.dumps(data)


def test_pattern(monkeypatch, capsys):
    _, code, data = run(monkeypatch, capsys, ["orders*"])
    assert code == 0 and [s["subject"] for s in data["result"]["subjects"]] == [
        "orders-key",
        "orders-value",
    ]


def test_show_subject_and_version(monkeypatch, capsys):
    _, code, data = run(monkeypatch, capsys, ["orders-value", "--at", "1"])
    assert code == 0, data
    result = data["result"]
    assert result["versions"] == [1, 2] and result["version"] == 1 and result["id"] == 10
    assert result["compatibility"] == "FULL" and json.loads(result["schema"]) == ORDER_V1


def test_unknown_subject(monkeypatch, capsys):
    _, code, data = run(monkeypatch, capsys, ["ghost-value"])
    assert code == 2 and data["error"]["code"] == "NO_SUBJECT"


def test_check_compatible_and_not(monkeypatch, capsys, tmp_path):
    schema = tmp_path / "order_v3.avsc"
    schema.write_text(json.dumps(ORDER_V1), encoding="utf-8")
    path = "/compatibility/subjects/orders-value/versions/latest?verbose=true"
    fake, code, data = run(monkeypatch, capsys, ["orders-value", "--check", str(schema)],
                           {("POST", path): {"is_compatible": True}})  # fmt: skip
    assert code == 0 and data["result"]["compatible"] is True
    method, _, body, headers = fake.requests[0]
    assert method == "POST" and json.loads(body) == {"schema": json.dumps(ORDER_V1)}
    assert headers["Content-type"] == "application/vnd.schemaregistry.v1+json"
    reasons = ["READER_FIELD_MISSING_DEFAULT_VALUE: total"]
    _, code, data = run(
        monkeypatch,
        capsys,
        ["orders-value", "--check", str(schema)],
        {("POST", path): {"is_compatible": False, "messages": reasons}},
    )
    assert code == 1 and data["error"]["code"] == "INCOMPATIBLE"
    assert data["result"]["messages"] == reasons


def test_check_protobuf_type_and_new_subject(monkeypatch, capsys, tmp_path):
    schema = tmp_path / "payment.proto"
    schema.write_text('syntax = "proto3";\nmessage Payment { int64 id = 1; }\n', encoding="utf-8")
    fake, code, data = run(monkeypatch, capsys, ["brand-new", "--check", str(schema)])
    assert code == 0 and data["result"]["new_subject"] is True
    assert json.loads(fake.requests[0][2])["schemaType"] == "PROTOBUF"


def test_check_bad_schema(monkeypatch, capsys, tmp_path):
    schema = tmp_path / "bad.avsc"
    schema.write_text("{", encoding="utf-8")
    path = "/compatibility/subjects/orders-value/versions/latest?verbose=true"
    error = http_error("u", 422, 42201, "Invalid schema")
    _, code, data = run(monkeypatch, capsys, ["orders-value", "--check", str(schema)],
                        {("POST", path): error})  # fmt: skip
    assert code == 2 and data["error"]["code"] == "BAD_SCHEMA"


@pytest.mark.parametrize(("status", "code_name"), [(401, "LOGIN_FAILED"), (403, "DENIED")])
def test_login_refused(status, code_name, monkeypatch, capsys):
    error = urllib.error.HTTPError("u", status, "no", {}, io.BytesIO(b""))
    _, code, data = run(monkeypatch, capsys, [], {("GET", "/subjects"): error})
    assert code == 3 and data["error"]["code"] == code_name


def test_unreachable(monkeypatch, capsys):
    error = urllib.error.URLError("Connection refused")
    _, code, data = run(monkeypatch, capsys, [], {("GET", "/subjects"): error})
    assert code == 1 and data["error"]["code"] == "UNREACHABLE"


def test_settings_checked(capsys):
    code, data, _ = run_util(sr, [], {}, capsys)
    assert code == 2 and data["error"]["code"] == "MISSING_SETTING"
    code, data, _ = run_util(sr, [], {"SCHEMAREGISTRY_URL": "registry:8081"}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_SETTING"
    code, data, _ = run_util(sr, ["--check", "x.avsc"], {"SCHEMAREGISTRY_URL": "http://r"}, capsys)
    assert code == 2 and data["error"]["code"] == "MISSING_INPUT"


def test_registry_errors(monkeypatch, capsys):
    broken = {("GET", "/subjects/orders-key/versions/latest"): http_error("u", 404, 40402, "gone")}
    _, code, data = run(monkeypatch, capsys, [], broken)
    assert (
        code == 0
        and len(data["result"]["subjects"]) == 2
        and data["warnings"] == ["orders-key: gone"]
    )
    down = {("GET", "/subjects"): http_error("u", 500, 50001, "store error")}
    _, code, data = run(monkeypatch, capsys, [], down)
    assert code == 1 and data["error"]["code"] == "REGISTRY_ERROR"
