from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tool_harness import load_util, run_util

gq = load_util("graphqltry")
SEEN = []


def nn(kind, name=None, of=None):
    return {"kind": kind, "name": name, "ofType": of}


SCHEMA = {"__schema": {
    "queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"},
    "subscriptionType": None,
    "types": [
        {"name": "Query", "kind": "OBJECT", "fields": [
            {"name": "order",
             "args": [{"name": "id", "type": nn("NON_NULL", of=nn("SCALAR", "ID"))}],
             "type": nn("OBJECT", "Order")},
            {"name": "orders", "args": [], "type": nn("LIST", of=nn("OBJECT", "Order"))},
        ]},
        {"name": "Mutation", "kind": "OBJECT", "fields": [
            {"name": "cancel", "args": [], "type": nn("SCALAR", "Boolean")}]},
    ],
}}  # fmt: skip


class Api(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        SEEN.append({"payload": payload, "headers": dict(self.headers)})
        if "__schema" in payload["query"]:
            body = {"errors": [{"message": "introspection disabled"}]} if self.path == "/closed" \
                else {"data": SCHEMA}  # fmt: skip
        elif "boom" in payload["query"]:
            body = {
                "data": {"order": None},
                "errors": [{"message": "not found", "path": ["order"]}],
            }
        else:
            body = {"data": {"order": {"id": payload["variables"].get("id")}}}
        raw = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(gq, "DEFAULT_ENV", tmp_path / "none")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(name, "127.0.0.1,localhost")
    SEEN.clear()


@pytest.fixture
def api():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_lists_operations(api, capsys):
    code, data, _ = run_util(gq, [f"{api}/graphql"], {}, capsys)
    assert code == 0, data["error"]
    ops = data["result"]["operations"]
    assert ops["query"] == ["order(id: ID!): Order", "orders(): [Order]"]
    assert ops["mutation"] == ["cancel(): Boolean"]


def test_introspection_refused(api, capsys):
    code, data, _ = run_util(gq, [f"{api}/closed"], {}, capsys)
    assert code == 1 and data["error"]["code"] == "NO_INTROSPECTION"


def test_query_with_typed_variables_and_token(api, tmp_path, capsys):
    secret = "tok-" + "gq1"
    query = tmp_path / "q.graphql"
    query.write_text("query($id: ID!) { order(id: $id) { id } }", encoding="utf-8")
    argv = [api, "--query", f"@{query}", "--var", "id=42"]
    code, data, err = run_util(gq, argv, {"GRAPHQLTRY_TOKEN": secret}, capsys)
    assert code == 0, data["error"]
    assert SEEN[0]["payload"]["variables"] == {"id": 42}
    assert SEEN[0]["headers"]["Authorization"] == f"Bearer {secret}"
    assert data["result"]["data"] == {"order": {"id": 42}}
    assert secret not in str(data) + err


def test_errors_fail_the_check(api, capsys):
    code, data, _ = run_util(gq, [api, "--query", "{ boom }"], {}, capsys)
    assert code == 1 and data["error"]["code"] == "GRAPHQL_ERRORS"
    assert data["result"]["errors"][0]["path"] == ["order"]


@pytest.mark.parametrize("argv", [[], ["ftp://x"], ["http://x", "--query", "{a}", "--var", "x"],
                                  ["http://x", "--query", "{a}", "--vars", "[1]"]])  # fmt: skip
def test_bad_input(argv, capsys):
    code, data, _ = run_util(gq, argv, {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"


def test_network_error(capsys):
    code, data, _ = run_util(gq, ["http://127.0.0.1:1/graphql"], {}, capsys)
    assert code == 1 and data["error"]["code"] == "NETWORK"
