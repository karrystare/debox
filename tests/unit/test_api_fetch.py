"""``api.fetch`` against an in-process HTTP server: pagination styles, retries, auth, binds."""

from __future__ import annotations

import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

import debox
from debox.contracts import Status
from debox.modules.transfer.types import http as http_module

ITEMS = [{"id": i, "amount": f"{i}.10"} for i in range(1, 6)]
TOKEN = "s3cret-token-value"


class Api(BaseHTTPRequestHandler):
    seen: list = []
    flaky: dict = {}

    def log_message(self, *args):
        pass

    def send(self, status, body, headers=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_GET(self):
        parts = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(parts.query))
        Api.seen.append((parts.path, q, self.headers.get("Authorization")))
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            return self.send(401, {"error": "no"})
        key = parts.path
        if key in Api.flaky and Api.flaky[key]:
            status, headers = Api.flaky[key].pop(0)
            return self.send(status, {}, headers)
        if parts.path == "/cursor":
            start = int(q.get("cursor", 0))
            nxt = start + 2 if start + 2 < len(ITEMS) else None
            return self.send(200, {"data": ITEMS[start : start + 2], "meta": {"next": nxt}})
        if parts.path == "/offset":
            o, n = int(q["offset"]), int(q["limit"])
            return self.send(200, {"data": ITEMS[o : o + n]})
        if parts.path == "/page":
            p = int(q["page"])
            return self.send(200, {"data": ITEMS[(p - 1) * 2 : p * 2]})
        if parts.path == "/link":
            p = int(q.get("p", 1))
            link = {"Link": f'</link?p={p + 1}>; rel="next"'} if p < 3 else {}
            return self.send(200, {"data": ITEMS[p - 1 : p]}, link)
        if parts.path == "/offsite":
            return self.send(200, {"data": []}, {"Link": '<http://evil.example/x>; rel="next"'})
        return self.send(200, {"path": parts.path, "query": q})


@pytest.fixture
def api(tmp_path, monkeypatch):
    Api.seen, Api.flaky = [], {}
    waits = []
    monkeypatch.setattr(http_module, "_sleep", waits.append)
    monkeypatch.setenv("API_TEST_TOKEN", TOKEN)
    server = HTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    home = tmp_path / "home"

    def run(operation, **params):
        return debox.run(operation, params, settings={"home": str(home)})

    def save(name, doc):
        out = run("query.save", name=name, engine="http", sql=json.dumps(doc))
        assert out.result.status is Status.SUCCESS, out.result.errors

    def fetch(name, **params):
        conn = {
            "base_url": f"http://127.0.0.1:{server.server_port}",
            "auth": "bearer",
            "password_env": "API_TEST_TOKEN",
        }
        return run("api.fetch", name=name, **{**conn, **params})

    run.save, run.fetch, run.home, run.waits = save, fetch, home, waits
    yield run
    server.shutdown()


def pages(run, out):
    root = run.home / "files" / out.report["scope"]
    return [json.loads(p.read_text()) for p in sorted(root.glob("page-*.json"))]


@pytest.mark.parametrize(
    "style,doc",
    [
        (
            "cursor",
            {
                "path": "/cursor",
                "records": "data",
                "pagination": {"style": "cursor", "path": "meta.next", "param": "cursor"},
            },
        ),
        (
            "offset",
            {
                "path": "/offset",
                "records": "data",
                "pagination": {
                    "style": "offset",
                    "param": "offset",
                    "limit_param": "limit",
                    "limit": 2,
                },
            },
        ),
        (
            "page",
            {
                "path": "/page",
                "records": "data",
                "pagination": {"style": "page", "param": "page", "start": 1},
            },
        ),
    ],
)
def test_pagination_styles_collect_every_record(api, style, doc):
    api.save(style, doc)
    out = api.fetch(style)
    assert out.result.status is Status.SUCCESS, out.result.errors
    got = [r["id"] for page in pages(api, out) for r in page["data"]]
    assert got == [1, 2, 3, 4, 5]


def test_link_header_ingest_and_responses_log(api):
    api.save("linked", {"path": "/link", "records": "data", "pagination": {"style": "link_header"}})
    out = api.fetch("linked", ingest=True, dataset="items")
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert out.report["pages"] == 3 and out.report["ingest"]["rows"] == 3
    log = (api.home / "files" / out.report["scope"] / "responses.jsonl").read_text().splitlines()
    first = json.loads(log[0])
    assert first["url"].endswith("/link") and first["status"] == 200 and len(first["sha256"]) == 64
    everything = out.result.to_json() + json.dumps(dict(out.report), default=str) + "".join(log)
    assert TOKEN not in everything
    assert all(auth == f"Bearer {TOKEN}" for _, _, auth in Api.seen)
    assert not [p for p in api.home.rglob("*") if p.is_file() and TOKEN.encode() in p.read_bytes()]


def test_retries_429_with_retry_after_and_500(api):
    api.save("echo", {"path": "/echo"})
    Api.flaky["/echo"] = [(429, {"Retry-After": "3"}), (500, {}), (503, {})]
    out = api.fetch("echo")
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert api.waits[:3] == [3.0, 2.0, 4.0]
    Api.flaky["/echo"] = [(500, {})] * 5
    out = api.fetch("echo")
    assert out.result.errors[0].code == "HTTP_ERROR"


def test_binds_stay_literal_values(api):
    api.save("lookup", {"path": "/acct/{{acct}}/items", "query": {"q": "{{q}}", "fixed": "1"}})
    evil = "a&admin=1#x"
    out = api.fetch("lookup", binds={"acct": "../admin?x=1", "q": evil})
    assert out.result.status is Status.SUCCESS, out.result.errors
    echoed = pages(api, out)[0]
    assert echoed["path"] == "/acct/..%2Fadmin%3Fx%3D1/items"
    assert echoed["query"] == {"q": evil, "fixed": "1"}
    assert api.fetch("lookup", binds={"acct": "1"}).result.errors[0].code == "BIND_MISMATCH"


def test_limits_off_site_links_tls_and_bad_templates(api):
    api.save("linked", {"path": "/link", "pagination": {"style": "link_header"}})
    out = api.fetch("linked", max_pages=2)
    assert (out.result.status, out.report["truncated"]) == (Status.PARTIAL, True)
    api.save("offsite", {"path": "/offsite", "pagination": {"style": "link_header"}})
    assert api.fetch("offsite").result.errors[0].code == "OFF_SITE_URL"
    out = api.fetch("linked", verify_tls=False)
    assert out.result.errors[0].code == "INSECURE_TLS_REFUSED"
    bad = api("query.save", name="bad", engine="http", sql='{"path": "no-slash"}')
    assert bad.result.errors[0].code == "INVALID_TEMPLATE"
    out = api.fetch("linked", headers='{"Authorization": "Bearer x"}')
    assert out.result.errors[0].code == "INVALID_SETTINGS"
    assert Path(api.home).exists()
