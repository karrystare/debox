"""``owa`` transport: a fake Graph server in-process and a fake EWS account. No live mailbox."""

from __future__ import annotations

import json
import threading
import urllib.parse
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest

import debox
from debox.contracts import Status
from debox.handlers import build_dispatcher
from debox.modules.database import AdapterRegistry
from debox.modules.transfer.types import owa
from debox.storage import StorageProvider

MESSAGES = [
    {
        "id": "m1",
        "internetMessageId": "<1@x>",
        "subject": "Daily report",
        "from": {"emailAddress": {"address": "ops@bank.example"}},
        "receivedDateTime": "2026-12-04T08:00:00Z",
        "hasAttachments": True,
    },
    {
        "id": "m2/odd",
        "internetMessageId": "<2@x>",
        "subject": "Lunch",
        "from": {"emailAddress": {"address": "friend@x.example"}},
        "receivedDateTime": "2026-12-03T12:00:00Z",
        "hasAttachments": True,
    },
]
ATTACHMENTS = {
    "m1": [
        {"id": "a1", "name": "report.xlsx", "size": 5},
        {"id": "a2", "name": "logo.png", "size": 3},
    ],
    "m2/odd": [{"id": "a3", "name": "menu.xlsx", "size": 4}],
}
CONTENT = {"a1": b"XLSX!", "a2": b"PNG", "a3": b"MENU"}


class FakeGraph(BaseHTTPRequestHandler):
    log: list = []
    refresh = "refresh-1"

    def log_message(self, *args):
        pass

    def reply(self, body, raw=False):
        data = body if raw else json.dumps(body).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        self.log.append(("POST", self.path, {k: v[0] for k, v in form.items()}))
        grant = form["grant_type"][0]
        if grant == "refresh_token" and form["refresh_token"][0] != FakeGraph.refresh:
            self.send_response(400)
            self.end_headers()
            self.wfile.write(b'{"error": "invalid_grant"}')
            return
        FakeGraph.refresh = "refresh-2"
        self.reply({"access_token": "tok", "refresh_token": "refresh-2"})

    def do_GET(self):
        self.log.append(("GET", self.path, self.headers.get("Authorization")))
        path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)
        if path.endswith("/messages") and "page2" not in self.path:
            self.reply(
                {
                    "value": MESSAGES[:1],
                    "@odata.nextLink": f"http://{self.headers['Host']}"
                    "/v1.0/users/me/mailFolders/inbox/messages?page2=1",
                }
            )
        elif path.endswith("/messages"):
            self.reply({"value": MESSAGES[1:]})
        elif path.endswith("/attachments"):
            message = path.split("/messages/")[1].rsplit("/attachments", 1)[0]
            self.reply({"value": ATTACHMENTS[message]})
        elif path.endswith("/$value"):
            self.reply(CONTENT[path.split("/attachments/")[1].split("/")[0]], raw=True)
        elif "$select=body" in urllib.parse.unquote(self.path):
            self.reply({"body": {"content": "<p>hi</p>"}})
        else:
            self.send_response(404)
            self.end_headers()


@pytest.fixture
def graph():
    FakeGraph.log, FakeGraph.refresh = [], "refresh-1"
    server = HTTPServer(("127.0.0.1", 0), FakeGraph)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"
    yield {"authority": url, "graph_url": url + "/v1.0"}
    server.shutdown()


def run(tmp_path, operation, **params):
    with build_dispatcher(
        {"home": str(tmp_path / "home")},
        adapters=AdapterRegistry([]),
        storage=StorageProvider(tmp_path / "home"),
    ) as d:
        return d.dispatch(operation, params)


def graph_params(graph, **extra):
    return {
        "platform": "owa",
        "mailbox": "me@bank.example",
        "tenant_id": "t",
        "client_id": "c",
        "auth": "oauth_client",
        "password_env": "OWA_TEST_SECRET",
        **graph,
        **extra,
    }


def test_graph_fetch_attachments_and_message_json(graph, tmp_path, monkeypatch):
    monkeypatch.setenv("OWA_TEST_SECRET", "client-secret-value")
    out = run(
        tmp_path,
        "transfer.fetch",
        **graph_params(graph, pattern="*.xlsx", subject="report", with_body="true"),
        scope="mail/bank",
    )
    assert out.result.status is Status.SUCCESS, out.result.errors
    names = sorted(f["path"] for f in out.report["fetched"])
    folder = names[0].rsplit("/", 1)[0]
    assert folder.startswith("2026-12-04/")
    assert names == [f"{folder}/body.html", f"{folder}/message.json", f"{folder}/report.xlsx"]
    root = tmp_path / "home/files/mail/bank"
    assert (root / folder / "report.xlsx").read_bytes() == b"XLSX!"
    meta = json.loads((root / folder / "message.json").read_text())
    assert (meta["subject"], meta["from"], meta["attachments"]) == (
        "Daily report",
        "ops@bank.example",
        ["report.xlsx"],
    )
    methods = {entry[0] for entry in FakeGraph.log}
    assert methods == {"GET", "POST"}  # nothing is ever changed on the server
    assert all(e[1].endswith("/token") for e in FakeGraph.log if e[0] == "POST")
    assert "client-secret-value" not in out.result.to_json()
    assert "client-secret-value" not in json.dumps(dict(out.report), default=str)


def test_graph_filters_paging_and_odd_ids(graph, tmp_path, monkeypatch):
    monkeypatch.setenv("OWA_TEST_SECRET", "s")
    out = run(tmp_path, "transfer.list", **graph_params(graph, since="2026-12-01"))
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert len([e for e in out.report["entries"] if e["name"].endswith("message.json")]) == 2
    first = next(e for e in FakeGraph.log if e[0] == "GET")
    query = urllib.parse.unquote_plus(first[1])
    assert "receivedDateTime ge 2026-12-01T00:00:00Z" in query and "hasAttachments eq true" in query
    out = run(tmp_path, "transfer.list", **graph_params(graph, **{"from": "FRIEND@x.example"}))
    assert [e["name"].rsplit("/", 1)[1] for e in out.report["entries"]] == [
        "menu.xlsx",
        "message.json",
    ]


def test_device_refresh_token_rotates_into_the_keyring(graph, tmp_path, monkeypatch):
    saved = []
    settings = owa.OwaTransport().resolve_settings(
        {"mailbox": "me", "tenant_id": "t", "client_id": "c", "auth": "oauth_device", **graph},
        secret="refresh-1",
    )
    settings.save_secret = saved.append
    owa.GraphMailbox(settings)
    assert saved == ["refresh-2"]
    settings.secret = "stale"
    with pytest.raises(Exception) as caught:
        owa.GraphMailbox(settings)
    assert caught.value.code == "SIGN_IN_EXPIRED"
    settings.secret, settings.prompt = None, False
    with pytest.raises(Exception) as caught:
        owa.GraphMailbox(settings)
    assert caught.value.code == "SIGN_IN_REQUIRED"


class FakeQuery(list):
    def filter(self, **kw):
        self.filters = {**getattr(self, "filters", {}), **kw}
        return self

    def order_by(self, *a):
        return self


def test_ews_backend_with_a_fake_account(tmp_path, monkeypatch):
    attachment = SimpleNamespace(
        attachment_id=SimpleNamespace(id="x1"), name="data.csv", size=3, content=b"a,b"
    )
    item = SimpleNamespace(
        id="E1",
        message_id="<e@x>",
        subject="Feed",
        sender=SimpleNamespace(email_address="feed@x"),
        body="hi",
        datetime_received=datetime(2026, 12, 1, 9, tzinfo=UTC),
        attachments=[attachment],
        is_read=False,
    )
    query = FakeQuery([item])
    account = SimpleNamespace(inbox=SimpleNamespace(all=lambda: query))
    monkeypatch.setattr(owa, "ews_account", lambda settings: account)
    out = run(
        tmp_path,
        "transfer.fetch",
        platform="owa",
        backend="ews",
        mailbox="m@x",
        server="mail.x",
        user="DOMAIN\\u",
        auth="ntlm",
        since="2026-11-30",
        scope="mail/e",
    )
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert sorted(f["path"].rsplit("/", 1)[1] for f in out.report["fetched"]) == [
        "data.csv",
        "message.json",
    ]
    assert query.filters["has_attachments"] is True
    assert item.is_read is False


def test_bad_settings(tmp_path):
    out = debox.run(
        "transfer.list",
        {"platform": "owa", "backend": "ews", "mailbox": "m", "auth": "oauth_client"},
        settings={"home": str(tmp_path / "h")},
    )
    assert out.result.errors[0].code == "INVALID_SETTINGS"
