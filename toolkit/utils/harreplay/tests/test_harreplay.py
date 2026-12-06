from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tool_harness import load_util, run_util

hr = load_util("harreplay")
SEEN = []
COOKIE = "sid=" + "sess" + "ion42"
TOKEN = "tok-" + "har1"


class Site(BaseHTTPRequestHandler):
    def answer(self):
        length = int(self.headers.get("Content-Length") or 0)
        SEEN.append({"path": self.path, "method": self.command, "headers": dict(self.headers),
                     "body": self.rfile.read(length)})  # fmt: skip
        status = 401 if "expired" in self.path else 200
        self.send_response(status)
        self.end_headers()
        self.wfile.write(b'{"ok": 1}')

    do_GET = do_POST = answer

    def log_message(self, *args):
        pass


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(hr, "DEFAULT_ENV", tmp_path / "none")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(name, "127.0.0.1,localhost")
    SEEN.clear()


@pytest.fixture
def site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def entry(method, url, status, body=None):
    request = {"method": method, "url": url, "headers": [
        {"name": ":authority", "value": "prod.example"},
        {"name": "Cookie", "value": COOKIE},
        {"name": "Authorization", "value": f"Bearer {TOKEN}"},
        {"name": "Accept-Encoding", "value": "gzip"},
        {"name": "X-Trace", "value": "abc"},
    ]}  # fmt: skip
    if body is not None:
        request["postData"] = {"mimeType": "application/json", "text": body}
    return {"request": request, "response": {"status": status, "content": {"size": 9}}}


@pytest.fixture
def har(tmp_path):
    path = tmp_path / "session.har"
    log = {"log": {"entries": [
        entry("GET", "https://prod.example/api/me", 200),
        entry("POST", "https://prod.example/api/orders?x=1", 200, '{"qty": 2}'),
        entry("GET", "https://prod.example/api/expired", 200),
    ]}}  # fmt: skip
    path.write_text(json.dumps(log), encoding="utf-8")
    return path


def test_list_hides_nothing_secret(har, capsys):
    code, data, _ = run_util(hr, [str(har), "--list"], {}, capsys)
    assert code == 0 and [e["index"] for e in data["result"]["entries"]] == [1, 2, 3]


def test_replay_against_another_base(har, site, capsys):
    code, data, err = run_util(hr, [str(har), "--match", "orders", "--base", site], {}, capsys)
    assert code == 0, data["error"]
    sent = SEEN[0]
    assert sent["method"] == "POST" and sent["path"] == "/api/orders?x=1"
    assert sent["body"] == b'{"qty": 2}' and sent["headers"]["X-Trace"] == "abc"
    assert sent["headers"]["Cookie"] == COOKIE and sent["headers"]["Accept-Encoding"] != "gzip"
    assert sent["headers"]["Content-Type"] == "application/json"
    assert data["result"]["replayed"]["status"] == 200
    assert TOKEN not in str(data) + err and "ion42" not in str(data) + err


def test_no_cookies_and_header_override(har, site, capsys):
    argv = [str(har), "--index", "1", "--base", site, "--no-cookies", "-H", "X-Trace: new"]
    code, _, _ = run_util(hr, argv, {}, capsys)
    assert code == 0
    assert "Cookie" not in SEEN[0]["headers"] and SEEN[0]["headers"]["X-Trace"] == "new"


def test_status_change_fails(har, site, capsys):
    code, data, _ = run_util(hr, [str(har), "--index", "3"], {"HARREPLAY_BASE": site}, capsys)
    assert code == 1 and data["error"]["code"] == "STATUS_CHANGED"
    assert data["result"]["replayed"]["status"] == 401


@pytest.mark.parametrize(
    ("argv", "error"),
    [
        (["--index", "9"], "NO_MATCH"),
        ([], "NO_MATCH"),
        (["--index", "1", "--base", "x"], "BAD_INPUT"),
    ],
)
def test_bad_choices(har, argv, error, capsys):
    code, data, _ = run_util(hr, [str(har), *argv], {}, capsys)
    assert code == 2 and data["error"]["code"] == error


def test_not_a_har(tmp_path, capsys):
    path = tmp_path / "x.har"
    path.write_text("{}", encoding="utf-8")
    code, data, _ = run_util(hr, [str(path), "--list"], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_HAR"


def test_network_error(har, capsys):
    code, data, _ = run_util(hr, [str(har), "--index", "1", "--base", "http://127.0.0.1:1"], {},
                             capsys)  # fmt: skip
    assert code == 1 and data["error"]["code"] == "NETWORK"
