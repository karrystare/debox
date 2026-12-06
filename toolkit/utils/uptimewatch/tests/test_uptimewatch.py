from __future__ import annotations

import io
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tool_harness import load_util, run_util

uw = load_util("uptimewatch")
HOOK = "https://hook.local/" + "tok" + "en9"
ENV = {"UPTIMEWATCH_WEBHOOK_URL": HOOK, "UPTIMEWATCH_TIMEOUT": "2"}


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(uw, "DEFAULT_ENV", tmp_path / "none")


class Site(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server API
        status = {"/": 200, "/moved": 301, "/broken": 500}.get(self.path.split("?")[0], 404)
        self.send_response(status)
        self.end_headers()
        self.wfile.write(b"all ok here")

    def log_message(self, *args):
        pass


@pytest.fixture
def site(monkeypatch):
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(name, "127.0.0.1,localhost")
    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


@pytest.fixture
def alerts(monkeypatch):
    """Real HTTP for the watched site, a fake for the webhook."""
    sent = []
    real = uw.open_url

    def fake(request, timeout):
        if request.full_url == HOOK:
            sent.append(json.loads(request.data))
            return io.BytesIO(b"ok")
        return real(request, timeout)

    monkeypatch.setattr(uw, "open_url", fake)
    return sent


def closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_once_all_up(capsys, site, alerts):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        targets = [site + "/", f"{site}/~all ok", f"{site}/moved=301", f"127.0.0.1:{port}"]
        code, data, _ = run_util(uw, [*targets, "--once"], ENV, capsys)
    assert code == 0, data
    assert data["result"]["down"] == [] and alerts == []


def test_once_down_alerts_and_exits_1(capsys, site, alerts):
    targets = [f"{site}/broken", f"{site}/~missing words", f"127.0.0.1:{closed_port()}"]
    code, data, out = run_util(uw, [*targets, "--once"], ENV, capsys)
    assert code == 1 and data["error"]["code"] == "DOWN"
    assert len(data["result"]["down"]) == 3 and len(alerts) == 3
    assert alerts[0]["level"] == "fail" and alerts[0]["text"] == "HTTP 500"
    assert "missing words" in alerts[1]["text"]
    assert "en9" not in json.dumps(data) + out


def test_alert_after_fails_in_a_row_then_recovery(capsys, site, alerts, monkeypatch):
    target = uw.parse_target(f"{site}/x")
    report = uw.Report(json_mode=True)
    results = iter(["HTTP 500", "HTTP 500", "HTTP 500", "", ""])
    monkeypatch.setattr(uw, "check", lambda t, timeout: next(results))
    messages = [uw.sweep([target], 2, 1, now, report) for now in (0, 60, 120, 180, 240)]
    assert [len(m) for m in messages] == [0, 1, 0, 1, 0]
    assert messages[1][0].subject.endswith("is DOWN")
    assert messages[3][0].subject.endswith("is back up") and "2m00s" in messages[3][0].text


@pytest.mark.parametrize(("text", "expected"), [
    ("https://a.example/h~ok", ("https://a.example/h", 0, "ok")),
    ("https://a.example=301", ("https://a.example", 301, "")),
    ("db01:5432", ("", 0, ""))])  # fmt: skip
def test_parse_target(text, expected):
    target = uw.parse_target(text)
    assert (target.url, target.status, target.needle) == expected


@pytest.mark.parametrize(("argv", "env", "error"), [
    (["--once"], ENV, "NO_TARGET"), (["db01", "--once"], ENV, "BAD_TARGET"),
    (["db:99999", "--once"], ENV, "BAD_TARGET"), (["db:1", "--once"], {}, "NO_CHANNEL"),
    (["db:1", "--every", "0"], ENV, "BAD_INPUT")])  # fmt: skip
def test_bad_input(capsys, argv, env, error):
    code, data, _ = run_util(uw, argv, env, capsys)
    assert code == 2 and data["error"]["code"] == error


def test_targets_from_settings(capsys, site, alerts):
    code, data, _ = run_util(
        uw, ["--once"], {**ENV, "UPTIMEWATCH_TARGETS": f"{site}/, {site}/moved"}, capsys
    )
    assert code == 0 and len(data["result"]["targets"]) == 2


def test_self_test(capsys):
    code, data, _ = run_util(uw, ["--self-test"], {}, capsys)
    assert code == 0, data
