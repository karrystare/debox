from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tool_harness import load_util, run_util

hb = load_util("httpbench")
SEEN = []


class Site(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server API
        SEEN.append(dict(self.headers))
        status = 500 if self.path.startswith("/broken") else 200
        self.send_response(status)
        self.end_headers()
        self.wfile.write(b"ok")

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        SEEN.append({"body": self.rfile.read(length)})
        self.send_response(201)
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(hb, "DEFAULT_ENV", tmp_path / "none")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(name, "127.0.0.1,localhost")
    SEEN.clear()


@pytest.fixture
def site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_percentiles_and_statuses(site, capsys):
    secret = "tok-" + "bench1"
    code, data, err = run_util(hb, [f"{site}/health", "-n", "30", "-c", "5"],
                               {"HTTPBENCH_TOKEN": secret}, capsys)  # fmt: skip
    assert code == 0, data["error"]
    result = data["result"]
    assert result["requests"] == 30 and result["statuses"] == {"200": 30}
    assert 0 < result["p50_ms"] <= result["p95_ms"] <= result["p99_ms"] <= result["max_ms"]
    assert SEEN[0]["Authorization"] == f"Bearer {secret}"
    assert secret not in str(data) + err


def test_errors_fail_unless_allowed(site, capsys):
    code, data, _ = run_util(hb, [f"{site}/broken", "-n", "4"], {}, capsys)
    assert code == 1 and data["error"]["code"] == "TOO_MANY_ERRORS"
    assert data["result"]["statuses"] == {"500": 4}
    code, data, _ = run_util(hb, [f"{site}/broken", "-n", "4", "--max-errors", "1"], {}, capsys)
    assert code == 0


def test_p95_limit(site, capsys, monkeypatch):
    monkeypatch.setattr(hb, "percentile", lambda values, share: 999.0)
    code, data, _ = run_util(hb, [site, "-n", "2", "--max-p95-ms", "100"], {}, capsys)
    assert code == 1 and data["error"]["code"] == "TOO_SLOW"


def test_post_body_from_file(site, tmp_path, capsys):
    body = tmp_path / "body.json"
    body.write_text('{"a": 1}', encoding="utf-8")
    code, data, _ = run_util(hb, [site, "-n", "2", "-X", "POST", "-d", f"@{body}"], {}, capsys)
    assert code == 0 and data["result"]["statuses"] == {"201": 2}
    assert SEEN[0]["body"] == b'{"a": 1}'


def test_connection_errors_are_counted(capsys):
    code, data, _ = run_util(hb, ["http://127.0.0.1:1/", "-n", "2", "--max-errors", "1"], {},
                             capsys)  # fmt: skip
    assert code == 0 and list(data["result"]["statuses"])[0].startswith("error:")


@pytest.mark.parametrize("argv", [[], ["ftp://x"], ["http://x", "-n", "0"],
                                  ["http://x", "-H", "nocolon"]])  # fmt: skip
def test_bad_input(argv, capsys):
    code, data, _ = run_util(hb, argv, {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"


def test_percentile_math():
    values = [float(v) for v in range(1, 101)]
    assert hb.percentile(values, 0.5) == 50 and hb.percentile(values, 0.95) == 95
    assert hb.percentile(values, 0.99) == 99 and hb.percentile([], 0.5) == 0
