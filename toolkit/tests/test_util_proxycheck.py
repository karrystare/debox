from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tool_harness import load_util, run_util

pc = load_util("proxycheck")

SECRET = "pr0xy-Pass-9"


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(pc, "DEFAULT_ENV", tmp_path / "none")


def serve(body: str, status: int = 200):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - http.server API
            self.server.seen.append(self.path)
            data = body.encode()
            self.send_response(status)
            if status == 407:
                self.send_header("Proxy-Authenticate", 'Basic realm="corp"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.seen = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def site():
    server = serve("203.0.113.5")
    yield server
    server.shutdown()


@pytest.fixture
def proxy():
    server = serve("198.51.100.7")
    yield server
    server.shutdown()


def url(server, path="/"):
    return f"http://127.0.0.1:{server.server_address[1]}{path}"


@pytest.mark.parametrize(
    ("host", "no_proxy", "entry"),
    [
        ("db.corp.local", ".corp.local", ".corp.local"),
        ("db.corp.local", "*.corp.local", "*.corp.local"),
        ("corp.local", "corp.local", "corp.local"),
        ("10.1.2.3", "10.0.0.0/8", "10.0.0.0/8"),
        ("anything", "*", "*"),
        ("api.example.com", "localhost,.corp.local", None),
        ("example.com", "ample.com", None),
    ],
)
def test_no_proxy_matching_names_the_entry(host, no_proxy, entry):
    assert pc.bypass_entry(host, 443, no_proxy) == entry


def test_proxy_comes_from_the_scheme_variable():
    environ = {"HTTPS_PROXY": "http://p1:3128", "http_proxy": "http://p2:8080"}
    assert pc.env_proxy("https", environ) == "http://p1:3128"
    assert pc.env_proxy("http", environ) == "http://p2:8080"


def test_url_goes_through_the_proxy_and_both_paths_are_tried(site, proxy, capsys):
    environ = {
        "HTTP_PROXY": f"http://user:{SECRET}@127.0.0.1:{proxy.server_address[1]}",
        "PROXYCHECK_ECHO_URL": url(site, "/ip"),
    }
    code, data, err = run_util(pc, [url(site, "/health")], environ, capsys)
    assert code == 0, err
    result = data["result"]
    assert result["route"] == "proxy"
    assert result["paths"]["direct"]["status"] == 200
    assert result["paths"]["proxy"]["status"] == 200
    assert result["egress"] == {"direct": "203.0.113.5", "proxy": "198.51.100.7"}
    assert any(p.endswith("/health") and p.startswith("http://") for p in proxy.seen)
    assert SECRET not in str(data) + err


def test_no_proxy_bypass_is_reported(site, proxy, capsys):
    environ = {
        "HTTP_PROXY": f"http://127.0.0.1:{proxy.server_address[1]}",
        "NO_PROXY": "127.0.0.0/8",
    }
    code, data, _ = run_util(pc, [url(site), "--no-egress"], environ, capsys)
    assert code == 0
    assert data["result"]["route"] == "direct"
    assert data["result"]["bypassed_by"] == "127.0.0.0/8"
    assert "egress" not in data["result"]


def test_proxy_auth_refused_exits_3(site, capsys):
    refusing = serve("", status=407)
    try:
        environ = {"HTTP_PROXY": f"http://127.0.0.1:{refusing.server_address[1]}"}
        code, data, _ = run_util(pc, [url(site), "--no-egress"], environ, capsys)
    finally:
        refusing.shutdown()
    assert code == 3
    assert data["error"]["code"] == "PROXY_REFUSED"


def test_route_failing_exits_1(capsys):
    dead = "http://127.0.0.1:9/"
    code, data, _ = run_util(pc, [dead, "--no-egress"], {}, capsys)
    assert code == 1
    assert data["error"]["code"] == "URL_FAILED"


def test_no_proxy_configured_goes_direct(site, capsys):
    code, data, _ = run_util(pc, [url(site), "--no-egress"], {}, capsys)
    assert code == 0
    assert data["result"]["route"] == "direct"
    assert "proxy" not in data["result"]["paths"]
    assert any("No proxy" in w for w in data["warnings"])


def test_bad_url_exits_2(capsys):
    code, data, _ = run_util(pc, ["ftp://x/"], {}, capsys)
    assert code == 2
    assert data["error"]["code"] == "BAD_URL"
