from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tool_harness import load_util, run_util

lc = load_util("linkcheck")
FETCHED = []
PAGES = {
    "/": '<a href="/a">a</a> <a href="/missing">m</a> <img src="/logo.png"> '
    '<a href="mailto:x@y.z">mail</a> <a href="#top">top</a> <a href="EXTERNAL/x">ext</a>',
    "/a": '<a href="/b">b</a> <a href="/slow">slow</a> <a href="/private/p">p</a>',
    "/b": '<a href="/deep">deep</a>',
    "/deep": '<a href="/deeper-missing">x</a>',
    "/slow": "slow page",
    "/logo.png": "",
    "/private/p": "secret",
    "/robots.txt": "User-agent: *\nDisallow: /private/\n",
}


class Site(BaseHTTPRequestHandler):
    def answer(self, body=True):
        FETCHED.append((self.command, self.path))
        if self.path == "/slow":
            time.sleep(0.15)
        if self.path == "/nohead" and self.command == "HEAD":
            self.send_response(405)
            self.end_headers()
            return
        page = PAGES.get(self.path, None if self.path != "/nohead" else "ok")
        if page is None:
            self.send_response(404)
            self.end_headers()
            return
        page = page.replace("EXTERNAL", self.server.external)
        self.send_response(200)
        kind = "image/png" if self.path.endswith(".png") else (
            "text/plain" if self.path.endswith(".txt") else "text/html")  # fmt: skip
        self.send_header("Content-Type", kind)
        self.end_headers()
        if body:
            self.wfile.write(page.encode())

    def do_GET(self):  # noqa: N802
        self.answer()

    def do_HEAD(self):  # noqa: N802
        self.answer(body=False)

    def log_message(self, *args):
        pass


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(lc, "DEFAULT_ENV", tmp_path / "none")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(name, "127.0.0.1,localhost")
    FETCHED.clear()


@pytest.fixture
def site():
    other = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    other.external = ""
    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    server.external = f"http://localhost:{other.server_port}"
    other.external = server.external
    for s in (server, other):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    other.shutdown()


def test_broken_links_with_pages_and_robots(site, capsys):
    code, data, _ = run_util(lc, [f"{site}/", "--depth", "2"], {"LINKCHECK_SLOW_MS": "100"},
                             capsys)  # fmt: skip
    assert code == 1 and data["error"]["code"] == "BROKEN_LINKS"
    broken = {b["url"]: b for b in data["result"]["broken"]}
    assert set(broken) == {f"{site}/missing"}
    assert broken[f"{site}/missing"]["on"] == [f"{site}/"]
    assert [s["url"] for s in data["result"]["slow"]] == [f"{site}/slow"]
    assert ("GET", "/private/p") not in FETCHED and ("HEAD", "/private/p") not in FETCHED
    assert any("robots.txt" in w for w in data["warnings"])
    assert ("GET", "/deep") not in FETCHED  # depth 2: /deep is checked, not crawled
    assert ("HEAD", "/deep") in FETCHED


def test_external_links_checked_only_with_flag(site, capsys):
    run_util(lc, [f"{site}/", "--depth", "0"], {}, capsys)
    assert all(path != "/x" for _, path in FETCHED)
    FETCHED.clear()
    code, data, _ = run_util(lc, [f"{site}/", "--depth", "1", "--external"], {}, capsys)
    assert any(
        b["url"].endswith("/x") and "localhost" in b["url"] for b in data["result"]["broken"]
    )


def test_max_pages_stops_the_crawl(site, capsys):
    code, data, _ = run_util(lc, [f"{site}/", "--depth", "5", "--max-pages", "2"], {}, capsys)
    assert data["result"]["pages"] == 2
    assert any("Stopped at 2 pages" in w for w in data["warnings"])


def test_head_refused_falls_back_to_get(site):
    result = lc.fetch(f"{site}/nohead", 5, want_body=False)
    assert result.status == 200


def test_start_failure(site, capsys):
    code, data, _ = run_util(lc, [f"{site}/missing"], {}, capsys)
    assert code == 1 and data["error"]["code"] == "START_FAILED"


@pytest.mark.parametrize("argv", [[], ["ftp://x"], ["not a url"]])
def test_bad_input(argv, capsys):
    code, data, _ = run_util(lc, argv, {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"
