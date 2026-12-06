from __future__ import annotations

import json
import socket
import threading
import time
import urllib.error
import urllib.request

import pytest

from tool_harness import load_util

ma = load_util("mockapi")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(ma, "DEFAULT_ENV", tmp_path / "none")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(name, "127.0.0.1,localhost")


@pytest.fixture
def fixtures(tmp_path):
    root = tmp_path / "fixtures"
    (root / "users").mkdir(parents=True)
    (root / "users.json").write_text('[{"id": 1}]', encoding="utf-8")
    (root / "users" / "_id.json").write_text('{"id": "any"}', encoding="utf-8")
    (root / "users" / "7.json").write_text('{"id": 7}', encoding="utf-8")
    (root / "users.POST.json").write_text(
        '{"$mock": {"status": 202, "headers": {"X-Mock": "yes"}, "body": {"queued": true}}}',
        encoding="utf-8",
    )
    (root / "index.json").write_text('{"root": true}', encoding="utf-8")
    (root / "broken.json").write_text("{nope", encoding="utf-8")
    (tmp_path / "secret.json").write_text('{"leak": true}', encoding="utf-8")
    return root


@pytest.fixture
def server(fixtures, monkeypatch):
    stop = threading.Event()
    monkeypatch.setattr(
        ma, "serve", lambda report, duration, done=None: stop.wait(20) and "stopped"
    )
    started = []

    def launch(*argv):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        box = {}
        thread = threading.Thread(target=lambda: box.setdefault(
            "code", ma.main(["--json", str(fixtures), "--port", str(port), *argv], {})),
            daemon=True)  # fmt: skip
        thread.start()
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 0.1).close()
                break
            except OSError:
                time.sleep(0.05)
        started.append(thread)
        return f"http://127.0.0.1:{port}", box

    yield launch
    stop.set()
    for thread in started:
        thread.join(10)


def call(url, method="GET", data=None):
    request = urllib.request.Request(url, data=data, method=method)
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read() or b"null"), dict(response.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"null"), dict(exc.headers)


def test_routes_exact_wildcard_method_and_index(server):
    base, _ = server()
    assert call(f"{base}/users")[:2] == (200, [{"id": 1}])
    assert call(f"{base}/users/7")[:2] == (200, {"id": 7})
    assert call(f"{base}/users/abc")[:2] == (200, {"id": "any"})
    status, body, headers = call(f"{base}/users", "POST", b"{}")
    assert (status, body, headers["X-Mock"]) == (202, {"queued": True}, "yes")
    assert call(f"{base}/")[:2] == (200, {"root": True})


def test_unknown_route_lists_routes_and_traversal_is_refused(server):
    base, _ = server()
    status, body, _ = call(f"{base}/nothing")
    assert status == 404 and "GET /users" in body["routes"]
    assert call(f"{base}/%2e%2e/secret")[0] == 404
    assert call(f"{base}/broken")[0] == 500


def test_error_rate_and_cors(server):
    base, _ = server("--error-rate", "1", "--cors", "--seed", "3")
    status, body, headers = call(f"{base}/users")
    assert status == 500 and headers["Access-Control-Allow-Origin"] == "*"


def test_routes_listing(fixtures):
    found = ma.routes(fixtures)
    assert {"GET /users", "POST /users", "GET /users/_id", "GET /"} <= set(found)


@pytest.mark.parametrize("argv", [[], ["--delay", "x"], ["--error-rate", "2"]])
def test_bad_input(argv, fixtures, capsys):
    folder = [str(fixtures)] if argv else []
    code = ma.main(["--json", *folder, *argv, "--duration", "0.1"], {})
    assert code == 2


def test_delay_range():
    assert ma.parse_delay("0.1-0.5") == (0.1, 0.5) and ma.parse_delay("2") == (2.0, 2.0)


def test_port_in_use(fixtures, capsys):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        port = sock.getsockname()[1]
        code = ma.main(["--json", str(fixtures), "--port", str(port), "--duration", "0.2"], {})
    data = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert code == 1 and data["error"]["code"] == "PORT_IN_USE"
