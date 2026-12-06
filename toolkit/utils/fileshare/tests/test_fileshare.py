from __future__ import annotations

import base64
import json
import socket
import threading
import time
import urllib.error
import urllib.request

import pytest

from tool_harness import load_util

fs = load_util("fileshare")
PASSWORD = "pw-" + "share7"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(fs, "DEFAULT_ENV", tmp_path / "none")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(name, "127.0.0.1,localhost")


@pytest.fixture
def share(tmp_path):
    root = tmp_path / "share"
    (root / "docs").mkdir(parents=True)
    (root / "hello.txt").write_text("hi there", encoding="utf-8")
    (root / "docs" / "a b.html").write_text("<script>x</script>", encoding="utf-8")
    (root / ".env").write_text("SECRET=1", encoding="utf-8")
    (tmp_path / "outside.txt").write_text("nope", encoding="utf-8")
    return root


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def start(argv, env=None, duration="3"):
    port = free_port()
    box = {}
    argv = ["--json", "--host", "127.0.0.1", "--port", str(port), "--duration", duration, *argv]
    thread = threading.Thread(target=lambda: box.setdefault("code", fs.main(argv, dict(env or {}))),
                              daemon=True)  # fmt: skip
    thread.start()
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 0.1).close()
            break
        except OSError:
            time.sleep(0.05)
    return port, thread, box


def fetch(port, path, password=PASSWORD, data=None, headers=None):
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data,
                                     headers=dict(headers or {}))  # fmt: skip
    if password is not None:
        token = base64.b64encode(f"anyone:{password}".encode()).decode()
        request.add_header("Authorization", f"Basic {token}")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, response.read(), dict(response.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), dict(exc.headers)
    except (urllib.error.URLError, ConnectionError):
        return -1, b"", {}  # the server may close before a refused upload is fully sent


def finish(thread, capsys):
    thread.join(10)
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    return lines[:-1], lines[-1]


def test_password_listing_and_download(share, capsys):
    port, thread, box = start([str(share)], {"FILESHARE_PASSWORD": PASSWORD})
    assert fetch(port, "/", password=None)[0] == 401
    assert fetch(port, "/", password="wrong")[0] == 401
    status, body, _ = fetch(port, "/")
    assert status == 200 and b"hello.txt" in body and b"docs/" in body and b".env" not in body
    status, body, headers = fetch(port, "/docs/a%20b.html")
    assert status == 200 and headers["Content-Security-Policy"] == "sandbox"
    assert fetch(port, "/hello.txt")[1] == b"hi there"
    events, summary = finish(thread, capsys)
    assert box["code"] == 0 and summary["result"]["downloads"] == 2
    assert PASSWORD not in json.dumps(events) + json.dumps(summary)


@pytest.mark.parametrize("path", ["/.env", "/../outside.txt", "/%2e%2e/outside.txt",
                                  "/docs/..%5c..%5coutside.txt", "/missing"])  # fmt: skip
def test_hidden_and_outside_paths_refused(share, path, capsys):
    port, thread, _ = start([str(share)], {"FILESHARE_PASSWORD": PASSWORD}, duration="1")
    assert fetch(port, path)[0] == 404
    finish(thread, capsys)


def test_link_outside_the_share_refused(share, tmp_path, capsys):
    try:
        (share / "link.txt").symlink_to(tmp_path / "outside.txt")
    except OSError:
        pytest.skip("this system does not allow symbolic links")
    port, thread, _ = start([str(share)], {"FILESHARE_PASSWORD": PASSWORD}, duration="1")
    assert fetch(port, "/link.txt")[0] == 404
    assert b"link.txt" not in fetch(port, "/")[1]
    finish(thread, capsys)


def multipart(name, content):
    boundary = "kitboundary"
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\""
            f"\r\nContent-Type: application/octet-stream\r\n\r\n").encode() + content + \
        f"\r\n--{boundary}--\r\n".encode()  # fmt: skip
    return body, {"Content-Type": f"multipart/form-data; boundary={boundary}"}


def test_upload_only_when_enabled(share, capsys):
    body, headers = multipart("new.bin", b"\x00data")
    port, thread, _ = start([str(share)], {"FILESHARE_PASSWORD": PASSWORD}, duration="1")
    assert fetch(port, "/", data=body, headers=headers)[0] == 405
    finish(thread, capsys)
    port, thread, _ = start([str(share), "--upload"], {"FILESHARE_PASSWORD": PASSWORD})
    status, _, _ = fetch(port, "/docs/", data=body, headers=headers)
    assert status == 200  # urllib follows the 303 back to the listing
    assert (share / "docs" / "new.bin").read_bytes() == b"\x00data"
    fetch(port, "/docs/", data=body, headers=headers)
    assert (share / "docs" / "new (1).bin").exists()
    evil, headers = multipart("../../evil.txt", b"x")
    fetch(port, "/", data=evil, headers=headers)
    assert (share / "evil.txt").exists() and not (share.parent / "evil.txt").exists()
    dot, headers = multipart(".bashrc", b"x")
    assert fetch(port, "/", data=dot, headers=headers)[0] == 400
    _, summary = finish(thread, capsys)
    assert summary["result"]["uploads"] == 3


def test_upload_size_limit(share, capsys):
    body, headers = multipart("big.bin", b"x" * (1024 * 1024 + 10))
    port, thread, _ = start(
        [str(share), "--upload"], {"FILESHARE_PASSWORD": PASSWORD, "FILESHARE_MAX_MB": "1"}, "1"
    )
    assert fetch(port, "/", data=body, headers=headers)[0] in (413, -1)
    assert not (share / "big.bin").exists()
    finish(thread, capsys)


def test_fresh_password_is_shown_once_and_works(share, capsys):
    port, thread, _ = start([str(share)], duration="1")
    time.sleep(0.2)
    out = capsys.readouterr().out
    start_event = json.loads(out.splitlines()[0])
    password = start_event["password"]
    assert len(password) >= 12 and start_event["event"] == "start"
    assert fetch(port, "/hello.txt", password=password)[0] == 200
    finish(thread, capsys)


def test_lockout_after_wrong_passwords(share, capsys):
    port, thread, _ = start([str(share)], {"FILESHARE_PASSWORD": PASSWORD}, duration="2")
    for _ in range(fs.MAX_FAILURES):
        fetch(port, "/", password="bad")
    assert fetch(port, "/")[0] == 403
    _, summary = finish(thread, capsys)
    assert summary["result"]["refused_clients"] == ["127.0.0.1"]


def test_folder_must_exist(tmp_path, capsys):
    code = fs.main(["--json", str(tmp_path / "nope")], {})
    assert code == 2 and json.loads(capsys.readouterr().out)["error"]["code"] == "BAD_INPUT"
