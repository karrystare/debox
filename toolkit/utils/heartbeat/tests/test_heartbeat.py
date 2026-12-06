from __future__ import annotations

import io
import json
import sqlite3
import urllib.error

import pytest

from tool_harness import load_util, run_util

hb = load_util("heartbeat")
PING = "https://hc-ping.com/" + "0f9e" + "-secret-uuid"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(hb, "DEFAULT_ENV", tmp_path / "none")


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_file_and_sqlite_once(capsys, tmp_path):
    file, db = tmp_path / "run" / "etl.alive", tmp_path / "ops.db"
    argv = ["--once", "--file", str(file), "--sqlite", str(db), "--name", "loader"]
    code, data, _ = run_util(hb, argv, {}, capsys)
    assert code == 0, data
    beat = json.loads(file.read_text())
    assert beat["name"] == "loader" and beat["beat"] == 1
    run_util(hb, argv, {}, capsys)
    rows = sqlite3.connect(db).execute("SELECT name, beats FROM heartbeat").fetchall()
    assert rows == [("loader", 2)]
    assert not list(file.parent.glob(".*.tmp"))


def test_url_ping_post_and_secret(capsys, monkeypatch):
    sent = []

    def fake(request, timeout):
        sent.append((request.get_method(), request.full_url, request.data))
        return Response(b"OK")

    monkeypatch.setattr(hb, "open_url", fake)
    env = {"HEARTBEAT_URL": PING, "HEARTBEAT_METHOD": "post", "HEARTBEAT_NAME": "etl"}
    code, data, out = run_util(hb, ["--once"], env, capsys)
    assert code == 0, data
    method, url, body = sent[0]
    assert (method, url, json.loads(body)["name"]) == ("POST", PING, "etl")
    assert "secret-uuid" not in json.dumps(data) + out


def test_beats_until_duration(capsys, tmp_path, monkeypatch):
    waits = []

    class Event:
        def wait(self, seconds):
            waits.append(seconds)
            return False

    monkeypatch.setattr(hb.threading, "Event", Event)
    clock = iter(range(0, 1000, 30))
    monkeypatch.setattr(hb.time, "monotonic", lambda: next(clock))
    code, data, _ = run_util(
        hb, ["--file", str(tmp_path / "a"), "--every", "30s", "--duration", "100"], {}, capsys
    )
    assert code == 0 and data["result"]["beats"] >= 2 and set(waits) == {30.0}


def test_failed_beats_are_reported_and_exit_1(capsys, monkeypatch):
    def down(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 404, "x", {}, io.BytesIO(b""))

    monkeypatch.setattr(hb, "open_url", down)
    code, data, out = run_util(hb, ["--once"], {"HEARTBEAT_URL": PING}, capsys)
    assert code == 1 and data["error"]["code"] == "BEATS_FAILED"
    assert "secret-uuid" not in json.dumps(data) + out


def test_one_good_target_is_enough(capsys, tmp_path, monkeypatch):
    monkeypatch.setattr(hb, "open_url", lambda r, t: (_ for _ in ()).throw(OSError("refused")))
    code, data, _ = run_util(
        hb, ["--once", "--file", str(tmp_path / "a")], {"HEARTBEAT_URL": PING}, capsys
    )
    assert code == 0 and data["result"]["good_beats"] == 1


@pytest.mark.parametrize(("argv", "env", "error"), [
    (["--once"], {}, "NO_TARGET"), (["--once", "--url", "ftp://x"], {}, "BAD_INPUT"),
    (["--once", "--file", "a", "--every", "0.5s"], {}, "BAD_INPUT"),
    (["--once", "--sqlite", "a.db"], {"HEARTBEAT_TABLE": "x; drop"}, "BAD_SETTING"),
    (["--once", "--file", "a"], {"HEARTBEAT_METHOD": "PUT"}, "BAD_SETTING")])  # fmt: skip
def test_bad_input(capsys, argv, env, error):
    code, data, _ = run_util(hb, argv, env, capsys)
    assert code == 2 and data["error"]["code"] == error


def test_self_test(capsys):
    code, data, _ = run_util(hb, ["--self-test"], {}, capsys)
    assert code == 0, data
