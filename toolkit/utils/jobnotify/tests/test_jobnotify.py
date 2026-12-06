from __future__ import annotations

import io
import json
import sys

import pytest

from tool_harness import load_util, run_util

jn = load_util("jobnotify")
PY = sys.executable
ENV = {"JOBNOTIFY_WEBHOOK_URL": "https://hook.local/x"}


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(jn, "DEFAULT_ENV", tmp_path / "none")


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture
def posts(monkeypatch):
    sent = []

    def fake(request, timeout):
        sent.append(json.loads(request.data))
        return Response(b"ok")

    monkeypatch.setattr(jn, "open_url", fake)
    return sent


def py(code):
    return ["--", PY, "-c", code]


def test_failure_sends_exit_code_and_tail(capsys, posts):
    script = "import sys\nfor i in range(50): print(f'line {i}')\nsys.exit(4)"
    code, data, _ = run_util(jn, ["--name", "load", "--tail", "3", *py(script)], ENV, capsys)
    assert code == 1 and data["error"]["code"] == "COMMAND_FAILED"
    assert data["result"]["exit_code"] == 4
    message = posts[0]
    assert message["level"] == "fail" and message["subject"].startswith(
        "load failed (exit 4) after"
    )
    assert message["text"].splitlines()[-3:] == ["line 47", "line 48", "line 49"]


def test_success_sends_nothing_by_default(capsys, posts):
    code, data, _ = run_util(jn, py("print('fine')"), ENV, capsys)
    assert code == 0 and posts == [] and "sent" not in data["result"]


@pytest.mark.parametrize(
    ("on", "script", "sends"),
    [("always", "pass", True), ("ok", "pass", True), ("ok", "raise SystemExit(2)", False)],
)
def test_on_choices(capsys, posts, on, script, sends):
    run_util(jn, ["--on", on, *py(script)], ENV, capsys)
    assert bool(posts) == sends


def test_timeout_kills_and_reports(capsys, posts):
    code, data, _ = run_util(
        jn, ["--timeout", "0.5s", *py("import time; time.sleep(10)")], ENV, capsys
    )
    assert code == 1 and data["result"]["exit_code"] == -1
    assert "timed out" in posts[0]["subject"]


def test_secrets_from_settings_are_scrubbed_from_the_tail(capsys, posts):
    password = "smtp-" + "pw42"
    env = {**ENV, "JOBNOTIFY_SMTP_PASSWORD": password}
    code, data, out = run_util(
        jn, ["--to", "webhook", *py(f"print('pw={password}'); raise SystemExit(1)")], env, capsys
    )
    assert code == 1 and "pw=***" in posts[0]["text"]
    assert password not in json.dumps(posts) + json.dumps(data) + out


def test_notify_failure_only_warns(capsys, monkeypatch):
    def down(request, timeout):
        raise OSError("refused")

    monkeypatch.setattr(jn, "open_url", down)
    code, data, _ = run_util(jn, ["--on", "always", *py("pass")], ENV, capsys)
    assert code == 0 and "No channel took the message." in data["warnings"]


@pytest.mark.parametrize(
    ("argv", "env", "error"),
    [
        ([], ENV, "NO_COMMAND"),
        (["--", "no-such-command-kit"], ENV, "NO_COMMAND"),
        (py("pass"), {}, "NO_CHANNEL"),
        (["--timeout", "x", *py("pass")], ENV, "BAD_INPUT"),
    ],
)
def test_bad_input(capsys, argv, env, error):
    code, data, _ = run_util(jn, argv, env, capsys)
    assert code == 2 and data["error"]["code"] == error


def test_self_test(capsys):
    code, data, _ = run_util(jn, ["--self-test"], {}, capsys)
    assert code == 0, data
