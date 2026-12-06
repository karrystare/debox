from __future__ import annotations

import io
import json
import urllib.error

import pytest

from tool_harness import load_util, run_util

nt = load_util("notify")
SLACK = "https://hooks.slack.com/services/T0/B0/" + "s3cr" + "etXYZ"
TOKEN = "12345:" + "AAbot" + "token"
PASSWORD = "mail-" + "pw1"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(nt, "DEFAULT_ENV", tmp_path / "none")


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture
def posts(monkeypatch):
    sent = []

    def fake(request, timeout):
        sent.append((request.full_url, json.loads(request.data)))
        if "fail" in request.full_url:
            raise urllib.error.HTTPError(request.full_url, 404, "gone", {}, io.BytesIO(b""))
        if "down" in request.full_url:
            raise urllib.error.URLError("Name or service not known")
        return Response(b"ok")

    monkeypatch.setattr(nt, "open_url", fake)
    return sent


class FakeSMTP:
    def __init__(self, log):
        self.log = log

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def login(self, user, password):
        self.log.append(("login", user, password))

    def send_message(self, mail):
        self.log.append(("send", mail["Subject"], mail["To"], mail["From"], mail.get_content()))


@pytest.fixture
def smtp(monkeypatch):
    log = []

    def connect(host, port, mode, timeout):
        log.append(("connect", host, port, mode))
        return FakeSMTP(log)

    monkeypatch.setattr(nt, "smtp_connect", connect)
    return log


def test_every_channel_set_up_gets_it(capsys, posts, smtp):
    env = {"NOTIFY_SLACK_WEBHOOK": SLACK, "NOTIFY_TELEGRAM_TOKEN": TOKEN,
           "NOTIFY_TELEGRAM_CHAT": "-100", "NOTIFY_SMTP_HOST": "mail.local",
           "NOTIFY_SMTP_USER": "kit", "NOTIFY_SMTP_PASSWORD": PASSWORD,
           "NOTIFY_MAIL_TO": "a@x.test, b@x.test"}  # fmt: skip
    code, data, out = run_util(
        nt, ["Load done", "--text", "42 tables", "--level", "ok"], env, capsys
    )
    assert code == 0, data
    assert [r["channel"] for r in data["result"]["sent"]] == ["slack", "telegram", "email"]
    assert posts[0] == (SLACK, {"text": "[OK] Load done\n42 tables"})
    assert posts[1][0] == f"https://api.telegram.org/bot{TOKEN}/sendMessage"
    assert posts[1][1] == {"chat_id": "-100", "text": "[OK] Load done\n42 tables"}
    assert smtp[0] == ("connect", "mail.local", 587, "starttls")
    assert smtp[1] == ("login", "kit", PASSWORD)
    assert smtp[2] == ("send", "[OK] Load done", "a@x.test, b@x.test", "kit", "42 tables\n")
    for secret in (SLACK, TOKEN, PASSWORD, "s3cretXYZ"):
        assert secret not in json.dumps(data) + out


def test_teams_card_and_webhook(capsys, posts):
    env = {
        "NOTIFY_TEAMS_WEBHOOK": "https://prod.logic.azure.com/wf",
        "NOTIFY_WEBHOOK_URL": "https://hook.local/x",
    }
    code, data, _ = run_util(
        nt, ["Disk full", "--level", "fail", "--to", "teams,webhook"], env, capsys
    )
    assert code == 0, data
    card = posts[0][1]["attachments"][0]["content"]
    assert card["type"] == "AdaptiveCard" and card["body"][0]["text"] == "[FAILED] Disk full"
    assert posts[1][1] == {"subject": "Disk full", "level": "fail", "text": ""}


def test_one_failure_does_not_stop_the_others(capsys, posts):
    env = {
        "NOTIFY_SLACK_WEBHOOK": "https://hooks.slack.com/fail",
        "NOTIFY_WEBHOOK_URL": "https://ok",
    }
    code, data, _ = run_util(nt, ["x"], env, capsys)
    assert code == 0 and data["result"]["sent"][0]["result"] == "HTTP 404"
    assert "slack: not sent (HTTP 404)" in data["warnings"]


def test_all_failed_exit_1_without_the_url(capsys, posts):
    env = {"NOTIFY_SLACK_WEBHOOK": SLACK.replace("hooks", "down")}
    code, data, out = run_util(nt, ["x"], env, capsys)
    assert code == 1 and data["error"]["code"] == "NOT_SENT"
    assert "s3cretXYZ" not in json.dumps(data) + out
    assert "URLError" in data["result"]["sent"][0]["result"]


def test_stdin_is_appended(capsys, posts, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO("line 1\nline 2\n"))
    env = {"NOTIFY_WEBHOOK_URL": "https://ok"}
    code, data, _ = run_util(nt, ["Tail", "--text", "head", "--stdin"], env, capsys)
    assert code == 0 and posts[0][1]["text"] == "head\nline 1\nline 2"


def test_smtp_ssl_port_and_no_login(capsys, smtp):
    env = {"NOTIFY_SMTP_HOST": "m", "NOTIFY_SMTP_TLS": "ssl", "NOTIFY_MAIL_TO": "a@x.test",
           "NOTIFY_MAIL_FROM": "kit@x.test"}  # fmt: skip
    code, _, _ = run_util(nt, ["x"], env, capsys)
    assert code == 0 and smtp[0] == ("connect", "m", 465, "ssl") and smtp[1][0] == "send"


def test_check_lists_channels(capsys):
    env = {"NOTIFY_WEBHOOK_URL": "https://ok", "NOTIFY_TELEGRAM_TOKEN": TOKEN}
    code, data, _ = run_util(nt, ["--check"], env, capsys)
    assert code == 0 and data["result"]["channels"] == ["webhook"]


@pytest.mark.parametrize(
    ("argv", "env", "code"),
    [
        (["x"], {}, "NO_CHANNEL"),
        (["x", "--to", "pager"], {"NOTIFY_WEBHOOK_URL": "https://ok"}, "BAD_CHANNEL"),
        (["x", "--to", "email"], {"NOTIFY_WEBHOOK_URL": "https://ok"}, "MISSING_SETTING"),
        ([], {"NOTIFY_WEBHOOK_URL": "https://ok"}, "BAD_INPUT"),
        (
            ["x"],
            {"NOTIFY_SMTP_HOST": "m", "NOTIFY_MAIL_TO": "a", "NOTIFY_SMTP_TLS": "maybe"},
            "BAD_SETTING",
        ),
    ],
)
def test_bad_input(capsys, argv, env, code):
    got, data, _ = run_util(nt, argv, env, capsys)
    assert got == 2 and data["error"]["code"] == code


def test_self_test(capsys):
    code, data, _ = run_util(nt, ["--self-test"], {}, capsys)
    assert code == 0, data
