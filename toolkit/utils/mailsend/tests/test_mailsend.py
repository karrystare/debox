from __future__ import annotations

import io
import json
import smtplib
import ssl
import urllib.error

import pytest

from tool_harness import load_util, run_util

ms = load_util("mailsend")
PASSWORD = "pw-" + "mail1"
SECRET = "cs-" + "graph1"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(ms, "DEFAULT_ENV", tmp_path / "none")


class FakeSMTP:
    sent: list = []
    fail: Exception | None = None
    refused: dict = {}

    def __init__(self, host, port, timeout=None, context=None):
        self.calls = [("connect", host, port, context is not None)]
        FakeSMTP.last = self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def ehlo(self):
        self.calls.append(("ehlo",))

    def starttls(self, context=None):
        self.calls.append(("starttls",))

    def login(self, user, password):
        self.calls.append(("login", user))
        if password != PASSWORD:
            raise smtplib.SMTPAuthenticationError(535, b"5.7.8 bad credentials")

    def send_message(self, message, from_addr=None, to_addrs=None):
        if FakeSMTP.fail:
            raise FakeSMTP.fail
        FakeSMTP.sent.append((message, from_addr, to_addrs))
        return FakeSMTP.refused


@pytest.fixture
def smtp(monkeypatch):
    FakeSMTP.sent, FakeSMTP.fail, FakeSMTP.refused = [], None, {}
    monkeypatch.setattr(ms.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(ms.smtplib, "SMTP_SSL", FakeSMTP)
    return FakeSMTP


ENV = {"MAILSEND_HOST": "mail.example.com", "MAILSEND_USER": "bot@example.com",
       "MAILSEND_PASSWORD": PASSWORD, "MAILSEND_TO": "ops@example.com"}  # fmt: skip


def go(args, capsys, env=None):
    return run_util(ms, args, ENV | (env or {}), capsys)


def test_smtp_send_with_attachment(smtp, tmp_path, capsys):
    report = tmp_path / "report.pdf"
    report.write_bytes(b"%PDF-1.4 test")
    code, data, raw = go(["--to", "a@example.com,b@example.com", "--cc", "c@example.com",
                          "--attach", str(report), "--subject", "Hi"], capsys)  # fmt: skip
    assert code == 0 and data["result"]["sent"] and data["result"]["tls"] == "starttls"
    message, sender, to = smtp.sent[0]
    assert sender == "bot@example.com" and to == ["a@example.com", "b@example.com", "c@example.com"]
    assert message["Subject"] == "Hi"
    parts = [p for p in message.iter_attachments()]
    assert (
        parts[0].get_filename() == "report.pdf" and parts[0].get_content_type() == "application/pdf"
    )
    assert [c[0] for c in smtp.last.calls] == ["connect", "ehlo", "starttls", "ehlo", "login"]
    assert smtp.last.calls[0][2] == 587 and PASSWORD not in raw + json.dumps(data)


def test_ssl_port_and_no_login(smtp, capsys):
    code, data, _ = go([], capsys, {"MAILSEND_TLS": "ssl", "MAILSEND_USER": "",
                                    "MAILSEND_FROM": "app@example.com"})  # fmt: skip
    assert code == 0 and smtp.last.calls[0][2] == 465
    assert "login" not in [c[0] for c in smtp.last.calls]


def test_plain_login_refused(smtp, capsys):
    code, data, _ = go([], capsys, {"MAILSEND_TLS": "none"})
    assert code == 3 and data["error"]["code"] == "PLAIN_LOGIN" and not smtp.sent


def test_login_failed(smtp, capsys):
    code, data, raw = go([], capsys, {"MAILSEND_PASSWORD": "pw-" + "wrong9"})
    assert code == 3 and data["error"]["code"] == "LOGIN_FAILED" and "wrong9" not in raw


@pytest.mark.parametrize(("error", "code", "name"), [
    (smtplib.SMTPRecipientsRefused({"x@example.com": (550, b"no relay")}), 3, "REFUSED"),
    (smtplib.SMTPSenderRefused(553, b"not yours", "bot@example.com"), 3, "REFUSED"),
    (smtplib.SMTPDataError(554, b"spam"), 1, "SEND_FAILED"),
    (ssl.SSLError(1, "bad"), 1, "TLS_FAILED"),
    (ConnectionRefusedError(), 1, "UNREACHABLE"),
])  # fmt: skip
def test_smtp_errors(error, code, name, smtp, capsys):
    smtp.fail = error
    exit_code, data, _ = go([], capsys)
    assert exit_code == code and data["error"]["code"] == name


def test_some_recipients_refused_warns(smtp, capsys):
    smtp.refused = {"b@example.com": (550, b"unknown")}
    code, data, _ = go(["--to", "a@example.com,b@example.com"], capsys)
    assert code == 0 and data["warnings"] and data["result"]["refused"] == ["b@example.com"]


def test_dry_run_sends_nothing(smtp, capsys):
    code, data, _ = go(["--dry-run", "--html", "--body", "<b>hi</b>"], capsys)
    assert code == 0 and not data["result"]["sent"] and not smtp.sent


class FakeResponse(io.BytesIO):
    def __init__(self, status, body):
        super().__init__(body)
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def graph_env():
    return {"MAILSEND_MODE": "graph", "MAILSEND_TENANT": "contoso.onmicrosoft.com",
            "MAILSEND_CLIENT_ID": "11111111-2222-3333-4444-555555555555",
            "MAILSEND_CLIENT_SECRET": SECRET, "MAILSEND_FROM": "bot@example.com"}  # fmt: skip


def fake_graph(monkeypatch, send_status=202, token_status=200):
    calls = []

    def urlopen(request, timeout=None):
        calls.append(request)
        if "oauth2" in request.full_url:
            if token_status != 200:
                raise urllib.error.HTTPError(request.full_url, token_status, "no", {},
                                             io.BytesIO(b'{"error":"invalid_client"}'))  # fmt: skip
            return FakeResponse(200, json.dumps({"access_token": "tok-" + "abc"}).encode())
        if send_status != 202:
            raise urllib.error.HTTPError(
                request.full_url,
                send_status,
                "no",
                {},
                io.BytesIO(b'{"error":{"code":"ErrorAccessDenied"}}'),
            )
        return FakeResponse(202, b"")

    monkeypatch.setattr(ms.urllib.request, "urlopen", urlopen)
    return calls


def test_graph_send(monkeypatch, tmp_path, capsys):
    calls = fake_graph(monkeypatch)
    note = tmp_path / "n.txt"
    note.write_text("hello", encoding="utf-8")
    code, data, raw = go(["--to", "a@example.com", "--attach", str(note)], capsys, graph_env())
    assert code == 0 and data["result"]["sent"]
    send = calls[1]
    assert send.full_url.endswith("/users/bot@example.com/sendMail")
    body = json.loads(send.data)
    assert body["message"]["attachments"][0]["contentBytes"] == "aGVsbG8="
    assert body["message"]["toRecipients"] == [{"emailAddress": {"address": "a@example.com"}}]
    assert "graph1" not in raw + json.dumps(data) and "tok-abc" not in raw + json.dumps(data)


def test_graph_denied_and_bad_secret(monkeypatch, capsys):
    fake_graph(monkeypatch, send_status=403)
    code, data, _ = go([], capsys, graph_env())
    assert (
        code == 3
        and data["error"]["code"] == "REFUSED"
        and "ErrorAccessDenied" in data["error"]["message"]
    )
    fake_graph(monkeypatch, token_status=401)
    code, data, raw = go([], capsys, graph_env())
    assert code == 3 and data["error"]["code"] == "LOGIN_FAILED" and "graph1" not in raw


def test_graph_attachment_limit(monkeypatch, tmp_path, capsys):
    fake_graph(monkeypatch)
    big = tmp_path / "big.bin"
    big.write_bytes(b"0" * (3 * 1024 * 1024 + 1))
    code, data, _ = go(["--attach", str(big)], capsys, graph_env())
    assert code == 2 and "Use SMTP" in data["error"]["hint"]


@pytest.mark.parametrize(("args", "env", "error"), [
    (["--to", "not-an-address"], {}, "BAD_INPUT"),
    ([], {"MAILSEND_TO": ""}, "BAD_INPUT"),
    (["--attach", "missing.pdf"], {}, "BAD_INPUT"),
    ([], {"MAILSEND_USER": "", "MAILSEND_FROM": ""}, "MISSING_SETTING"),
    ([], {"MAILSEND_HOST": ""}, "MISSING_SETTING"),
    ([], {"MAILSEND_HOST": "<host>"}, "PLACEHOLDER_SETTING"),
])  # fmt: skip
def test_bad_input(args, env, error, smtp, capsys):
    code, data, _ = go(args, capsys, env)
    assert code == 2 and data["error"]["code"] == error and not smtp.sent
