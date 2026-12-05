"""SMTP, IMAP, LDAP, HTTP API, Exchange and gRPC."""

from __future__ import annotations

import base64
import json
import types

import pytest

from tool_harness import FakeRequests, FakeResponse, isolate, load_script, run_json

SECRET = "s3cret#pw x"


def items(data, section):
    return {i["name"]: i["value"] for i in data[section]}


def steps(data):
    return {s["name"]: s["detail"] for s in data["steps"]}


def run(module, env, driver, monkeypatch, tmp_path, *argv):
    isolate(monkeypatch, module, tmp_path)
    got, data = run_json(module, env, driver, *argv)
    assert SECRET not in json.dumps(data)
    return got, data


# -- SMTP ------------------------------------------------------------------------------

smtp = load_script("smtp")
SMTP_ENV = {"SMTP_HOST": "mail.example", "SMTP_USER": "kit@example.com", "SMTP_PASSWORD": SECRET}


def smtp_lib(login_error=None, rcpt=(250, b"OK"), starttls_error=None):
    calls = []

    class Sock:
        def version(self):
            return "TLSv1.3"

        def cipher(self):
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    class SMTP:
        def __init__(self, host, port, **kwargs):
            calls.append(("connect", type(self).__name__, port))
            self.esmtp_features = {"auth": " PLAIN LOGIN", "size": "36700160"}
            self.ehlo_resp = b"mail.example ESMTP ready"
            self.sock = None

        def ehlo(self):
            calls.append("ehlo")

        def starttls(self, context):
            if starttls_error:
                raise starttls_error
            self.sock = Sock()

        def login(self, user, password):
            calls.append(("login", user))
            if login_error:
                raise login_error

        def auth(self, mechanism, authobject, initial_response_ok=True):
            calls.append(("auth", mechanism, authobject()))

        def mail(self, sender):
            calls.append(("mail", sender))
            return 250, b"OK"

        def rcpt(self, recipient):
            calls.append(("rcpt", recipient))
            return rcpt

        def rset(self):
            calls.append("rset")

        def send_message(self, message):
            calls.append(("send", message["To"]))
            return {}

        def quit(self):
            calls.append("quit")

    class SMTP_SSL(SMTP):  # noqa: N801 - mirrors smtplib
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.sock = Sock()

    return types.SimpleNamespace(SMTP=SMTP, SMTP_SSL=SMTP_SSL, calls=calls)


def test_smtp_starttls_login_and_info(monkeypatch, tmp_path):
    lib = smtp_lib()
    got, data = run(smtp, SMTP_ENV, lib, monkeypatch, tmp_path, "--all")
    assert got == 0, data
    assert steps(data)["hello"].startswith("TLSv1.3")
    assert steps(data)["login"] == "login (PLAIN, LOGIN)"
    info = items(data, "info")
    assert info["max_message_mb"] == 35.0
    assert ("connect", "SMTP", 587) in lib.calls and "quit" in lib.calls


def test_smtp_ssl_port_and_xoauth2(monkeypatch, tmp_path):
    lib = smtp_lib()
    env = SMTP_ENV | {"SMTP_TLS": "ssl", "SMTP_AUTH": "xoauth2", "SMTP_TOKEN": "tok-123"}
    got, data = run(smtp, env, lib, monkeypatch, tmp_path)
    assert got == 0, data
    assert ("connect", "SMTP_SSL", 465) in lib.calls
    auth = next(c for c in lib.calls if c[0] == "auth")
    assert auth[1] == "XOAUTH2" and "auth=Bearer tok-123" in auth[2]


def test_smtp_envelope_test_resets_without_sending(monkeypatch, tmp_path):
    lib = smtp_lib()
    env = SMTP_ENV | {"SMTP_TEST_TO": "you@example.com"}
    got, data = run(smtp, env, lib, monkeypatch, tmp_path)
    assert got == 0, data
    assert "nothing sent" in steps(data)["envelope"]
    assert "rset" in lib.calls and not any(c[0] == "send" for c in lib.calls if type(c) is tuple)


def test_smtp_send_test(monkeypatch, tmp_path):
    lib = smtp_lib()
    env = SMTP_ENV | {"SMTP_TEST_TO": "you@example.com", "SMTP_SEND_TEST": "1"}
    got, data = run(smtp, env, lib, monkeypatch, tmp_path)
    assert got == 0, data
    assert ("send", "you@example.com") in lib.calls


@pytest.mark.parametrize(
    ("kwargs", "code", "exit_code"),
    [
        ({"login_error": RuntimeError("535 5.7.8 Authentication unsuccessful")}, "AUTH_FAILED", 3),
        (
            {"login_error": RuntimeError("535 5.7.139 SmtpClientAuthentication is disabled")},
            "SMTP_AUTH_DISABLED",
            3,
        ),
        ({"rcpt": (554, b"5.7.1 Relay access denied")}, "RELAY_DENIED", 3),
        (
            {
                "starttls_error": RuntimeError(
                    "SMTPNotSupportedError: STARTTLS extension not supported"
                )
            },
            "NO_STARTTLS",
            2,
        ),
    ],
)
def test_smtp_errors(kwargs, code, exit_code, monkeypatch, tmp_path):
    env = SMTP_ENV | {"SMTP_TEST_TO": "you@example.com"}
    got, data = run(smtp, env, smtp_lib(**kwargs), monkeypatch, tmp_path)
    assert (data["error"]["code"], got) == (code, exit_code), data


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({"SMTP_AUTH": "xoauth2"}, "MISSING_SETTING"),
        ({"SMTP_SEND_TEST": "1"}, "MISSING_SETTING"),
        ({"SMTP_TLS": "maybe"}, "BAD_SETTING"),
    ],
)
def test_smtp_settings(env, code, monkeypatch, tmp_path):
    got, data = run(smtp, SMTP_ENV | env, smtp_lib(), monkeypatch, tmp_path)
    assert (data["error"]["code"], got) == (code, 2), data


def test_smtp_plaintext_refused_unless_allowed(monkeypatch, tmp_path):
    env = SMTP_ENV | {"SMTP_TLS": "none"}
    got, data = run(smtp, env, smtp_lib(), monkeypatch, tmp_path)
    assert got == 2 and data["error"]["code"] == "PLAIN_PASSWORD"
    env |= {"SMTP_ALLOW_PLAIN": "1"}
    got, data = run(smtp, env, smtp_lib(), monkeypatch, tmp_path)
    assert got == 0 and any("unencrypted" in w for w in data["warnings"])


# -- IMAP ------------------------------------------------------------------------------

imap = load_script("imap")
IMAP_ENV = {"IMAP_HOST": "mail.example", "IMAP_USER": "kit@example.com", "IMAP_PASSWORD": SECRET}


def imap_lib(login_error=None, select=("OK", [b"42"])):
    calls = []

    class IMAP4:
        capabilities = ("IMAP4REV1", "QUOTA", "ACL", "NAMESPACE")
        welcome = b"* OK IMAP ready"

        def __init__(self, host, port, **kwargs):
            calls.append(("connect", type(self).__name__, port))

        def starttls(self, ssl_context):
            calls.append("starttls")

        def login(self, user, password):
            if login_error:
                raise login_error
            calls.append(("login", user))

        def authenticate(self, mechanism, callback):
            calls.append(("auth", mechanism, callback(b"")))

        def select(self, mailbox, readonly):
            calls.append(("select", mailbox, readonly))
            return select

        def namespace(self):
            return "OK", [b'(("" "/")) NIL NIL']

        def list(self):
            return "OK", [b'(\\HasNoChildren) "/" "INBOX"', b'(\\HasNoChildren) "/" "Sent Items"']

        def getquotaroot(self, mailbox):
            return "OK", [[b'"INBOX" ""'], [b'"" (STORAGE 10 512)']]

        def myrights(self, mailbox):
            return "OK", [b'"INBOX" lrswipkxtecda']

        def logout(self):
            calls.append("logout")

    class IMAP4_SSL(IMAP4):  # noqa: N801 - mirrors imaplib
        pass

    return types.SimpleNamespace(IMAP4=IMAP4, IMAP4_SSL=IMAP4_SSL, calls=calls)


def test_imap_login_folder_and_permissions(monkeypatch, tmp_path):
    lib = imap_lib()
    got, data = run(imap, IMAP_ENV, lib, monkeypatch, tmp_path, "--all")
    assert got == 0, data
    assert steps(data)["open folder"] == "INBOX: 42 messages (read-only)"
    perms = items(data, "permissions")
    assert perms["folders"] == ["INBOX", "Sent Items"]
    assert perms["quota"] == ['"" (STORAGE 10 512)']
    assert perms["my_rights"].endswith("lrswipkxtecda")
    assert ("connect", "IMAP4_SSL", 993) in lib.calls
    assert ("select", '"INBOX"', True) in lib.calls and "logout" in lib.calls


def test_imap_starttls_and_xoauth2(monkeypatch, tmp_path):
    lib = imap_lib()
    env = {k: v for k, v in IMAP_ENV.items() if k != "IMAP_PASSWORD"}
    env |= {"IMAP_TLS": "starttls", "IMAP_TOKEN": "tok-1"}
    got, data = run(imap, env, lib, monkeypatch, tmp_path)
    assert got == 0, data
    assert ("connect", "IMAP4", 143) in lib.calls and "starttls" in lib.calls
    auth = next(c for c in lib.calls if c[0] == "auth")
    assert auth[1] == "XOAUTH2" and b"auth=Bearer tok-1" in auth[2]


@pytest.mark.parametrize(
    ("kwargs", "code", "exit_code"),
    [
        (
            {"login_error": RuntimeError("[AUTHENTICATIONFAILED] Invalid credentials")},
            "AUTH_FAILED",
            3,
        ),
        ({"login_error": RuntimeError("LOGINDISABLED")}, "TLS_REQUIRED", 2),
        ({"select": ("NO", [b"[NONEXISTENT] Unknown Mailbox"])}, "NO_MAILBOX", 2),
    ],
)
def test_imap_errors(kwargs, code, exit_code, monkeypatch, tmp_path):
    got, data = run(imap, IMAP_ENV, imap_lib(**kwargs), monkeypatch, tmp_path)
    assert (data["error"]["code"], got) == (code, exit_code), data


def test_imap_needs_password_or_token(monkeypatch, tmp_path):
    env = {k: v for k, v in IMAP_ENV.items() if k != "IMAP_PASSWORD"}
    got, data = run(imap, env, imap_lib(), monkeypatch, tmp_path)
    assert (data["error"]["code"], got) == ("MISSING_SETTING", 2)


def test_imap_plaintext_refused_unless_allowed(monkeypatch, tmp_path):
    env = IMAP_ENV | {"IMAP_TLS": "none"}
    got, data = run(imap, env, imap_lib(), monkeypatch, tmp_path)
    assert got == 2 and data["error"]["code"] == "PLAIN_PASSWORD"
    env |= {"IMAP_ALLOW_PLAIN": "1"}
    lib = imap_lib()
    got, data = run(imap, env, lib, monkeypatch, tmp_path)
    assert got == 0 and any("unencrypted" in w for w in data["warnings"]), data
    assert ("connect", "IMAP4", 143) in lib.calls


# -- LDAP ------------------------------------------------------------------------------

ldap = load_script("ldap")
LDAP_ENV = {
    "LDAP_URL": "ldaps://dc1.example.com",
    "LDAP_USER": "cn=svc,dc=example,dc=com",
    "LDAP_PASSWORD": SECRET,
}


def ldap_driver(bind_error=None, member_of=("CN=Readers,DC=example,DC=com",), whoami=None):
    calls = []

    class Entry:
        def __init__(self, dn, attrs):
            self.entry_dn = dn
            self.entry_attributes_as_dict = attrs

    class Connection:
        def __init__(self, pool, **kwargs):
            calls.append(("connection", kwargs.get("authentication"), kwargs.get("read_only")))
            self.server = types.SimpleNamespace(
                host="dc1.example.com",
                info=types.SimpleNamespace(
                    other={"defaultNamingContext": ["DC=example,DC=com"]},
                    naming_contexts=["DC=example,DC=com"],
                    vendor_name=["Example"],
                    vendor_version=["1.0"],
                ),
            )
            self.entries = []
            self.extend = types.SimpleNamespace(
                standard=types.SimpleNamespace(
                    who_am_i=lambda: whoami or "dn:cn=svc,dc=example,dc=com"
                )
            )

        def open(self):
            calls.append("open")

        def start_tls(self):
            calls.append("start_tls")

        def bind(self):
            if bind_error:
                raise bind_error
            calls.append("bind")

        def search(self, base, query, **kwargs):
            calls.append(("search", base, query))
            if "memberOf" in kwargs.get("attributes", []):
                self.entries = [Entry(base, {"memberOf": list(member_of)})]
            else:
                self.entries = [Entry("cn=group1,dc=example,dc=com", {})]

        def unbind(self):
            calls.append("unbind")

    return types.SimpleNamespace(
        __version__="2.9",
        Tls=lambda **kw: kw,
        Server=lambda host, **kw: (host, kw),
        ServerPool=lambda servers, *a, **kw: servers,
        Connection=Connection,
        ALL="ALL",
        FIRST="FIRST",
        BASE="BASE",
        NTLM="NTLM",
        SIMPLE="SIMPLE",
        ANONYMOUS="ANONYMOUS",
        escape=lambda value: value.replace("*", "\\2a"),
        calls=calls,
    )


def test_ldap_simple_bind_info_and_groups(monkeypatch, tmp_path):
    driver = ldap_driver()
    got, data = run(ldap, LDAP_ENV, driver, monkeypatch, tmp_path, "--all")
    assert got == 0, data
    assert steps(data)["who am i"] == "dn:cn=svc,dc=example,dc=com"
    assert items(data, "info")["base_dn"] == "DC=example,DC=com"
    assert items(data, "permissions")["groups"] == ["Readers"]
    assert ("connection", "SIMPLE", True) in driver.calls and "unbind" in driver.calls


def test_ldap_groups_fall_back_to_member_search(monkeypatch, tmp_path):
    driver = ldap_driver(member_of=())
    got, data = run(ldap, LDAP_ENV, driver, monkeypatch, tmp_path, "--perms")
    assert got == 0, data
    assert items(data, "permissions")["groups"] == ["group1"]
    assert any("member=" in c[2] for c in driver.calls if c[0] == "search")


def test_ldap_ntlm_and_starttls(monkeypatch, tmp_path):
    driver = ldap_driver(whoami="u:EXAMPLE\\svc")
    env = LDAP_ENV | {
        "LDAP_URL": "ldap://dc1.example.com",
        "LDAP_BIND": "ntlm",
        "LDAP_USER": "EXAMPLE\\svc",
        "LDAP_TLS": "starttls",
    }
    got, data = run(ldap, env, driver, monkeypatch, tmp_path, "--perms")
    assert got == 0, data
    assert "start_tls" in driver.calls and ("connection", "NTLM", True) in driver.calls
    assert any("sAMAccountName=svc" in c[2] for c in driver.calls if c[0] == "search")


def test_ldap_simple_bind_over_plain_ldap_refused_unless_allowed(monkeypatch, tmp_path):
    env = LDAP_ENV | {"LDAP_URL": "ldap://dc1.example.com"}
    got, data = run(ldap, env, ldap_driver(), monkeypatch, tmp_path)
    assert got == 2 and data["error"]["code"] == "PLAIN_PASSWORD"
    env |= {"LDAP_ALLOW_PLAIN": "1"}
    got, data = run(ldap, env, ldap_driver(), monkeypatch, tmp_path)
    assert got == 0 and any("unencrypted" in w for w in data["warnings"])


@pytest.mark.parametrize(
    ("message", "code"),
    [
        (
            "LDAPInvalidCredentialsResult - 49 - invalidCredentials - AcceptSecurityContext "
            "error, data 52e, v4563",
            "AUTH_FAILED",
        ),
        ("invalidCredentials: AcceptSecurityContext error, data 775, v4563", "ACCOUNT_LOCKED"),
        ("invalidCredentials: AcceptSecurityContext error, data 532, v4563", "PASSWORD_EXPIRED"),
        ("LDAPStrongerAuthRequiredResult - strongerAuthRequired", "TLS_REQUIRED"),
    ],
)
def test_ldap_bind_errors(message, code, monkeypatch, tmp_path):
    got, data = run(ldap, LDAP_ENV, ldap_driver(RuntimeError(message)), monkeypatch, tmp_path)
    assert data["error"]["code"] == code, data


@pytest.mark.parametrize(
    "env",
    [
        {"LDAP_URL": "https://dc1"},
        {"LDAP_BIND": "ntlm"},
        {"LDAP_TLS": "starttls"},
        {"LDAP_PASSWORD": ""},
    ],
)
def test_ldap_settings(env, monkeypatch, tmp_path):
    got, data = run(ldap, LDAP_ENV | env, ldap_driver(), monkeypatch, tmp_path)
    assert got == 2, data


# -- HTTP API --------------------------------------------------------------------------

httpapi = load_script("httpapi")
API_ENV = {"API_URL": "https://api.example/health"}


def api_driver(routes=None, **attrs):
    fake = FakeRequests(
        routes
        or {"/health": FakeResponse(200, {"status": "up"}, {"Content-Type": "application/json"})}
    )
    fake.auth = types.SimpleNamespace(HTTPDigestAuth=lambda u, p: ("digest", u))
    fake.certificate = attrs.get("certificate")
    return fake


def last_call(fake, method="GET"):
    return [c for c in fake.calls if c[0] == method][-1]


def test_api_get_with_info(monkeypatch, tmp_path):
    cert = {
        "subject": "CN=api.example",
        "expires": "2030-01-01",
        "days_left": 900,
        "tls_version": "TLSv1.3",
        "cipher": "X",
        "issuer": "CN=CA",
        "names": ["api.example"],
    }
    fake = api_driver(certificate=cert)
    got, data = run(httpapi, API_ENV, fake, monkeypatch, tmp_path, "--info")
    assert got == 0, data
    assert steps(data)["response"].startswith("HTTP 200")
    info = items(data, "info")
    assert info["json_keys"] == ["status"] and info["certificate_issuer"] == "CN=CA"


def test_api_certificate_expiry_warning(monkeypatch, tmp_path):
    cert = {"subject": "CN=api", "expires": "2026-12-10", "days_left": 5}
    got, data = run(httpapi, API_ENV, api_driver(certificate=cert), monkeypatch, tmp_path)
    assert got == 0 and any("expires in 5 days" in w for w in data["warnings"])


@pytest.mark.parametrize(
    ("env", "check"),
    [
        (
            {"API_AUTH": "bearer", "API_TOKEN": SECRET},
            lambda c: c[2]["headers"]["Authorization"] == f"Bearer {SECRET}",
        ),
        (
            {"API_AUTH": "apikey", "API_KEY": SECRET},
            lambda c: c[2]["headers"]["X-API-Key"] == SECRET,
        ),
        (
            {"API_AUTH": "apikey", "API_KEY": SECRET, "API_KEY_IN": "query", "API_KEY_NAME": "k"},
            lambda c: c[2]["params"] == {"k": SECRET},
        ),
        (
            {"API_AUTH": "basic", "API_USER": "kit", "API_PASSWORD": SECRET},
            lambda c: c[2]["auth"] == ("kit", SECRET),
        ),
        (
            {"API_AUTH": "digest", "API_USER": "kit", "API_PASSWORD": SECRET},
            lambda c: c[2]["auth"] == ("digest", "kit"),
        ),
    ],
)
def test_api_auth_schemes(env, check, monkeypatch, tmp_path):
    fake = api_driver()
    got, data = run(httpapi, API_ENV | env, fake, monkeypatch, tmp_path)
    assert got == 0, data
    assert check(last_call(fake))


def test_api_oauth2_client_credentials(monkeypatch, tmp_path):
    routes = {
        "/health": FakeResponse(200, {"ok": True}),
        "/token": FakeResponse(
            200, {"access_token": "at-1", "token_type": "Bearer", "expires_in": 3600}
        ),
    }
    fake = api_driver(routes)
    env = API_ENV | {
        "API_AUTH": "oauth2",
        "API_TOKEN_URL": "https://login.example/token",
        "API_CLIENT_ID": "app",
        "API_CLIENT_SECRET": SECRET,
        "API_SCOPE": "read",
    }
    got, data = run(httpapi, env, fake, monkeypatch, tmp_path)
    assert got == 0, data
    post = last_call(fake, "POST")
    assert post[2]["data"] == {"grant_type": "client_credentials", "scope": "read"}
    assert post[2]["auth"] == ("app", SECRET)
    assert last_call(fake)[2]["headers"]["Authorization"] == "Bearer at-1"
    assert "at-1" not in json.dumps(data)
    assert "expires in 3600s" in steps(data)["token"]


@pytest.mark.parametrize(
    ("body", "code", "exit_code"),
    [
        ({"error": "invalid_client", "error_description": "bad secret"}, "TOKEN_REFUSED", 3),
        ({"error": "invalid_scope"}, "TOKEN_REQUEST_INVALID", 2),
    ],
)
def test_api_oauth2_errors(body, code, exit_code, monkeypatch, tmp_path):
    fake = api_driver({"/token": FakeResponse(400, body)})
    env = API_ENV | {
        "API_AUTH": "oauth2",
        "API_TOKEN_URL": "https://login.example/token",
        "API_CLIENT_ID": "app",
        "API_CLIENT_SECRET": SECRET,
    }
    got, data = run(httpapi, env, fake, monkeypatch, tmp_path)
    assert (data["error"]["code"], got) == (code, exit_code), data


@pytest.mark.parametrize(
    ("response", "code", "exit_code", "hint"),
    [
        (FakeResponse(401, {}, {"WWW-Authenticate": "Negotiate"}), "AUTH_FAILED", 3, "negotiate"),
        (FakeResponse(403, {}), "ACCESS_DENIED", 3, "role"),
        (FakeResponse(404, {}), "NOT_FOUND", 2, "API_URL"),
        (FakeResponse(429, {}, {"Retry-After": "30"}), "RATE_LIMITED", 1, "30s"),
        (FakeResponse(502, {}), "SERVER_ERROR", 1, "gateway"),
    ],
)
def test_api_status_errors(response, code, exit_code, hint, monkeypatch, tmp_path):
    env = API_ENV | {"API_AUTH": "bearer", "API_TOKEN": SECRET}
    got, data = run(httpapi, env, api_driver({"/health": response}), monkeypatch, tmp_path)
    assert (data["error"]["code"], got) == (code, exit_code), data
    assert hint in data["error"]["hint"]


def test_api_expected_status(monkeypatch, tmp_path):
    fake = api_driver({"/health": FakeResponse(401, {})})
    env = API_ENV | {"API_EXPECT_STATUS": "401"}
    got, data = run(httpapi, env, fake, monkeypatch, tmp_path)
    assert got == 0, data


def test_api_write_methods_need_opt_in(monkeypatch, tmp_path):
    env = API_ENV | {"API_METHOD": "POST"}
    got, data = run(httpapi, env, api_driver(), monkeypatch, tmp_path)
    assert (data["error"]["code"], got) == ("WRITE_NOT_ALLOWED", 2)
    fake = api_driver()
    env |= {"API_ALLOW_WRITE": "1", "API_BODY": '{"a": 1}'}
    got, data = run(httpapi, env, fake, monkeypatch, tmp_path)
    assert got == 0, data
    assert last_call(fake, "POST")[2]["headers"]["Content-Type"] == "application/json"


@pytest.mark.parametrize(
    "env",
    [
        {"API_URL": "ftp://x"},
        {"API_URL": "https://u:p@api.example/"},
        {"API_AUTH": "bearer"},
        {"API_AUTH": "ntlm", "API_USER": "kit", "API_PASSWORD": "x"},
        {"API_CLIENT_KEY": "/nonexistent"},
    ],
)
def test_api_settings(env, monkeypatch, tmp_path):
    got, data = run(httpapi, API_ENV | env, api_driver(), monkeypatch, tmp_path)
    assert got == 2, data


def test_api_allowed_methods(monkeypatch, tmp_path):
    fake = api_driver()

    original = fake.Session

    def session():
        http = original()
        plain = http.request

        def request(method, url, **kwargs):
            if method == "OPTIONS":
                fake.calls.append((method, url, kwargs))
                return FakeResponse(204, None, {"Allow": "GET, HEAD, OPTIONS"})
            return plain(method, url, **kwargs)

        http.request = request
        return http

    fake.Session = session
    got, data = run(httpapi, API_ENV, fake, monkeypatch, tmp_path, "--perms")
    assert got == 0, data
    assert items(data, "permissions")["allowed_methods"] == "GET, HEAD, OPTIONS"


# -- Exchange --------------------------------------------------------------------------

exchange = load_script("exchange")
GRAPH_ENV = {
    "EXCHANGE_MODE": "graph",
    "EXCHANGE_MAILBOX": "kit@example.com",
    "EXCHANGE_TENANT_ID": "tenant",
    "EXCHANGE_CLIENT_ID": "app",
    "EXCHANGE_CLIENT_SECRET": SECRET,
}


def jwt(claims):
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"h.{payload}.s"


def graph_driver(token_result=None, inbox=None):
    token = jwt({"roles": ["Mail.Read"]})
    box = "/v1.0/users/kit%40example.com"
    routes = {
        f"{box}/mailFolders/inbox": inbox
        or FakeResponse(200, {"totalItemCount": 12, "unreadItemCount": 3}),
        box: FakeResponse(200, {"displayName": "Kit", "mail": "kit@example.com"}),
        f"{box}/mailFolders": FakeResponse(200, {"value": [{"displayName": "Inbox"}]}),
    }
    requests = FakeRequests(routes)

    class App:
        def __init__(self, client_id, **kwargs):
            self.kwargs = kwargs

        def acquire_token_for_client(self, scopes):
            return token_result or {"access_token": token}

    return types.SimpleNamespace(
        requests=requests,
        msal=lambda: types.SimpleNamespace(ConfidentialClientApplication=App),
        token=token,
    )


def test_exchange_graph_inbox_and_roles(monkeypatch, tmp_path):
    driver = graph_driver()
    got, data = run(exchange, GRAPH_ENV, driver, monkeypatch, tmp_path, "--all")
    assert got == 0, data
    assert steps(data)["inbox"] == "12 messages, 3 unread (read-only)"
    assert items(data, "info")["user"] == "Kit <kit@example.com>"
    perms = items(data, "permissions")
    assert perms["folders"] == ["Inbox"] and perms["token_roles"] == ["Mail.Read"]
    assert driver.token not in json.dumps(data)


@pytest.mark.parametrize(
    ("kwargs", "code", "exit_code"),
    [
        (
            {"token_result": {"error": "invalid_client", "error_description": "AADSTS7000215"}},
            "BAD_CLIENT_SECRET",
            3,
        ),
        (
            {
                "inbox": FakeResponse(
                    403, {"error": {"code": "ErrorAccessDenied", "message": "Access is denied."}}
                )
            },
            "ACCESS_DENIED",
            3,
        ),
        (
            {
                "inbox": FakeResponse(
                    404, {"error": {"code": "ResourceNotFound", "message": "not found"}}
                )
            },
            "NO_MAILBOX",
            2,
        ),
    ],
)
def test_exchange_graph_errors(kwargs, code, exit_code, monkeypatch, tmp_path):
    got, data = run(exchange, GRAPH_ENV, graph_driver(**kwargs), monkeypatch, tmp_path)
    assert (data["error"]["code"], got) == (code, exit_code), data


def ews_driver(error=None):
    calls = []

    class Account:
        def __init__(self, address, config, autodiscover, access_type):
            calls.append(("account", address, autodiscover, access_type, config["auth_type"]))
            if error:
                raise error
            self.protocol = types.SimpleNamespace(
                service_endpoint=config.get("service_endpoint")
                or "https://found/EWS/Exchange.asmx",
                close=lambda: calls.append("close"),
            )
            self.inbox = types.SimpleNamespace(total_count=7, unread_count=1)
            self.version = types.SimpleNamespace(build="15.2", api_version="Exchange2016")
            self.msg_folder_root = types.SimpleNamespace(
                children=[
                    types.SimpleNamespace(name="Inbox"),
                    types.SimpleNamespace(name="Archive"),
                ]
            )

    lib = types.SimpleNamespace(
        protocol=types.SimpleNamespace(
            BaseProtocol=types.SimpleNamespace(), NoVerifyHTTPAdapter="nv"
        ),
        Credentials=lambda user, password: ("creds", user),
        OAuth2Credentials=lambda **kw: ("oauth", kw["client_id"]),
        Identity=lambda **kw: kw,
        Configuration=lambda **kw: kw,
        Account=Account,
        NTLM="NTLM",
        BASIC="BASIC",
        OAUTH2="OAUTH2",
        DELEGATE="delegate",
        IMPERSONATION="impersonation",
    )
    return types.SimpleNamespace(exchangelib=lambda: lib, calls=calls, lib=lib)


EWS_ENV = {
    "EXCHANGE_MAILBOX": "kit@example.com",
    "EXCHANGE_USER": "EXAMPLE\\kit",
    "EXCHANGE_PASSWORD": SECRET,
    "EXCHANGE_SERVER": "mail.example.com",
}


def test_exchange_ews_ntlm(monkeypatch, tmp_path):
    driver = ews_driver()
    got, data = run(exchange, EWS_ENV, driver, monkeypatch, tmp_path, "--all")
    assert got == 0, data
    assert steps(data)["inbox"] == "7 messages, 1 unread (read-only)"
    assert items(data, "permissions")["folders"] == ["Archive", "Inbox"]
    assert ("account", "kit@example.com", False, "delegate", "NTLM") in driver.calls
    assert items(data, "info")["ews_url"] == "https://mail.example.com/EWS/Exchange.asmx"


def test_exchange_ews_oauth_autodiscover_no_verify(monkeypatch, tmp_path):
    driver = ews_driver()
    env = {
        "EXCHANGE_MAILBOX": "kit@example.com",
        "EXCHANGE_EWS_AUTH": "oauth",
        "EXCHANGE_TENANT_ID": "t",
        "EXCHANGE_CLIENT_ID": "app",
        "EXCHANGE_CLIENT_SECRET": SECRET,
        "EXCHANGE_VERIFY": "0",
    }
    got, data = run(exchange, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    assert ("account", "kit@example.com", True, "impersonation", "OAUTH2") in driver.calls
    assert driver.lib.protocol.BaseProtocol.HTTP_ADAPTER_CLS == "nv"
    assert any("verification is off" in w for w in data["warnings"])


def test_exchange_ews_wrong_password(monkeypatch, tmp_path):
    driver = ews_driver(RuntimeError("UnauthorizedError: Invalid credentials for https://x (401)"))
    got, data = run(exchange, EWS_ENV, driver, monkeypatch, tmp_path)
    assert (data["error"]["code"], got) == ("AUTH_FAILED", 3), data


@pytest.mark.parametrize(
    "env",
    [
        {"EXCHANGE_MAILBOX": "kit"},
        {"EXCHANGE_USER": "kit"},
        {"EXCHANGE_MODE": "graph"},
    ],
)
def test_exchange_settings(env, monkeypatch, tmp_path):
    got, data = run(exchange, EWS_ENV | env, ews_driver(), monkeypatch, tmp_path)
    assert got == 2, data


# -- gRPC ------------------------------------------------------------------------------

grpc_tool = load_script("grpc")
GRPC_ENV = {"GRPC_TARGET": "api.example:443", "GRPC_TOKEN": SECRET}


class RpcError(Exception):
    def __init__(self, status, details):
        super().__init__(details)
        self._status = types.SimpleNamespace(name=status)
        self._details = details

    def code(self):
        return self._status

    def details(self):
        return self._details


def grpc_driver(
    status="SERVING", health_error=None, services=("demo.Api",), ready=True, services_error=None
):
    calls = []

    class FutureTimeoutError(Exception):
        pass

    class Channel:
        def close(self):
            calls.append("close")

    class Future:
        def result(self, timeout):
            if not ready:
                raise FutureTimeoutError()

    def secure_channel(target, credentials, options):
        calls.append(("secure", target, credentials))
        return Channel()

    def insecure_channel(target, options):
        calls.append(("insecure", target))
        return Channel()

    class HealthStub:
        def __init__(self, channel):
            pass

        def Check(self, request, timeout, metadata):  # noqa: N802 - mirrors grpc stubs
            calls.append(("check", request, metadata))
            if health_error:
                raise health_error
            return types.SimpleNamespace(status=status)

    def list_services(channel, timeout, metadata):
        calls.append(("services", metadata))
        if services_error:
            raise services_error
        return list(services)

    grpc = types.SimpleNamespace(
        secure_channel=secure_channel,
        insecure_channel=insecure_channel,
        ssl_channel_credentials=lambda **kw: ("creds", kw["root_certificates"]),
        channel_ready_future=lambda channel: Future(),
        FutureTimeoutError=FutureTimeoutError,
    )
    return types.SimpleNamespace(
        grpc=grpc,
        __version__="1.70",
        HealthCheckRequest=lambda service: service,
        status_name=lambda value: value,
        HealthStub=HealthStub,
        services=list_services,
        calls=calls,
    )


def test_grpc_health_and_services(monkeypatch, tmp_path):
    driver = grpc_driver()
    got, data = run(grpc_tool, GRPC_ENV, driver, monkeypatch, tmp_path, "--all")
    assert got == 0, data
    assert steps(data)["health"] == "(server) SERVING"
    assert items(data, "info")["services"] == ["demo.Api"]
    check = next(c for c in driver.calls if c[0] == "check")
    assert check[2] == [("authorization", f"Bearer {SECRET}")]
    assert ("services", check[2]) in driver.calls and "close" in driver.calls


def test_grpc_plaintext_with_metadata(monkeypatch, tmp_path):
    driver = grpc_driver()
    env = {"GRPC_TARGET": "127.0.0.1:50051", "GRPC_TLS": "0", "GRPC_METADATA": "X-Key: abc"}
    got, data = run(grpc_tool, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    assert ("insecure", "127.0.0.1:50051") in driver.calls
    assert next(c for c in driver.calls if c[0] == "check")[2] == [("x-key", "abc")]
    assert any("unencrypted" in w for w in data["warnings"])


def test_grpc_mutual_tls_reads_files(monkeypatch, tmp_path):
    for name in ("ca.pem", "c.pem", "k.pem"):
        (tmp_path / name).write_bytes(name.encode())
    driver = grpc_driver()
    env = {
        "GRPC_TARGET": "api.example:443",
        "GRPC_CA": str(tmp_path / "ca.pem"),
        "GRPC_CLIENT_CERT": str(tmp_path / "c.pem"),
        "GRPC_CLIENT_KEY": str(tmp_path / "k.pem"),
    }
    got, data = run(grpc_tool, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    assert ("secure", "api.example:443", ("creds", b"ca.pem")) in driver.calls
    assert "mutual TLS" in steps(data)["settings"]


def test_grpc_without_health_service_warns(monkeypatch, tmp_path):
    driver = grpc_driver(health_error=RpcError("UNIMPLEMENTED", "Method not found"))
    got, data = run(grpc_tool, GRPC_ENV, driver, monkeypatch, tmp_path)
    assert got == 0, data
    assert any("health is unknown" in w for w in data["warnings"])


@pytest.mark.parametrize(
    ("kwargs", "code", "exit_code"),
    [
        ({"health_error": RpcError("UNAUTHENTICATED", "bad token")}, "AUTH_FAILED", 3),
        ({"health_error": RpcError("PERMISSION_DENIED", "nope")}, "ACCESS_DENIED", 3),
        ({"health_error": RpcError("NOT_FOUND", "unknown service")}, "NO_SERVICE", 2),
        ({"status": "NOT_SERVING"}, "NOT_SERVING", 1),
    ],
)
def test_grpc_errors(kwargs, code, exit_code, monkeypatch, tmp_path):
    got, data = run(grpc_tool, GRPC_ENV, grpc_driver(**kwargs), monkeypatch, tmp_path)
    assert (data["error"]["code"], got) == (code, exit_code), data


def test_grpc_channel_timeout_explains_tls(monkeypatch, tmp_path):
    monkeypatch.setattr(grpc_tool, "tls_problem", lambda settings: "self-signed certificate")
    got, data = run(grpc_tool, GRPC_ENV, grpc_driver(ready=False), monkeypatch, tmp_path)
    assert (data["error"]["code"], got) == ("TLS_FAILED", 2), data
    assert "self-signed certificate" in data["error"]["message"]


def test_grpc_channel_timeout_without_tls_problem(monkeypatch, tmp_path):
    monkeypatch.setattr(grpc_tool, "tls_problem", lambda settings: None)
    got, data = run(grpc_tool, GRPC_ENV, grpc_driver(ready=False), monkeypatch, tmp_path)
    assert (data["error"]["code"], got) == ("CANNOT_CONNECT", 1), data


def test_grpc_reflection_off_is_not_visible(monkeypatch, tmp_path):
    driver = grpc_driver(services_error=RpcError("UNIMPLEMENTED", "reflection off"))
    got, data = run(grpc_tool, GRPC_ENV, driver, monkeypatch, tmp_path, "--info")
    assert got == 0, data
    assert "not visible" in json.dumps(data["info"])


@pytest.mark.parametrize(
    "env",
    [
        {"GRPC_TARGET": "https://api.example"},
        {"GRPC_METADATA": "novalue"},
        {"GRPC_TLS": "0", "GRPC_CA": "/etc/hosts"},
        {"GRPC_CLIENT_CERT": "/etc/hosts"},
    ],
)
def test_grpc_settings(env, monkeypatch, tmp_path):
    got, data = run(grpc_tool, GRPC_ENV | env, grpc_driver(), monkeypatch, tmp_path)
    assert got == 2, data


def test_api_kerberos_without_gssapi(monkeypatch, tmp_path):
    def missing(name, script):
        raise httpapi.CheckError("DRIVER_MISSING", httpapi.EXIT_DRIVER, "x")

    monkeypatch.setattr(httpapi, "require_driver", missing)
    env = {**API_ENV, "API_AUTH": "kerberos"}
    got, data = run(httpapi, env, api_driver(), monkeypatch, tmp_path)
    assert got == 4 and "uv run --with requests-gssapi httpapi.py" in data["error"]["hint"]
