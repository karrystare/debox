from __future__ import annotations

import json
import sys
import types

import pytest

from tool_harness import FakeConnection, load_script, no_network

my = load_script("mysql")

BASE = {"MYSQL_HOST": "db", "MYSQL_USER": "u", "MYSQL_PASSWORD": "pw#1 x"}


class Driver(types.SimpleNamespace):
    def __init__(self, error=None, answers=None):
        super().__init__(__version__="1.1.1", error=error, answers=answers or {}, calls=[])

    def connect(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return FakeConnection(self.answers)


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(my, "DEFAULT_ENV", tmp_path / "none")
    no_network(monkeypatch, my)
    return dict(BASE)


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"MYSQL_HOST": ""}, "MISSING_SETTING"),
        ({"MYSQL_PASSWORD": "<password>"}, "PLACEHOLDER_SETTING"),
        ({"MYSQL_SSL": "maybe"}, "BAD_SETTING"),
        ({"MYSQL_SSL_CA": "missing.pem"}, "FILE_NOT_FOUND"),
        ({"MYSQL_PORT": "x"}, "BAD_SETTING"),
    ],
)
def test_mysql_settings_errors_exit_2(env, change, code, capsys):
    env |= change
    assert my.main(["--json"], driver=Driver(), environ=env) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == code


def test_mysql_ca_without_ssl_is_refused(env, tmp_path, capsys):
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    env |= {"MYSQL_SSL_CA": str(ca)}
    assert my.main(["--json"], driver=Driver(), environ=env) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "SSL_OFF"


def test_mysql_ok_exit_0_and_verify_settings(env, tmp_path, capsys):
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    env |= {"MYSQL_SSL": "verify", "MYSQL_SSL_CA": str(ca), "MYSQL_DATABASE": "app"}
    driver = Driver()
    assert my.main([], driver=driver, environ=env) == 0
    kwargs = driver.calls[0]
    assert kwargs["ssl"] == {"check_hostname": True, "ca": str(ca)}
    assert kwargs["ssl_verify_identity"] and kwargs["database"] == "app" and kwargs["port"] == 3306
    assert "pw#1 x" not in capsys.readouterr().out


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        (
            "(1045, \"Access denied for user 'u'@'1.2.3.4' (using password: YES)\")",
            "AUTH_FAILED",
            3,
        ),
        ("(3118, \"Access denied for user 'u'@'h'. Account is locked.\")", "ACCOUNT_LOCKED", 3),
        ("(1862, 'Your password has expired.')", "PASSWORD_EXPIRED", 3),
        ("(1044, \"Access denied for user 'u'@'%' to database 'app'\")", "NO_DB_ACCESS", 3),
        (
            "(1130, \"Host '1.2.3.4' is not allowed to connect to this MySQL server\")",
            "HOST_NOT_ALLOWED",
            3,
        ),
        ("(1049, \"Unknown database 'app'\")", "NO_DATABASE", 2),
        ("(3159, 'Connections using insecure transport are prohibited')", "NEEDS_TLS", 2),
        ("(2059, \"Authentication plugin 'x' cannot be loaded\")", "AUTH_PLUGIN", 4),
        ("'cryptography' package is required for sha256_password", "NEEDS_CRYPTO", 4),
        ("(1040, 'Too many connections')", "TOO_MANY", 1),
        ("(2003, \"Can't connect to MySQL server on 'db' (timed out)\")", "CANNOT_CONNECT", 1),
        ("(2013, 'Lost connection to MySQL server during query')", "CONNECTION_LOST", 1),
    ],
)
def test_mysql_rules(env, text, code, exit_code, capsys):
    assert my.main(["--json"], driver=Driver(error=RuntimeError(text)), environ=env) == exit_code
    data = json.loads(capsys.readouterr().out)
    assert data["error"]["code"] == code and data["error"]["hint"]


def test_mysql_secret_scrubbed(env, capsys):
    my.main([], driver=Driver(error=RuntimeError("bad pw#1 x")), environ=env)
    assert "pw#1 x" not in capsys.readouterr().err


def test_mysql_denied_probes_not_fatal(env, capsys):
    answers = {
        "show databases": RuntimeError("(1227, 'Access denied; you need the SHOW DATABASES')")
    }
    assert my.main(["--all", "--json"], driver=Driver(answers=answers), environ=env) == 0
    data = json.loads(capsys.readouterr().out)
    status = {i["name"]: i["status"] for i in data["permissions"]}
    assert status == {"grants": "ok", "visible_databases": "not visible"}


def test_mysql_missing_driver_exit_4(env, monkeypatch):
    monkeypatch.setitem(sys.modules, "pymysql", None)
    assert my.main([], environ=env) == 4
