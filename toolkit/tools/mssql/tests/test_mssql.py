from __future__ import annotations

import json
import sys
import types

import pytest

from tool_harness import FakeConnection, load_script, no_network

ms = load_script("mssql")

BASE = {"MSSQL_HOST": "db", "MSSQL_USER": "u", "MSSQL_PASSWORD": "pw#1 x"}


class OperationalError(Exception):
    pass


class Driver(types.SimpleNamespace):
    def __init__(self, error=None, answers=None):
        super().__init__(__version__="2.3.0", error=error, answers=answers or {}, calls=[])

    def connect(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return FakeConnection(self.answers)


def pymssql_error(number: int, text: str) -> Exception:
    return OperationalError((number, f"{text}DB-Lib error message 20018, severity 14:\n".encode()))


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(ms, "DEFAULT_ENV", tmp_path / "none")
    no_network(monkeypatch, ms)
    return dict(BASE)


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"MSSQL_USER": ""}, "MISSING_SETTING"),
        ({"MSSQL_HOST": "<host>"}, "PLACEHOLDER_SETTING"),
        ({"MSSQL_ENCRYPT": "always"}, "BAD_SETTING"),
        ({"MSSQL_TDS_VERSION": "8.0"}, "BAD_SETTING"),
    ],
)
def test_mssql_settings_errors_exit_2(env, change, code, capsys):
    env |= change
    assert ms.main(["--json"], driver=Driver(), environ=env) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == code


def test_mssql_ok_exit_0_defaults(env, capsys):
    driver = Driver()
    assert ms.main([], driver=driver, environ=env) == 0
    kwargs = driver.calls[0]
    assert kwargs["server"] == "db" and kwargs["port"] == "1433"
    assert kwargs["encryption"] == "request" and kwargs["tds_version"] == "7.4"
    assert not any(k.startswith("_") for k in kwargs)
    assert "pw#1 x" not in capsys.readouterr().out


def test_mssql_named_instance_uses_sql_browser(env, monkeypatch):
    monkeypatch.setattr(ms, "check_tcp", lambda *a: pytest.fail("no TCP pre-check"))
    env |= {"MSSQL_INSTANCE": "SQLEXPRESS", "MSSQL_READ_ONLY": "1"}
    driver = Driver()
    assert ms.main([], driver=driver, environ=env) == 0
    assert driver.calls[0]["server"] == "db\\SQLEXPRESS" and "port" not in driver.calls[0]
    assert driver.calls[0]["read_only"] is True


@pytest.mark.parametrize(
    ("number", "text", "code", "exit_code"),
    [
        (18456, "Login failed for user 'u'.", "AUTH_FAILED", 3),
        (
            18488,
            "Login failed for user 'u'. Reason: The password of the account must be changed.",
            "PASSWORD_EXPIRED",
            3,
        ),
        (18452, "Login failed. The login is from an untrusted domain", "UNTRUSTED_DOMAIN", 3),
        (4060, 'Cannot open database "x" requested by the login.', "NO_DATABASE", 2),
        (
            40615,
            "Cannot open server 's' requested by the login. Client with IP address "
            "'1.2.3.4' is not allowed to access the server.",
            "AZURE_FIREWALL",
            3,
        ),
        (
            20009,
            "Unable to connect: Adaptive Server is unavailable or does not exist (db)\n",
            "CANNOT_CONNECT",
            1,
        ),
        (20002, "Adaptive Server connection failed (db)\n", "LOGIN_HANDSHAKE", 1),
    ],
)
def test_mssql_rules(env, number, text, code, exit_code, capsys):
    driver = Driver(error=pymssql_error(number, text))
    assert ms.main(["--json"], driver=driver, environ=env) == exit_code
    data = json.loads(capsys.readouterr().out)
    assert data["error"]["code"] == code and data["error"]["hint"]
    assert "DB-Lib" not in data["error"]["message"]


def test_mssql_auth_failed_with_database_mentions_it(env, capsys):
    env["MSSQL_DATABASE"] = "app"
    driver = Driver(error=pymssql_error(18456, "Login failed for user 'u'."))
    assert ms.main(["--json"], driver=driver, environ=env) == 3
    assert "MSSQL_DATABASE" in json.loads(capsys.readouterr().out)["error"]["hint"]


def test_mssql_secret_scrubbed(env, capsys):
    ms.main([], driver=Driver(error=pymssql_error(1, "pw#1 x leaked")), environ=env)
    assert "pw#1 x" not in capsys.readouterr().err


def test_mssql_denied_probes_not_fatal(env, capsys):
    answers = {
        "dm_exec_connections": RuntimeError("(300, 'VIEW SERVER STATE permission was denied')")
    }
    assert ms.main(["--all", "--json"], driver=Driver(answers=answers), environ=env) == 0
    data = json.loads(capsys.readouterr().out)
    status = {i["name"]: i["status"] for i in data["info"]}
    assert status["connection (encrypt, auth, protocol)"] == "not visible"
    assert status["login"] == "ok"


def test_mssql_missing_driver_exit_4(env, monkeypatch):
    monkeypatch.setitem(sys.modules, "pymssql", None)
    assert ms.main([], environ=env) == 4


def test_mssql_encryption_also_set_through_freetds_conf(env, monkeypatch):
    import os
    from pathlib import Path

    monkeypatch.delenv("FREETDSCONF", raising=False)
    seen = {}

    class Recording(Driver):
        def connect(self, **kwargs):
            seen["conf"] = Path(os.environ["FREETDSCONF"]).read_text()
            return super().connect(**kwargs)

    env["MSSQL_ENCRYPT"] = "require"
    assert ms.main([], driver=Recording(), environ=env) == 0
    assert "encryption = require" in seen["conf"] and "FREETDSCONF" not in os.environ
