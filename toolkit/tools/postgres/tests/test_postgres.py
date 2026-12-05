from __future__ import annotations

import json
import types

import pytest

from tool_harness import FakeConnection, load_script, no_network

pg = load_script("postgres")

BASE = {"PG_HOST": "db1,db2:5433", "PG_DATABASE": "app", "PG_USER": "u", "PG_PASSWORD": "pw#1 x"}


class Driver(types.SimpleNamespace):
    def __init__(self, error=None, answers=None):
        super().__init__(__version__="3.2.0", error=error, answers=answers or {}, calls=[])
        self.conninfo = types.SimpleNamespace(conninfo_to_dict=self._parse)

    @staticmethod
    def _parse(dsn):
        if "bad" in dsn:
            raise ValueError('invalid dsn: missing "=" after "bad"')
        return {"host": "h1,h2", "port": "5432,6432", "dbname": "x"}

    def connect(self, conninfo, **kwargs):
        self.calls.append((conninfo, kwargs))
        if self.error:
            raise self.error
        return FakeConnection(self.answers)


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(pg, "DEFAULT_ENV", tmp_path / "none")
    no_network(monkeypatch, pg)
    return dict(BASE)


def test_settings_split_hosts_into_libpq_lists():
    params = pg.read_settings(pg.Env(BASE))
    assert (params["host"], params["port"]) == ("db1,db2", "5432,5433")
    assert params["dbname"] == "app" and params["connect_timeout"] == 10


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"PG_HOST": ""}, "MISSING_SETTING"),
        ({"PG_USER": "<user>"}, "PLACEHOLDER_SETTING"),
        ({"PG_SSLMODE": "maybe"}, "BAD_SETTING"),
        ({"PG_SSLROOTCERT": "missing-ca.pem"}, "FILE_NOT_FOUND"),
        ({"PG_PORT": "0"}, "BAD_SETTING"),
    ],
)
def test_postgres_settings_errors_exit_2(env, change, code, capsys):
    env |= change
    assert pg.main(["--json"], driver=Driver(), environ=env) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == code


def test_postgres_ok_exit_0(env, capsys):
    driver = Driver()
    assert pg.main([], driver=driver, environ=env) == 0
    conninfo, kwargs = driver.calls[0]
    assert kwargs["autocommit"] is True and "timeout" not in kwargs
    out = capsys.readouterr().out
    assert "db1:5432, db2:5433" in out and "pw#1 x" not in out


def test_dsn_endpoints_from_driver_parser(env, monkeypatch):
    seen = []
    monkeypatch.setattr(pg, "check_tcp", lambda eps, timeout, report: seen.extend(eps))
    env = {"PG_DSN": "postgresql://h1,h2/x", "PG_PASSWORD": "pw"}
    assert pg.main([], driver=Driver(), environ=env) == 0
    assert seen == [("h1", 5432), ("h2", 6432)]


def test_bad_dsn_exit_2(env):
    assert pg.main([], driver=Driver(), environ={"PG_DSN": "bad"}) == 2


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        ('FATAL:  password authentication failed for user "u"', "AUTH_FAILED", 3),
        (
            'no pg_hba.conf entry for host "1.2.3.4", user "u", database "app", no encryption',
            "HBA_NEEDS_SSL",
            2,
        ),
        (
            'no pg_hba.conf entry for host "1.2.3.4", user "u", database "app", SSL encryption',
            "HBA_REJECTED",
            3,
        ),
        ('FATAL:  database "nope" does not exist', "NO_DATABASE", 2),
        ('FATAL:  role "x" does not exist', "NO_ROLE", 3),
        ("server does not support SSL, but SSL was required", "NO_SERVER_SSL", 2),
        ("FATAL:  sorry, too many clients already 53300", "TOO_MANY", 1),
        ("FATAL:  the database system is starting up", "NOT_READY", 1),
        ("GSSAPI authentication not supported by this build", "NEEDS_KERBEROS", 4),
        ('connection to server at "h", port 5432 failed: Connection refused', "TCP_REFUSED", 1),
    ],
)
def test_postgres_rules(env, text, code, exit_code, capsys):
    assert pg.main(["--json"], driver=Driver(error=RuntimeError(text)), environ=env) == exit_code
    data = json.loads(capsys.readouterr().out)
    assert data["error"]["code"] == code and data["error"]["hint"]


def test_postgres_secret_scrubbed(env, capsys):
    err = RuntimeError("could not connect with password=pw#1 x")
    pg.main([], driver=Driver(error=err), environ=env)
    assert "pw#1 x" not in capsys.readouterr().err


def test_postgres_denied_probes_not_fatal(env, capsys):
    answers = {
        "pg_stat_ssl": RuntimeError('relation "pg_stat_ssl" does not exist'),
        "pg_auth_members": RuntimeError("permission denied for table pg_auth_members"),
    }
    assert pg.main(["--all", "--json"], driver=Driver(answers=answers), environ=env) == 0
    data = json.loads(capsys.readouterr().out)
    status = {i["name"]: i["status"] for i in data["info"] + data["permissions"]}
    assert status["tls"] == status["member_of"] == "not visible"
    assert status["current_user"] == "ok"


def test_postgres_missing_driver_exit_4(env, monkeypatch):
    monkeypatch.setitem(__import__("sys").modules, "psycopg", None)
    assert pg.main([], environ=env) == 4
