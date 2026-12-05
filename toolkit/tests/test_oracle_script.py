from __future__ import annotations

import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest

TOOLS_DIR = Path(__file__).resolve().parents[1] / "tools"

_spec = importlib.util.spec_from_file_location("oracle_tool", TOOLS_DIR / "oracle" / "oracle.py")
oracle = importlib.util.module_from_spec(_spec)
sys.modules["oracle_tool"] = oracle
_spec.loader.exec_module(oracle)


def test_load_env_real_environment_wins(tmp_path):
    p = tmp_path / ".env"
    p.write_text("A=1\nB=2\n")
    env = {"A": "x"}
    oracle.load_env(p, env)
    assert env == {"A": "x", "B": "2"}


def test_load_env_quotes_and_hash(tmp_path):
    p = tmp_path / ".env"
    p.write_text("P=\"p@ss/w#rd\"\nQ='a b'\nR=v # note\n")
    env = {}
    oracle.load_env(p, env)
    assert env == {"P": "p@ss/w#rd", "Q": "a b", "R": "v"}


def test_read_settings_split_form_builds_dsn():
    s = oracle.read_settings(
        {
            "ORACLE_USER": "u",
            "ORACLE_PASSWORD": "p",
            "ORACLE_HOST": "h",
            "ORACLE_PORT": "1522",
            "ORACLE_SERVICE": "svc",
        }
    )
    assert (s.dsn, s.host, s.port, s.mode, s.timeout) == ("h:1522/svc", "h", 1522, "thin", 10.0)


def test_read_settings_sid_uses_descriptor():
    s = oracle.read_settings(
        {"ORACLE_USER": "u", "ORACLE_PASSWORD": "p", "ORACLE_HOST": "h", "ORACLE_SID": "ORCL"}
    )
    assert "(SID=ORCL)" in s.dsn and s.port == 1521


def test_read_settings_easy_connect_dsn_parses_host_and_port():
    s = oracle.read_settings(
        {"ORACLE_USER": "u", "ORACLE_PASSWORD": "p", "ORACLE_DSN": "db.example:1599/svc"}
    )
    assert (s.host, s.port) == ("db.example", 1599)
    alias = oracle.read_settings({"ORACLE_USER": "u", "ORACLE_PASSWORD": "p", "ORACLE_DSN": "PROD"})
    assert (alias.host, alias.port) == (None, None)


@pytest.mark.parametrize(
    "env,code",
    [
        ({}, "MISSING_SETTING"),
        (
            {"ORACLE_USER": "<user>", "ORACLE_PASSWORD": "p", "ORACLE_DSN": "h/s"},
            "PLACEHOLDER_SETTING",
        ),
        (
            {
                "ORACLE_USER": "u",
                "ORACLE_PASSWORD": "p",
                "ORACLE_HOST": "h",
                "ORACLE_PORT": "x",
                "ORACLE_SERVICE": "s",
            },
            "BAD_PORT",
        ),
        (
            {
                "ORACLE_USER": "u",
                "ORACLE_PASSWORD": "p",
                "ORACLE_HOST": "h",
                "ORACLE_SERVICE": "s",
                "ORACLE_SID": "x",
            },
            "SID_AND_SERVICE",
        ),
        (
            {"ORACLE_USER": "u", "ORACLE_PASSWORD": "p", "ORACLE_DSN": "h/s", "ORACLE_MODE": "fat"},
            "BAD_MODE",
        ),
    ],
)
def test_read_settings_errors_exit_2(env, code):
    with pytest.raises(oracle.CheckError) as e:
        oracle.read_settings(env)
    assert (e.value.code, e.value.exit_code) == (code, 2)


@pytest.mark.parametrize(
    "text,exit_code,hint_word",
    [
        ("ORA-01017: invalid username/password", 3, ".env"),
        ("ORA-28000: the account is locked", 3, "DBA"),
        ("ORA-28001: the password has expired", 3, "DBA"),
        ("ORA-01045: user lacks CREATE SESSION", 3, "CREATE SESSION"),
        ("ORA-12514: listener does not currently know of service", 2, "ORACLE_SID"),
        ("DPY-6001: cannot connect to database (CONNECTION_ID=x)", 2, "ORACLE_SID"),
        ("ORA-12505: listener does not currently know of SID", 2, "ORACLE_SERVICE"),
        ("DPY-4027: no configuration directory", 2, "ORACLE_CONFIG_DIR"),
        ("ORA-12541: TNS:no listener", 1, "firewall"),
        ("DPY-6005: cannot connect to database", 1, "firewall"),
        ("ORA-12170: TNS:Connect timeout occurred", 1, "firewall"),
        (
            "DPY-3010: connections to this database server version are not supported",
            4,
            "ORACLE_MODE=thick",
        ),
        (
            "DPY-3001: Native Network Encryption and Data Integrity is only supported in "
            "python-oracledb thick mode",
            4,
            "ORACLE_MODE=thick",
        ),
        ("DPY-3015: password verifier type 0x939 is not supported", 4, "ORACLE_MODE=thick"),
        ("DPI-1047: Cannot locate a 64-bit Oracle Client library", 4, "ORACLE_CLIENT_LIB_DIR"),
    ],
)
def test_classify_known_codes(text, exit_code, hint_word):
    err = oracle.classify(Exception(text), password="pw")
    assert err.exit_code == exit_code and hint_word in err.hint


def test_classify_unknown_reports_type_and_first_line():
    err = oracle.classify(ValueError("boom\nsecond"), password=None)
    assert (err.exit_code, err.message) == (1, "ValueError: boom")


def test_classify_scrubs_password():
    err = oracle.classify(Exception("ORA-01017: bad login for s3cr#t"), password="s3cr#t")
    assert "s3cr#t" not in err.message


# -- Task 3: connect, checks, info, permissions, output --------------------------------


class FakeCursor:
    def __init__(self, driver):
        self.driver = driver
        self._rows = []

    def execute(self, sql, *args, **kwargs):
        key = " ".join(sql.lower().split())
        for prefix, result in self.driver.query_errors.items():
            if key.startswith(prefix):
                raise result
        self._rows = [(1,)] if "dual" in key else [("value",)]
        return self

    def fetchall(self):
        return list(self._rows)

    def fetchone(self):
        return self._rows[0] if self._rows else None

    @property
    def description(self):
        return [("COLUMN",)]

    def close(self):
        pass


class FakeConnection:
    def __init__(self, driver):
        self.driver = driver
        self.version = "23.4.0.24.5"
        self.warning = driver.warning

    def cursor(self):
        return FakeCursor(self.driver)

    def close(self):
        pass


class FakeDriver(types.SimpleNamespace):
    def __init__(self):
        super().__init__(
            __version__="3.4.0",
            AUTH_MODE_SYSDBA=2,
            AUTH_MODE_SYSOPER=4,
            connect_error=None,
            warning=None,
            query_errors={},
            init_calls=[],
            connect_calls=0,
            connect_kwargs=None,
        )

    def connect(self, **kwargs):
        self.connect_calls += 1
        self.connect_kwargs = kwargs
        if self.connect_error:
            raise self.connect_error
        return FakeConnection(self)

    def init_oracle_client(self, **kwargs):
        self.init_calls.append(kwargs)

    def is_thin_mode(self):
        return not self.init_calls


@pytest.fixture
def fake_driver():
    return FakeDriver()


@pytest.fixture
def env(tmp_path, monkeypatch):
    empty = tmp_path / "empty.env"
    empty.write_text("")
    monkeypatch.setattr(oracle, "DEFAULT_ENV", empty)
    monkeypatch.setattr(oracle.socket, "create_connection", lambda *a, **k: _Closable())
    return {
        "ORACLE_USER": "debox_reader",
        "ORACLE_PASSWORD": "pw-Secret#1",
        "ORACLE_DSN": "localhost:1521/FREEPDB1",
    }


class _Closable:
    def close(self):
        pass


def _raise(exc):
    def f(*a, **k):
        raise exc

    return f


def test_main_ok_prints_steps_and_exit_0(fake_driver, env, capsys):
    assert oracle.main([], driver=fake_driver, environ=env) == 0
    out = capsys.readouterr().out
    assert "select 1 from dual" in out.lower() and env["ORACLE_PASSWORD"] not in out


def test_main_thick_mode_inits_client(fake_driver, env, tmp_path):
    lib_dir = str(tmp_path / "ic")  # absolute on every OS
    env |= {"ORACLE_MODE": "thick", "ORACLE_CLIENT_LIB_DIR": lib_dir}
    oracle.main([], driver=fake_driver, environ=env)
    assert fake_driver.init_calls == [{"lib_dir": lib_dir}]


def test_main_sysdba_privilege_sets_mode(fake_driver, env):
    env |= {"ORACLE_PRIVILEGE": "sysdba"}
    oracle.main([], driver=fake_driver, environ=env)
    assert fake_driver.connect_kwargs["mode"] == fake_driver.AUTH_MODE_SYSDBA


def test_main_login_failure_exit_3(fake_driver, env, capsys):
    fake_driver.connect_error = Exception("ORA-01017: invalid username/password")
    assert oracle.main([], driver=fake_driver, environ=env) == 3
    err = capsys.readouterr().err
    assert "ORA-01017" in err and env["ORACLE_PASSWORD"] not in err


def test_main_password_expiring_warns_and_continues(fake_driver, env, capsys):
    fake_driver.warning = "ORA-28002: the password will expire within 7 days"
    assert oracle.main([], driver=fake_driver, environ=env) == 0
    assert "expire" in capsys.readouterr().err


def test_main_missing_driver_exit_4(env, monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "oracledb", None)
    assert oracle.main([], environ=env) == 4
    assert "uv run" in capsys.readouterr().err


def test_main_bad_settings_exit_2(fake_driver, env, capsys):
    env["ORACLE_USER"] = "<user>"
    assert oracle.main([], driver=fake_driver, environ=env) == 2
    assert "PLACEHOLDER_SETTING" in capsys.readouterr().err


def test_tcp_refused_exit_1_before_login(fake_driver, env, monkeypatch):
    monkeypatch.setattr(oracle.socket, "create_connection", _raise(ConnectionRefusedError()))
    assert oracle.main([], driver=fake_driver, environ=env) == 1
    assert fake_driver.connect_calls == 0


def test_tcp_skipped_for_alias(fake_driver, env, monkeypatch):
    monkeypatch.setattr(oracle.socket, "create_connection", _raise(AssertionError("no tcp")))
    env["ORACLE_DSN"] = "PROD"
    assert oracle.main([], driver=fake_driver, environ=env) == 0


def test_info_denied_views_are_not_fatal(fake_driver, env, capsys):
    fake_driver.query_errors["select * from user_role_privs"] = Exception(
        "ORA-00942: table or view does not exist"
    )
    assert oracle.main(["--all"], driver=fake_driver, environ=env) == 0
    assert "not visible" in capsys.readouterr().out


def test_show_flags_from_environment(fake_driver, env, capsys):
    env |= {"SHOW_INFO": "1"}
    oracle.main(["--json"], driver=fake_driver, environ=env)
    data = json.loads(capsys.readouterr().out)
    assert data["info"] and data["permissions"] == []


def test_json_output_shape(fake_driver, env, capsys):
    oracle.main(["--all", "--json"], driver=fake_driver, environ=env)
    data = json.loads(capsys.readouterr().out)
    assert set(data) >= {
        "ok",
        "exit_code",
        "steps",
        "info",
        "permissions",
        "warnings",
        "error",
        "schema_version",
    }
    assert data["ok"] is True and data["error"] is None


def test_json_error_shape(fake_driver, env, capsys):
    fake_driver.connect_error = Exception("ORA-28000: the account is locked")
    assert oracle.main(["--json"], driver=fake_driver, environ=env) == 3
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is False and data["error"]["code"] == "ORA-28000" and data["error"]["hint"]


def test_error_line_shows_the_code_once(fake_driver, env, capsys):
    fake_driver.connect_error = Exception("ORA-12541: TNS:no listener")
    oracle.main([], driver=fake_driver, environ=env)
    assert capsys.readouterr().err.count("ORA-12541") == 1


def test_classify_libaio_hint():
    err = oracle.classify(
        Exception('DPI-1047: Cannot locate ... "libaio.so.1: cannot open shared object file"'),
        None,
    )
    assert err.exit_code == 4 and "libaio" in err.hint


def test_classify_short_password_does_not_mangle_text():
    err = oracle.classify(Exception("ORA-12541: TNS:no listener at path"), password="p")
    assert "path" in err.message


def test_relative_client_dir_resolves_next_to_script(fake_driver, env):
    env |= {"ORACLE_MODE": "thick", "ORACLE_CLIENT_LIB_DIR": "./instantclient"}
    oracle.main([], driver=fake_driver, environ=env)
    lib_dir = fake_driver.init_calls[0]["lib_dir"]
    assert Path(lib_dir).is_absolute() and Path(lib_dir).parent == Path(oracle.__file__).parent


def test_load_env_later_lines_override_earlier_ones(tmp_path):
    p = tmp_path / ".env"
    p.write_text("ORACLE_MODE=\nORACLE_MODE=thick\n")
    env = {}
    oracle.load_env(p, env)
    assert env == {"ORACLE_MODE": "thick"}
    env = {"ORACLE_MODE": "thin"}
    oracle.load_env(p, env)
    assert env == {"ORACLE_MODE": "thin"}  # the real environment still wins


@pytest.mark.parametrize(
    ("dsn", "endpoints"),
    [
        ("h1,h2:1522/svc", [("h1", 1522), ("h2", 1522)]),
        ("h1:1521,h2:1522/svc", [("h1", 1521), ("h2", 1522)]),
        ("tcps://h1/svc", [("h1", 1521)]),
        ("PROD", []),
        (
            "(DESCRIPTION=(ADDRESS_LIST=(ADDRESS=(PROTOCOL=TCP)(HOST=a)(PORT=1521))"
            "(ADDRESS=(PROTOCOL=TCP)(HOST=b)(PORT=1522)))(CONNECT_DATA=(SERVICE_NAME=s)))",
            [("a", 1521), ("b", 1522)],
        ),
    ],
)
def test_dsn_endpoints_multi_host(dsn, endpoints):
    s = oracle.read_settings({"ORACLE_USER": "u", "ORACLE_PASSWORD": "p", "ORACLE_DSN": dsn})
    assert list(s.endpoints) == endpoints


def test_multi_host_precheck_passes_when_one_host_answers(fake_driver, env, monkeypatch, capsys):
    def connect(address, timeout):
        if address[0] == "dead":
            raise ConnectionRefusedError
        return _Closable()

    monkeypatch.setattr(oracle.socket, "create_connection", connect)
    env["ORACLE_DSN"] = "dead,live:1521/svc"
    assert oracle.main([], driver=fake_driver, environ=env) == 0
    assert "dead:1521 is not reachable" in capsys.readouterr().err
