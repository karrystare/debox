import json

import pytest

from debox.cli import main


@pytest.fixture(autouse=True)
def no_oracle_env(monkeypatch):
    for var in ("DEBOX_ORACLE_DSN", "DEBOX_ORACLE_USER", "DEBOX_ORACLE_PASSWORD"):
        monkeypatch.delenv(var, raising=False)


def test_operations_lists_database_handlers_and_platforms(capsys):
    assert main(["operations"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert {"db.connection_test", "db.permissions"} <= set(report["operations"])
    assert not any(op.startswith("oracle.") for op in report["operations"])
    assert report["platforms"]["oracle"] == [
        "connection_test",
        "permissions",
        "catalog",
        "extract",
        "ddl",
    ]


def test_missing_settings_is_invalid_input_with_structured_result(capsys):
    assert main(["db", "test-connection", "--platform", "oracle", "--json"]) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["tool"] == "db.connection_test"
    assert result["status"] == "failed"
    assert result["errors"][0]["code"] == "INVALID_SETTINGS"
    assert result["errors"][0]["category"] == "invalid_input"


def test_json_flag_works_before_the_subcommand(capsys):
    assert main(["--json", "db", "test-connection", "--platform", "oracle"]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "failed"


def test_bad_table_name_is_rejected_before_connecting(capsys, monkeypatch):
    monkeypatch.setenv("DEBOX_ORACLE_PASSWORD", "unused")
    argv = ["db", "permissions", "--platform", "oracle", "--dsn", "db/svc", "--user", "u"]
    argv += ["--table", "a;b", "--json"]
    assert main(argv) == 2
    assert json.loads(capsys.readouterr().out)["errors"][0]["code"] == "INVALID_REQUIREMENT"


def test_password_flag_does_not_exist(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["db", "test-connection", "--platform", "oracle", "--password", "x"])
    assert exc.value.code == 2
    assert "unrecognized arguments" in capsys.readouterr().err


def test_platform_is_required_without_a_profile(capsys):
    assert main(["db", "test-connection", "--dsn", "db/svc", "--json"]) == 2
    assert json.loads(capsys.readouterr().out)["errors"][0]["code"] == "PLATFORM_REQUIRED"


def test_unknown_platform_is_unsupported(capsys):
    assert main(["db", "test-connection", "--platform", "db2", "--json"]) == 4
    assert json.loads(capsys.readouterr().out)["errors"][0]["code"] == "UNKNOWN_PLATFORM"


def test_oracle_command_group_is_gone(capsys):
    with pytest.raises(SystemExit):
        main(["oracle", "test-connection"])


def test_postgres_is_listed_without_ddl(capsys):
    assert main(["operations"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["platforms"]["postgres"] == [
        "connection_test",
        "permissions",
        "catalog",
        "extract",
    ]


def test_database_flag_is_a_postgres_param(capsys, monkeypatch):
    monkeypatch.delenv("DEBOX_POSTGRES_PASSWORD", raising=False)
    base = ["db", "test-connection", "--host", "db", "--database", "sales", "--user", "u"]
    # Accepted for postgres: it fails later, for the missing password.
    assert main([*base, "--platform", "postgres", "--json"]) == 2
    error = json.loads(capsys.readouterr().out)["errors"][0]
    assert error["code"] == "INVALID_SETTINGS"
    assert "DEBOX_POSTGRES_PASSWORD" in error["message"]
    # Not an Oracle param.
    assert main([*base, "--platform", "oracle", "--json"]) == 2
    assert json.loads(capsys.readouterr().out)["errors"][0]["code"] == "UNKNOWN_PARAMS"


def test_postgres_ddl_is_unsupported(capsys):
    argv = ["db", "ddl", "--platform", "postgres", "--dsn", "db/sales", "--user", "u", "--json"]
    assert main(argv) == 4
    assert json.loads(capsys.readouterr().out)["status"] == "failed"
