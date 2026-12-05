import pytest

from debox.modules.database.types.postgres.settings import (
    SettingsError,
    parse_dsn,
    resolve_settings,
)

ENV = {"DEBOX_POSTGRES_PASSWORD": "s3cret-pw"}


@pytest.mark.parametrize(
    ("dsn", "expected"),
    [
        ("db.example.com:6432/sales", ("db.example.com", 6432, "sales")),
        ("db.example.com/sales", ("db.example.com", 5432, "sales")),
        ("[::1]:5433/debox", ("::1", 5433, "debox")),
    ],
)
def test_parse_dsn(dsn, expected):
    assert parse_dsn(dsn) == expected


@pytest.mark.parametrize(
    "dsn",
    [
        "postgresql://scott:s3cret-pw@db/sales",
        "postgres://db/sales",
        "scott:s3cret-pw@db/sales",
        "host=db dbname=sales password=s3cret-pw",
        "db:5432/sales?password=s3cret-pw",
        "db:5432",
        "db:99999/sales",
    ],
)
def test_dsn_refuses_uris_credentials_and_options_without_echoing_them(dsn):
    with pytest.raises(SettingsError) as info:
        parse_dsn(dsn)
    assert "s3cret-pw" not in str(info.value)


def test_host_flags_build_the_target_and_hide_the_password():
    settings = resolve_settings(host="db", port=6432, database="sales", user="scott", environ=ENV)
    assert (settings.host, settings.port, settings.database) == ("db", 6432, "sales")
    assert "s3cret-pw" not in repr(settings)
    assert settings.target() == {
        "platform": "postgres",
        "user": "scott",
        "host": "db",
        "port": 6432,
        "database": "sales",
    }
    target = settings.result_target()
    assert (target.platform, target.catalog, target.user) == ("postgres", "sales", "scott")
    params = settings.connect_params()
    assert params["dbname"] == "sales" and params["autocommit"] is True
    assert "default_transaction_read_only=on" in params["options"]


def test_environment_fallbacks_and_vault_secret():
    env = {"DEBOX_POSTGRES_DSN": "db/sales", "DEBOX_POSTGRES_USER": "scott", **ENV}
    settings = resolve_settings(environ=env)
    assert (settings.host, settings.database, settings.user) == ("db", "sales", "scott")
    assert settings.password == "s3cret-pw"
    assert resolve_settings(environ=env, password="from-vault").password == "from-vault"


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"dsn": "db/sales", "host": "db"}, "not both"),
        ({"host": "db"}, "--database is required"),
        ({}, "No database given"),
        ({"dsn": "db/sales"}, "No user given"),
        ({"dsn": "db/sales", "user": "u", "connect_timeout": 0}, "--timeout"),
    ],
)
def test_invalid_settings(kwargs, message):
    with pytest.raises(SettingsError, match=message):
        resolve_settings(environ=ENV, **kwargs)


def test_missing_password_without_a_terminal():
    with pytest.raises(SettingsError, match="DEBOX_POSTGRES_PASSWORD"):
        resolve_settings(dsn="db/sales", user="u", environ={}, prompt=False)
