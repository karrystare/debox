"""snowflake tool tests: the shared DB-API checks and its own settings."""

from __future__ import annotations

import pytest

from sql_checks import (  # noqa: F401 (pytest collects the shared checks here)
    driver_kwargs,
    test_denied_probe_is_not_visible,
    test_missing_and_placeholder_settings_exit_2,
    test_missing_driver_exit_4,
    test_ok_with_all_probes,
    test_rules,
    test_secret_scrubbed_from_driver_errors,
    tool_fixtures,
)
from tool_checks import SECRET
from tool_harness import Recorder, isolate, load_script, run_json

SPEC = {
    "env": {
        "SNOWFLAKE_ACCOUNT": "org-acct",
        "SNOWFLAKE_USER": "u",
        "SNOWFLAKE_PASSWORD": SECRET,
    },
    "module": "snowflake.connector",
    "rules": [
        (
            "250001 (08001): Failed to connect to DB: 390100 (08004): Incorrect username or "
            "password was specified.",
            "AUTH_FAILED",
            3,
        ),
        ("390422 (08004): IP 1.2.3.4 is not allowed to access Snowflake.", "NETWORK_POLICY", 3),
        (
            "390189 (08004): Role 'X' specified in the connect string does not exist or not "
            "authorized.",
            "BAD_ROLE",
            3,
        ),
        ("394108: MFA with TOTP is required.", "NEEDS_MFA", 4),
        (
            "250001: Could not connect to Snowflake backend after 2 attempt(s).",
            "CANNOT_CONNECT",
            1,
        ),
    ],
    "probe": ("current_secondary_roles", "003001 (42501): Insufficient privileges"),
}
MODULE = load_script("snowflake")
tool, rule = tool_fixtures("snowflake", SPEC)


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({}, {"password": SECRET}),
        (
            {"SNOWFLAKE_AUTH": "pat", "SNOWFLAKE_TOKEN": "tok-1234"},
            {"authenticator": "PROGRAMMATIC_ACCESS_TOKEN", "token": "tok-1234"},
        ),
        ({"SNOWFLAKE_AUTH": "oauth", "SNOWFLAKE_TOKEN": "tok-1234"}, {"authenticator": "oauth"}),
    ],
)
def test_snowflake_auth_modes(change, expected, monkeypatch, tmp_path):
    sf = MODULE
    isolate(monkeypatch, sf, tmp_path)
    _, kwargs = driver_kwargs(sf, {**SPEC["env"], **change})
    assert expected.items() <= kwargs.items() and not any(k.startswith("_") for k in kwargs)


def test_snowflake_keypair_needs_file(monkeypatch, tmp_path):
    sf = MODULE
    isolate(monkeypatch, sf, tmp_path)
    env = {**SPEC["env"], "SNOWFLAKE_AUTH": "keypair"}
    assert run_json(sf, env, Recorder())[1]["error"]["code"] == "MISSING_SETTING"
