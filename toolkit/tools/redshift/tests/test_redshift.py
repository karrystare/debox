"""redshift tool tests: the shared DB-API checks and its own settings."""

from __future__ import annotations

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
from tool_harness import isolate, load_script

SPEC = {
    "env": {"REDSHIFT_HOST": "h", "REDSHIFT_USER": "u", "REDSHIFT_PASSWORD": SECRET},
    "module": "redshift_connector",
    "rules": [
        (
            "{'S': 'FATAL', 'C': '28000', 'M': 'password authentication failed for user'}",
            "AUTH_FAILED",
            3,
        ),
        (
            "{'S': 'FATAL', 'C': '3D000', 'M': 'database \"x\" does not exist'}",
            "NO_DATABASE",
            2,
        ),
        ("InterfaceError: communication error: timed out", "CANNOT_CONNECT", 1),
    ],
    "probe": ("svv_user_grants", "permission denied for relation svv_user_grants"),
}
MODULE = load_script("redshift")
tool, rule = tool_fixtures("redshift", SPEC)


def test_redshift_iam_settings(monkeypatch, tmp_path):
    rs = MODULE
    isolate(monkeypatch, rs, tmp_path)
    env = {
        "REDSHIFT_HOST": "h",
        "REDSHIFT_USER": "u",
        "REDSHIFT_AUTH": "iam",
        "REDSHIFT_WORKGROUP": "wg",
        "REDSHIFT_REGION": "eu-west-1",
        "REDSHIFT_SECRET_ACCESS_KEY": SECRET,
        "REDSHIFT_ACCESS_KEY_ID": "AKIA",
    }
    _, kwargs = driver_kwargs(rs, env)
    assert kwargs["iam"] and kwargs["is_serverless"] and kwargs["serverless_work_group"] == "wg"
    assert kwargs["sslmode"] == "verify-full" and "password" not in kwargs
