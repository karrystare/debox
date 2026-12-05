"""databricks tool tests: the shared DB-API checks and its own settings."""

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
from tool_harness import Recorder, isolate, load_script, run_json

SPEC = {
    "env": {
        "DATABRICKS_HOST": "adb-1.azuredatabricks.net",
        "DATABRICKS_HTTP_PATH": "/sql/1.0/warehouses/x",
        "DATABRICKS_TOKEN": SECRET,
    },
    "module": "databricks.sql",
    "rules": [
        ("Error during request to server: : Invalid access token. 403", "AUTH_FAILED", 3),
        ("PERMISSION_DENIED: User does not have CAN_USE on warehouse", "NO_PERMISSION", 3),
        ("RESOURCE_DOES_NOT_EXIST: warehouse does not exist", "BAD_HTTP_PATH", 2),
    ],
    "probe": ("SHOW CATALOGS", "PERMISSION_DENIED: no USE CATALOG"),
}
MODULE = load_script("databricks")
tool, rule = tool_fixtures("databricks", SPEC)


def test_databricks_oauth_token_is_scrubbed(monkeypatch, tmp_path):
    dbx = MODULE
    isolate(monkeypatch, dbx, tmp_path)
    monkeypatch.setattr(dbx, "oauth_token", lambda *a: "issued-token-123")
    env = {
        "DATABRICKS_HOST": "https://adb-1.net/",
        "DATABRICKS_HTTP_PATH": "/sql/x",
        "DATABRICKS_AUTH": "oauth",
        "DATABRICKS_CLIENT_ID": "id",
        "DATABRICKS_CLIENT_SECRET": SECRET,
    }
    driver = Recorder(error=RuntimeError("401 for token issued-token-123"))
    code, data = run_json(dbx, env, driver)
    assert code == 3 and "issued-token-123" not in str(data)
    driver = Recorder()
    run_json(dbx, env, driver)
    kwargs = driver.calls[0][1]
    assert kwargs["server_hostname"] == "adb-1.net" and kwargs["access_token"] == "issued-token-123"
