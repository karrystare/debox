"""Shared checks for the DB-API tools: settings errors, rules, scrubbing, denied probes."""

from __future__ import annotations

import sys
import types

import pytest

from tool_harness import Recorder, isolate, load_script, run_json

SECRET = "s3cret#pw x"

# tool -> (base env, the driver module name, [(driver error text, code, exit code)], a probe
# query fragment and a "denied" error for it)
SPECS: dict[str, dict] = {
    "db2": {
        "env": {"DB2_HOST": "h", "DB2_DATABASE": "d", "DB2_USER": "u", "DB2_PASSWORD": SECRET},
        "module": "ibm_db_dbi",
        "rules": [
            (
                'SQL30082N Security processing failed with reason "24" ("USERNAME AND/OR '
                'PASSWORD INVALID").',
                "AUTH_FAILED",
                3,
            ),
            (
                'SQL30082N Security processing failed with reason "1" ("PASSWORD EXPIRED").',
                "PASSWORD_EXPIRED",
                3,
            ),
            (
                'SQL30082N Security processing failed with reason "19" ("USERID DISABLED or '
                'RESTRICTED").',
                "ACCOUNT_DISABLED",
                3,
            ),
            (
                'SQL1013N The database alias name or database name "X" could not be found.',
                "NO_DATABASE",
                2,
            ),
            ('SQL30081N A communication error has been detected. ... "110"', "TIMEOUT", 1),
            ("SQL30081N A communication error has been detected.", "COMM_ERROR", 1),
            ('SQL1060N User "U" does not have the CONNECT privilege.', "NO_CONNECT", 3),
        ],
        "probe": ("syscat.roleauth", 'SQL0551N "U" does not have the required authorization'),
    },
    "snowflake": {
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
    },
    "hana": {
        "env": {"HANA_HOST": "h", "HANA_PORT": "30015", "HANA_USER": "u", "HANA_PASSWORD": SECRET},
        "module": "hdbcli.dbapi",
        "rules": [
            ("(10, 'authentication failed')", "AUTH_FAILED", 3),
            ("(414, 'user is locked; try again later')", "ACCOUNT_LOCKED", 3),
            (
                "(-10709, 'Connection failed (RTE:[89006] System call connect failed)')",
                "CANNOT_CONNECT",
                1,
            ),
            ("only secure connections are allowed", "NEEDS_TLS", 2),
        ],
        "probe": ("granted_roles", "(258, 'insufficient privilege: Not authorized')"),
    },
    "teradata": {
        "env": {"TERADATA_HOST": "h", "TERADATA_USER": "u", "TERADATA_PASSWORD": SECRET},
        "module": "teradatasql",
        "rules": [
            ("[Error 8017] The UserId, Password or Account is invalid.", "AUTH_FAILED", 3),
            ("[Error 3802] Database 'x' does not exist.", "NO_DATABASE", 2),
            (
                "Failed to connect to h:1025: dial tcp: connect: connection refused",
                "CANNOT_CONNECT",
                1,
            ),
        ],
        "probe": ("RoleMembersV", "[Error 3523] The user does not have SELECT access"),
    },
    "redshift": {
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
    },
    "vertica": {
        "env": {
            "VERTICA_HOST": "h",
            "VERTICA_DATABASE": "d",
            "VERTICA_USER": "u",
            "VERTICA_PASSWORD": SECRET,
        },
        "module": "vertica_python",
        "rules": [
            (
                "Severity: FATAL, Message: Invalid username or password, Sqlstate: 28000",
                "AUTH_FAILED",
                3,
            ),
            ('Database "x" does not exist', "NO_DATABASE", 2),
            (
                "Failed to establish a connection to the primary server or any backup address.",
                "CANNOT_CONNECT",
                1,
            ),
        ],
        "probe": ("v_catalog.grants", "Permission denied for relation grants"),
    },
    "hiveserver2": {
        "env": {"HIVE_HOST": "h", "HIVE_AUTH": "plain", "HIVE_USER": "u", "HIVE_PASSWORD": SECRET},
        "module": "impala.dbapi",
        "rules": [
            ("Error validating the login", "AUTH_FAILED", 3),
            ("TSocket read 0 bytes", "TRANSPORT_MISMATCH", 2),
            ("Could not connect to any of [('h', 10000)]", "CANNOT_CONNECT", 1),
        ],
        "probe": ("SHOW CURRENT ROLES", "Error: AuthorizationException: not have privileges"),
    },
    "databricks": {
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
    },
}
TOOLS = sorted(SPECS)
MODULES = {tool: load_script(tool) for tool in TOOLS}


@pytest.fixture(params=TOOLS)
def tool(request, monkeypatch, tmp_path):
    module = MODULES[request.param]
    isolate(monkeypatch, module, tmp_path)
    return request.param, module, SPECS[request.param]


def test_ok_with_all_probes(tool):
    _, module, spec = tool
    code, data = run_json(module, spec["env"], Recorder(), "--all")
    assert code == 0 and data["error"] is None
    assert data["info"] or data["permissions"]
    assert SECRET not in str(data)


def test_missing_and_placeholder_settings_exit_2(tool):
    _, module, spec = tool
    first_key = next(iter(spec["env"]))
    code, data = run_json(module, {**spec["env"], first_key: ""}, Recorder())
    assert (code, data["error"]["code"]) == (2, "MISSING_SETTING")
    code, data = run_json(module, {**spec["env"], first_key: "<value>"}, Recorder())
    assert (code, data["error"]["code"]) == (2, "PLACEHOLDER_SETTING")


@pytest.mark.parametrize(
    ("tool_name", "text", "code", "exit_code"),
    [(t, *rule) for t in TOOLS for rule in SPECS[t]["rules"]],
)
def test_rules(tool_name, text, code, exit_code, monkeypatch, tmp_path):
    module, spec = MODULES[tool_name], SPECS[tool_name]
    isolate(monkeypatch, module, tmp_path)
    got_exit, data = run_json(module, spec["env"], Recorder(error=RuntimeError(text)))
    assert (data["error"]["code"], got_exit) == (code, exit_code)
    assert data["error"]["hint"]


def test_secret_scrubbed_from_driver_errors(tool):
    _, module, spec = tool
    code, data = run_json(module, spec["env"], Recorder(error=RuntimeError(f"boom {SECRET}")))
    assert code == 1 and SECRET not in str(data)


def test_denied_probe_is_not_visible(tool):
    _, module, spec = tool
    fragment, text = spec["probe"]
    answers = {fragment: RuntimeError(text)}
    code, data = run_json(module, spec["env"], Recorder(answers=answers), "--all")
    assert code == 0
    assert "not visible" in [i["status"] for i in data["info"] + data["permissions"]]


def test_missing_driver_exit_4(tool, monkeypatch):
    _, module, spec = tool
    monkeypatch.setitem(sys.modules, spec["module"].split(".")[0], None)
    code, data = run_json(module, spec["env"])
    assert (code, data["error"]["code"]) == (4, "DRIVER_MISSING")


# -- tool-specific settings ------------------------------------------------------------


def _kwargs(module, env, *argv):
    driver = Recorder()
    code, data = run_json(module, env, driver, *argv)
    assert code == 0, data["error"]
    return driver.calls[0]


def test_db2_dsn(monkeypatch, tmp_path):
    db2 = MODULES["db2"]
    isolate(monkeypatch, db2, tmp_path)
    args, _ = _kwargs(db2, {**SPECS["db2"]["env"], "DB2_SSL": "1"})
    assert args[0].startswith("DATABASE=d;HOSTNAME=h;PORT=50000;PROTOCOL=TCPIP;")
    assert "SECURITY=SSL" in args[0] and SECRET not in args[0]
    code, data = run_json(db2, {**SPECS["db2"]["env"], "DB2_DATABASE": "d;x=1"}, Recorder())
    assert code == 2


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
    sf = MODULES["snowflake"]
    isolate(monkeypatch, sf, tmp_path)
    _, kwargs = _kwargs(sf, {**SPECS["snowflake"]["env"], **change})
    assert expected.items() <= kwargs.items() and not any(k.startswith("_") for k in kwargs)


def test_snowflake_keypair_needs_file(monkeypatch, tmp_path):
    sf = MODULES["snowflake"]
    isolate(monkeypatch, sf, tmp_path)
    env = {**SPECS["snowflake"]["env"], "SNOWFLAKE_AUTH": "keypair"}
    assert run_json(sf, env, Recorder())[1]["error"]["code"] == "MISSING_SETTING"


def test_redshift_iam_settings(monkeypatch, tmp_path):
    rs = MODULES["redshift"]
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
    _, kwargs = _kwargs(rs, env)
    assert kwargs["iam"] and kwargs["is_serverless"] and kwargs["serverless_work_group"] == "wg"
    assert kwargs["sslmode"] == "verify-full" and "password" not in kwargs


def test_vertica_backup_nodes(monkeypatch, tmp_path):
    vt = MODULES["vertica"]
    isolate(monkeypatch, vt, tmp_path)
    _, kwargs = _kwargs(vt, {**SPECS["vertica"]["env"], "VERTICA_HOST": "n1,n2:5434"})
    assert (kwargs["host"], kwargs["port"]) == ("n1", 5433)
    assert kwargs["backup_server_node"] == [("n2", 5434)]


@pytest.mark.parametrize(
    ("change", "mechanism", "user"),
    [
        ({"HIVE_AUTH": "", "HIVE_USER": "", "HIVE_PASSWORD": ""}, "PLAIN", "anonymous"),
        ({"HIVE_AUTH": "nosasl", "HIVE_PASSWORD": ""}, "NOSASL", "u"),
        ({"HIVE_AUTH": "ldap"}, "PLAIN", "u"),
    ],
)
def test_hive_auth_mechanisms(change, mechanism, user, monkeypatch, tmp_path):
    hv = MODULES["hiveserver2"]
    isolate(monkeypatch, hv, tmp_path)
    _, kwargs = _kwargs(hv, {**SPECS["hiveserver2"]["env"], **change})
    assert (kwargs["auth_mechanism"], kwargs["user"]) == (mechanism, user)


def test_databricks_oauth_token_is_scrubbed(monkeypatch, tmp_path):
    dbx = MODULES["databricks"]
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


def test_hana_tls_settings(monkeypatch, tmp_path):
    hana = MODULES["hana"]
    isolate(monkeypatch, hana, tmp_path)
    env = {**SPECS["hana"]["env"], "HANA_ENCRYPT": "1", "HANA_VALIDATE_CERT": "0"}
    driver = Recorder()
    code, data = run_json(hana, env, driver)
    kwargs = driver.calls[0][1]
    assert (kwargs["encrypt"], kwargs["sslValidateCertificate"]) == ("true", "false")
    assert data["warnings"]


def test_teradata_settings_are_strings(monkeypatch, tmp_path):
    td = MODULES["teradata"]
    isolate(monkeypatch, td, tmp_path)
    _, kwargs = _kwargs(td, {**SPECS["teradata"]["env"], "TERADATA_LOGMECH": "ldap"})
    assert kwargs["logmech"] == "LDAP" and kwargs["dbs_port"] == "1025"
    assert all(isinstance(v, str) for v in kwargs.values())


def test_driver_namespace_is_not_module_type():
    assert isinstance(Recorder(), types.SimpleNamespace)
