"""Trino, Presto, ClickHouse and BigQuery: their drivers are not plain DB-API modules."""

from __future__ import annotations

import types

import pytest

from tool_harness import FakeConnection, Recorder, isolate, load_script, run_json

SECRET = "s3cret#pw x"
trino = load_script("trino")
presto = load_script("presto")
ch = load_script("clickhouse")
bq = load_script("bigquery")


class Auth(types.SimpleNamespace):
    def __init__(self):
        super().__init__(
            BasicAuthentication=lambda u, p: ("basic", u),
            JWTAuthentication=lambda t: ("jwt",),
            CertificateAuthentication=lambda c, k: ("cert", c, k),
        )


def engine_driver(**kw):
    return types.SimpleNamespace(dbapi=Recorder(**kw), auth=Auth())


@pytest.mark.parametrize(("module", "prefix"), [(trino, "TRINO"), (presto, "PRESTO")])
def test_engine_ok_and_password_needs_https(module, prefix, monkeypatch, tmp_path):
    isolate(monkeypatch, module, tmp_path)
    env = {f"{prefix}_HOST": "h", f"{prefix}_USER": "u", f"{prefix}_CATALOG": "hive"}
    driver = engine_driver()
    code, data = run_json(module, env, driver, "--all")
    assert code == 0 and driver.dbapi.calls[0][1]["catalog"] == "hive"
    env |= {f"{prefix}_AUTH": "password", f"{prefix}_PASSWORD": SECRET}
    assert run_json(module, env, engine_driver())[1]["error"]["code"] == "NEEDS_HTTPS"
    env[f"{prefix}_HTTPS"] = "1"
    driver = engine_driver()
    code, data = run_json(module, env, driver)
    kwargs = driver.dbapi.calls[0][1]
    assert code == 0 and kwargs["auth"] == ("basic", "u") and kwargs["port"] == 443


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        ("HTTP error 401: Unauthorized", "AUTH_FAILED", 3),
        (
            "TrinoUserError(type=USER_ERROR, name=CATALOG_NOT_FOUND, message=\"Catalog 'x' "
            'does not exist")',
            "NO_CATALOG",
            2,
        ),
        ("Access Denied: Cannot access catalog x", "ACCESS_DENIED", 3),
        ("HTTPConnectionPool(host='h', port=8080): Max retries exceeded", "CANNOT_CONNECT", 1),
        ("error 503: SERVER_STARTING_UP", "NOT_READY", 1),
    ],
)
def test_trino_rules(text, code, exit_code, monkeypatch, tmp_path):
    isolate(monkeypatch, trino, tmp_path)
    env = {"TRINO_HOST": "h", "TRINO_USER": "u"}
    got, data = run_json(trino, env, engine_driver(error=RuntimeError(text)))
    assert (data["error"]["code"], got) == (code, exit_code)


def test_trino_cert_auth(monkeypatch, tmp_path):
    isolate(monkeypatch, trino, tmp_path)
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    cert.write_text("c")
    key.write_text("k")
    env = {
        "TRINO_HOST": "h",
        "TRINO_USER": "u",
        "TRINO_AUTH": "cert",
        "TRINO_HTTPS": "1",
        "TRINO_CERT": str(cert),
        "TRINO_KEY": str(key),
        "TRINO_VERIFY": "0",
    }
    driver = engine_driver()
    code, data = run_json(trino, env, driver)
    assert driver.dbapi.calls[0][1]["auth"] == ("cert", str(cert), str(key))
    assert driver.dbapi.calls[0][1]["verify"] is False and data["warnings"]


def test_presto_has_no_jwt(monkeypatch, tmp_path):
    isolate(monkeypatch, presto, tmp_path)
    env = {"PRESTO_HOST": "h", "PRESTO_USER": "u", "PRESTO_AUTH": "jwt"}
    assert run_json(presto, env, engine_driver())[1]["error"]["code"] == "BAD_SETTING"


class Result:
    def __init__(self, rows):
        self.result_rows = rows


class Client:
    server_version = "24.8"

    def __init__(self, answers):
        self.answers = answers
        self.closed = False

    def command(self, sql):
        return 1

    def query(self, sql):
        for key, value in self.answers.items():
            if key in sql:
                if isinstance(value, BaseException):
                    raise value
                return Result(value)
        return Result([("x",)])

    def close(self):
        self.closed = True


class ClickDriver(types.SimpleNamespace):
    def __init__(self, error=None, answers=None):
        super().__init__(__version__="0.8", error=error, answers=answers or {}, calls=[])

    def get_client(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return Client(self.answers)


CH_ENV = {"CLICKHOUSE_HOST": "h", "CLICKHOUSE_PASSWORD": SECRET}


def test_clickhouse_ok_defaults(monkeypatch, tmp_path):
    isolate(monkeypatch, ch, tmp_path)
    driver = ClickDriver(answers={"SHOW GRANTS": RuntimeError("Code: 497. NOT_ENOUGH_PRIVILEGES")})
    code, data = run_json(ch, CH_ENV, driver, "--all")
    kwargs = driver.calls[0]
    assert code == 0 and (kwargs["port"], kwargs["username"], kwargs["secure"]) == (
        8123,
        "default",
        False,
    )
    grants = next(i for i in data["permissions"] if i["name"] == "grants")
    assert grants["status"] == "not visible"
    driver = ClickDriver()
    run_json(ch, {**CH_ENV, "CLICKHOUSE_SECURE": "1"}, driver)
    assert driver.calls[0]["port"] == 8443


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        (
            "Code: 516. DB::Exception: u: Authentication failed (AUTHENTICATION_FAILED)",
            "AUTH_FAILED",
            3,
        ),
        (
            "Code: 81. DB::Exception: Database x does not exist. (UNKNOWN_DATABASE)",
            "NO_DATABASE",
            2,
        ),
        ("Code: 195. IP_ADDRESS_NOT_ALLOWED", "IP_NOT_ALLOWED", 3),
        (
            "('Connection aborted.', RemoteDisconnected('Remote end closed connection'))",
            "NOT_HTTP",
            2,
        ),
        (f"HTTPConnectionPool: Max retries exceeded {SECRET}", "CANNOT_CONNECT", 1),
    ],
)
def test_clickhouse_rules(text, code, exit_code, monkeypatch, tmp_path):
    isolate(monkeypatch, ch, tmp_path)
    got, data = run_json(ch, CH_ENV, ClickDriver(error=RuntimeError(text)))
    assert (data["error"]["code"], got) == (code, exit_code) and SECRET not in str(data)


# -- BigQuery --------------------------------------------------------------------------


class Job:
    location = "EU"
    total_bytes_processed = 0

    def result(self, timeout=None):
        return [(1,)]


class Response:
    status_code = 200

    def raise_for_status(self):
        pass

    def json(self):
        return {"permissions": ["bigquery.jobs.create"]}


class BqClient:
    def __init__(self, project, credentials, location, error=None):
        self.error = error
        self._credentials = credentials or types.SimpleNamespace(
            service_account_email="sa@p.iam.gserviceaccount.com"
        )
        self._http = types.SimpleNamespace(post=lambda *a, **k: Response())

    def query(self, sql, timeout=None):
        if self.error:
            raise self.error
        return Job()

    def list_datasets(self, max_results=None):
        return [types.SimpleNamespace(dataset_id="sales")]

    def close(self):
        pass


def bq_driver(error=None):
    created = []

    def client(**kw):
        created.append(kw)
        return BqClient(error=error, **kw)

    return types.SimpleNamespace(
        bigquery=types.SimpleNamespace(Client=client),
        service_account=types.SimpleNamespace(
            Credentials=types.SimpleNamespace(
                from_service_account_file=lambda path, scopes: types.SimpleNamespace(
                    service_account_email="key@p.iam.gserviceaccount.com"
                )
            )
        ),
        created=created,
    )


def test_bigquery_ok_with_permissions(monkeypatch, tmp_path):
    isolate(monkeypatch, bq, tmp_path)
    key = tmp_path / "key.json"
    key.write_text("{}")
    driver = bq_driver()
    code, data = run_json(
        bq, {"BIGQUERY_PROJECT": "p", "BIGQUERY_CREDENTIALS": str(key)}, driver, "--all"
    )
    assert code == 0 and data["steps"][-2]["detail"] == "key@p.iam.gserviceaccount.com"
    perms = {i["name"]: i["value"] for i in data["permissions"]}
    assert perms["visible_datasets"] == ["sales"]
    assert "bigquery.jobs.create: yes" in perms["project_iam_permissions"]
    assert "bigquery.datasets.create: no" in perms["project_iam_permissions"]


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        (
            "DefaultCredentialsError: Could not automatically determine credentials",
            "NO_CREDENTIALS",
            2,
        ),
        ("RefreshError: ('invalid_grant: Invalid JWT Signature.')", "CREDENTIALS_REJECTED", 3),
        (
            "403 Access Denied: Project p: User does not have bigquery.jobs.create permission",
            "NO_PERMISSION",
            3,
        ),
        (
            "403 BigQuery API has not been used in project 1 before or it is disabled "
            "(accessNotConfigured)",
            "API_DISABLED",
            2,
        ),
        ("404 Not found: Project nope", "NO_PROJECT", 2),
    ],
)
def test_bigquery_rules(text, code, exit_code, monkeypatch, tmp_path):
    isolate(monkeypatch, bq, tmp_path)
    got, data = run_json(bq, {"BIGQUERY_PROJECT": "p"}, bq_driver(error=RuntimeError(text)))
    assert (data["error"]["code"], got) == (code, exit_code)


def test_fake_connection_closes():
    conn = FakeConnection()
    conn.close()
    assert conn.closed
