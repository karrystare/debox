"""ClickHouse tool tests."""

from __future__ import annotations

import types

import pytest

from tool_checks import SECRET
from tool_harness import isolate, load_script, run_json

ch = load_script("clickhouse")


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
