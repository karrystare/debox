"""``debox db`` against PostgreSQL through the CLI (which uses the Dispatcher)."""

import json

from debox.cli import main
from debox.contracts import ExecutionResult


def run_cli(capsys, monkeypatch, password, *argv):
    monkeypatch.setenv("DEBOX_POSTGRES_PASSWORD", password)
    code = main(list(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_test_connection_json_is_a_valid_result(capsys, monkeypatch, postgres_fixture):
    host_port, database = postgres_fixture.rsplit("/", 1)
    host, port = host_port.split(":")
    code, out, _ = run_cli(
        capsys,
        monkeypatch,
        "debox_reader_pw",
        "--json",
        "db",
        "test-connection",
        "--platform",
        "postgres",
        "--host",
        host,
        "--port",
        port,
        "--database",
        database,
        "--user",
        "debox_reader",
    )
    assert code == 0, out
    result = ExecutionResult.from_json(out)
    assert result.tool == "db.connection_test"
    assert result.status.value == "success"
    assert result.target.catalog == database
    assert "debox_reader_pw" not in out


def test_wrong_password_exits_with_permission(capsys, monkeypatch, postgres_fixture):
    code, out, err = run_cli(
        capsys,
        monkeypatch,
        "wrong-pw-123",
        "db",
        "test-connection",
        "--platform",
        "postgres",
        "--dsn",
        postgres_fixture,
        "--user",
        "debox_reader",
    )
    assert code == 3
    assert "error: 28P01: login stage failed" in err
    assert "wrong-pw-123" not in out + err
    assert [s["name"] for s in json.loads(out)["stages"]][:3] == ["configuration", "dns", "tcp"]


def test_permissions_missing_grant_exits_and_proposes_it(capsys, monkeypatch, postgres_fixture):
    code, out, err = run_cli(
        capsys,
        monkeypatch,
        "debox_reader_pw",
        "db",
        "permissions",
        "--platform",
        "postgres",
        "--dsn",
        postgres_fixture,
        "--user",
        "debox_reader",
        "--table",
        "debox_owner.customers",
        "--table",
        "debox_owner.transactions",
    )
    assert code == 3
    assert json.loads(out)["proposed_grants"] == [
        'GRANT SELECT ON "debox_owner"."transactions" TO "debox_reader";'
    ]
    assert "MISSING_PRIVILEGE: Missing SELECT on debox_owner.transactions" in err
