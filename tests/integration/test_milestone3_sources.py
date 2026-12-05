"""Milestone 3 source acceptance: needs the SFTP and Oracle fixtures (both, or skipped).

SFTP fetch of a zip → file.unpack → ingest its Excel and JSON members → ws.attach → a
join gives the expected rows; db.dump of DEBOX_OWNER → ws.attach --as-schema → counts
match the source; every file of the run is found by storage.search under its scope; and
no bound secret appears anywhere under DEBOX_HOME.
"""

from __future__ import annotations

import io
import json
import os
import socket
import uuid
import zipfile

import pytest

import debox
from debox.contracts import Status
from debox.modules.transfer.types import sftp as sftp_module

pytestmark = [pytest.mark.integration, pytest.mark.sftp, pytest.mark.oracle]
paramiko = pytest.importorskip("paramiko")
openpyxl = pytest.importorskip("openpyxl")
oracledb = pytest.importorskip("oracledb")
SFTP_PW, ORACLE_PW = "debox_sftp_pw", "debox_owner_pw"


def workbook() -> bytes:
    wb = openpyxl.Workbook()
    ws = wb.active
    for row in (["customer_id", "segment"], [1, "retail"], [2, "corporate"], [3, "retail"]):
        ws.append(row)
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


@pytest.fixture
def env(tmp_path, monkeypatch):
    sftp, dsn = os.environ.get("DEBOX_TEST_SFTP"), os.environ.get("DEBOX_TEST_ORACLE_DSN")
    if not (sftp and dsn):
        pytest.skip("needs DEBOX_TEST_SFTP and DEBOX_TEST_ORACLE_DSN")
    host, _, port = sftp.partition(":")
    transport = paramiko.Transport(socket.create_connection((host, int(port)), timeout=10))
    transport.start_client(timeout=10)
    fingerprint = sftp_module.fingerprint(transport.get_remote_server_key().asbytes())
    transport.auth_password("debox", SFTP_PW)
    client = paramiko.SFTPClient.from_transport(transport)
    folder = f"/upload/m3-{uuid.uuid4().hex[:8]}"
    client.mkdir(folder)
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("batch/segments.xlsx", workbook())
        z.writestr(
            "batch/balances.json",
            json.dumps(
                {
                    "data": [
                        {"customer_id": 1, "balance": 10.50},
                        {"customer_id": 2, "balance": 99},
                        {"customer_id": 3, "balance": 0.01},
                    ]
                }
            ),
        )
    with client.open(f"{folder}/batch.zip", "wb") as fh:
        fh.write(archive.getvalue())
    client.close()
    transport.close()
    monkeypatch.setattr(sftp_module, "KNOWN_HOSTS", tmp_path / "known_hosts")
    monkeypatch.setenv("DEBOX_M3_SFTP_PW", SFTP_PW)
    monkeypatch.setenv("DEBOX_ORACLE_PASSWORD", ORACLE_PW)
    home = tmp_path / "home"

    def run(operation, **params):
        out = debox.run(operation, params, settings={"home": str(home)})
        assert out.result.status is Status.SUCCESS, (operation, out.result.errors)
        return out

    run.home, run.dsn = home, dsn
    run.sftp = {
        "platform": "sftp",
        "host": host,
        "port": int(port),
        "user": "debox",
        "password_env": "DEBOX_M3_SFTP_PW",
        "base_dir": folder,
        "host_key_sha256": fingerprint,
    }
    return run


def test_milestone3_sources(env):
    fetched = env("transfer.fetch", **env.sftp, pattern="*.zip", scope="m3")
    assert [f["path"] for f in fetched.report["fetched"]] == ["batch.zip"]
    unpacked = env("file.unpack", scope="m3", path="batch.zip")
    assert unpacked.report["scope"] == "m3/batch"
    env("file.ingest", scope="m3/batch", path="batch/segments.xlsx", dataset="m3.segments")
    env(
        "file.ingest",
        scope="m3/batch",
        path="batch/balances.json",
        dataset="m3.balances",
        options={"record_path": "data"},
    )
    env("ws.create", workspace="m3")
    env("ws.attach", workspace="m3", dataset="m3.segments", **{"as": "segments"})
    env("ws.attach", workspace="m3", dataset="m3.balances", **{"as": "balances"})
    joined = env(
        "ws.sql",
        workspace="m3",
        sql=(
            "SELECT s.segment, sum(b.balance) AS total FROM segments s JOIN balances b "
            "USING (customer_id) GROUP BY s.segment ORDER BY s.segment"
        ),
    )
    assert [(r["segment"], str(r["total"])) for r in joined.report["rows"]] == [
        ("corporate", "99.00"),
        ("retail", "10.51"),
    ]

    dump = env("db.dump", platform="oracle", dsn=env.dsn, user="debox_owner", schema="debox_owner")
    env("ws.attach", workspace="m3", scope=dump.report["scope"], as_schema="owner")
    with oracledb.connect(user="debox_owner", password=ORACLE_PW, dsn=env.dsn) as conn:
        for table in dump.report["tables"]:
            source = conn.cursor().execute(f'SELECT count(*) FROM "{table["table"]}"').fetchone()
            got = env(
                "ws.sql",
                workspace="m3",
                sql=f"SELECT count(*) AS n FROM owner.{table['table'].lower()}",
            )
            assert got.report["rows"] == [{"n": source[0]}], table["table"]

    found = env("storage.search", scope="m3", name="*")
    names = {(h["scope"], h["path"]) for h in found.report["files"]}
    assert names == {
        ("m3", "batch.zip"),
        ("m3", "fetched.jsonl"),
        ("m3", "batch/batch/segments.xlsx"),
        ("m3", "batch/batch/balances.json"),
    }

    for secret in (SFTP_PW, ORACLE_PW, "debox_reader_pw"):
        leaks = [
            p for p in env.home.rglob("*") if p.is_file() and secret.encode() in p.read_bytes()
        ]
        assert leaks == [], secret
