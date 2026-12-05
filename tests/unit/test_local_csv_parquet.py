"""``local`` transport, CSV and Parquet readers through the Dispatcher."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from debox.contracts import DatasetManifest, Status
from debox.handlers import build_dispatcher
from debox.modules.database import AdapterRegistry
from debox.storage import StorageProvider

pa = pytest.importorskip("pyarrow")
pq = pytest.importorskip("pyarrow.parquet")
pytest.importorskip("duckdb")


@pytest.fixture
def run(tmp_path):
    home = tmp_path / "home"

    def run(operation, **params):
        with build_dispatcher(
            {"home": str(home)}, adapters=AdapterRegistry([]), storage=StorageProvider(home)
        ) as d:
            return d.dispatch(operation, params)

    run.home = home
    return run


@pytest.fixture
def source(tmp_path):
    folder = tmp_path / "source"
    (folder / "sub").mkdir(parents=True)
    (folder / "codes.csv").write_text(
        "code;amount;day\n001;1.50;2026-01-02\n010;2;2026-01-03\n", encoding="utf-8"
    )
    (folder / "sub" / "names.csv").write_bytes("id,name\n1,Trương Văn Đô\n".encode("cp1258"))
    (folder / "notes.txt").write_text("not data")
    return folder


def ok(out):
    assert out.result.status is Status.SUCCESS, out.result.errors
    return out


def test_local_fetch_copies_and_leaves_originals(run, source):
    before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in source.rglob("*") if p.is_file()}
    out = ok(
        run(
            "transfer.fetch", platform="local", location=str(source), pattern="*.csv", scope="inbox"
        )
    )
    assert [f["path"] for f in out.report["fetched"]] == ["codes.csv", "sub/names.csv"]
    assert (run.home / "files/inbox/sub/names.csv").read_bytes() == (
        source / "sub/names.csv"
    ).read_bytes()
    assert before == {
        p: (p.read_bytes(), p.stat().st_mtime_ns) for p in source.rglob("*") if p.is_file()
    }
    again = ok(
        run(
            "transfer.fetch",
            platform="local",
            location=str(source),
            pattern="*.csv",
            scope="inbox",
            skip_fetched=True,
        )
    )
    assert again.report["skipped"] == ["codes.csv", "sub/names.csv"]
    listed = ok(run("transfer.list", platform="local", base_dir=str(source), pattern="sub/*"))
    assert [e["name"] for e in listed.report["entries"]] == ["sub/names.csv"]


def fetched(run, source):
    ok(run("transfer.fetch", platform="local", location=str(source), scope="inbox"))


def test_csv_dialect_leading_zeros_and_types(run, source):
    fetched(run, source)
    out = ok(run("file.inspect", scope="inbox", path="codes.csv"))
    assert (out.report["delimiter"], out.report["header"], out.report["encoding"]) == (
        ";",
        True,
        "utf-8",
    )
    types = {c["name"]: c["type"] for c in out.report["columns"]}
    assert types["code"] == "VARCHAR" and types["day"] == "DATE"
    assert [r["code"] for r in out.report["sample"]] == ["001", "010"]
    out = ok(
        run(
            "file.ingest",
            scope="inbox",
            path="codes.csv",
            dataset="codes",
            options={"schema": {"amount": "DECIMAL(10,2)"}},
        )
    )
    table = pq.read_table(Path(out.report["path"]) / "part-0000.parquet")
    assert str(table.schema.field("amount").type) == "decimal128(10, 2)"
    assert table.column("code").to_pylist() == ["001", "010"]


def test_csv_encoding_is_reported_never_silent(run, source):
    fetched(run, source)
    out = ok(run("file.inspect", scope="inbox", path="sub/names.csv"))
    assert out.report["encoding"] == "cp1258"
    assert [w.code for w in out.result.warnings] == ["ENCODING_ASSUMED"]
    assert out.report["sample"] == [{"id": 1, "name": "Trương Văn Đô"}]
    bom = run.home / "files/inbox/bom.csv"
    bom.write_bytes(b"\xef\xbb\xbfa,b\n1,x\n")
    out = ok(run("file.inspect", scope="inbox", path="bom.csv"))
    assert (out.report["encoding"], out.result.warnings) == ("utf-8-sig", ())
    assert out.report["sample"] == [{"a": 1, "b": "x"}]


def test_csv_cast_failure_and_header_only(run, source):
    fetched(run, source)
    out = run(
        "file.ingest",
        scope="inbox",
        path="codes.csv",
        dataset="codes",
        options={"schema": {"code": "INTEGER", "day": "INTEGER"}},
    )
    assert out.result.errors[0].code == "CSV_CAST_FAILED"
    (run.home / "files/inbox/empty.csv").write_text("a,b\n")
    out = ok(
        run(
            "file.ingest",
            scope="inbox",
            path="empty.csv",
            dataset="empty",
            options={"header": True},
        )
    )
    assert out.report["rows"] == 0


def test_parquet_footer_and_zero_copy_ingest(run, tmp_path):
    folder = tmp_path / "pq"
    folder.mkdir()
    pq.write_table(
        pa.table({"id": pa.array([1, 2, 3], pa.int64())}), folder / "a.parquet", row_group_size=2
    )
    fetched(run, folder)
    out = ok(run("file.inspect", scope="inbox", path="a.parquet"))
    assert (out.report["rows"], [g["rows"] for g in out.report["row_groups"]]) == (3, [2, 1])
    bad = run(
        "file.ingest",
        scope="inbox",
        path="a.parquet",
        dataset="ids",
        options={"expected_schema": {"id": "string"}},
    )
    assert bad.result.errors[0].code == "SCHEMA_MISMATCH"
    out = ok(
        run(
            "file.ingest",
            scope="inbox",
            path="a.parquet",
            dataset="ids",
            options={"expected_schema": {"id": "int64"}},
        )
    )
    published = Path(out.report["path"]) / "part-0000.parquet"
    original = run.home / "files/inbox/a.parquet"
    assert os.stat(published).st_ino == os.stat(original).st_ino  # same volume: hard link
    manifest = DatasetManifest.load(Path(out.report["path"]) / "manifest.json")
    assert manifest.row_count == 3
    assert manifest.source.files["inputs"][0]["sha256"] == manifest.files[0].sha256
