from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

pm = load_util("parquetmeta")
duckdb = pytest.importorskip("duckdb")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(pm, "DEFAULT_ENV", tmp_path / "none")


def write(path, rows=1000, options="FORMAT parquet"):
    con = duckdb.connect()
    con.execute(
        f"COPY (SELECT range AS id, 'name ' || range AS name, "
        f"CASE WHEN range % 10 = 0 THEN NULL ELSE range * 1.5 END AS amount "
        f"FROM range({rows})) TO '{path}' ({options})"
    )
    con.close()
    return path


def test_one_file(tmp_path, capsys):
    path = write(tmp_path / "a.parquet")
    code, data, _ = run_util(pm, [str(path)], {}, capsys)
    assert code == 0, data
    result = data["result"]
    assert result["files"] == 1 and result["rows"] == 1000 and result["row_groups"] == 1
    cols = {c["column"]: c for c in result["columns"]}
    assert cols["id"]["min"] == "0" and cols["id"]["max"] == "999"
    assert cols["amount"]["nulls"] == 100 and cols["id"]["codecs"] == ["SNAPPY"]
    assert result["flags"] == []


def test_numeric_max_across_row_groups():
    chunks = [
        {"path_in_schema": "n", "type": "INT64", "stats_min_value": "9", "stats_max_value": "9",
         "stats_null_count": 0, "compression": "ZSTD", "encodings": "PLAIN",
         "total_compressed_size": 10, "total_uncompressed_size": 20},
        {"path_in_schema": "n", "type": "INT64", "stats_min_value": "10",
         "stats_max_value": "10", "stats_null_count": None, "compression": "ZSTD",
         "encodings": "PLAIN, RLE", "total_compressed_size": 10, "total_uncompressed_size": 20},
    ]  # fmt: skip
    (col,) = pm.summarize_columns(chunks)
    assert col["min"] == "9" and col["max"] == "10" and col["nulls"] is None
    assert col["encodings"] == ["PLAIN", "RLE"] and col["ratio"] == 2.0


def test_tiny_files_and_uncompressed(tmp_path, capsys):
    for i in range(3):
        write(tmp_path / f"part-{i}.parquet", 50, "FORMAT parquet, COMPRESSION uncompressed")
    code, data, _ = run_util(pm, [str(tmp_path / "part-*.parquet")], {}, capsys)
    assert code == 0, data
    flags = " | ".join(data["result"]["flags"])
    assert "tiny files: 3 files" in flags and "uncompressed columns: id, name, amount" in flags
    assert data["result"]["rows"] == 150 and data["warnings"]


def test_row_group_skew():
    files = [{"file_size_bytes": 1, "num_row_groups": 3}]
    chunks = [{"file_name": "f", "row_group_id": i, "row_group_num_rows": n,
               "row_group_bytes": 10 * pm.MIB} for i, n in enumerate((100, 100, 1000))]  # fmt: skip
    flags = pm.find_flags(files, chunks, [], 32)
    assert flags == ["row-group skew: the largest row group has over 4x the median rows"]


def test_no_stats_is_flagged_not_an_error():
    chunks = [{"path_in_schema": "blob", "type": "BYTE_ARRAY", "stats_min_value": None,
               "stats_max_value": None, "stats_null_count": None, "compression": "SNAPPY",
               "encodings": "PLAIN", "total_compressed_size": 5,
               "total_uncompressed_size": 5}]  # fmt: skip
    columns = pm.summarize_columns(chunks)
    assert columns[0]["stats"] is False
    files = [{"file_size_bytes": 1, "num_row_groups": 1}]
    groups = [{"file_name": "f", "row_group_id": 0, "row_group_num_rows": 1,
               "row_group_bytes": 1}]  # fmt: skip
    assert pm.find_flags(files, groups, columns, 32) == [
        "no statistics (no min/max skipping): blob"
    ]


def test_not_parquet_and_missing(tmp_path, capsys):
    bad = tmp_path / "x.parquet"
    bad.write_text("id\n1\n", encoding="utf-8")
    code, data, _ = run_util(pm, [str(bad)], {}, capsys)
    assert code == 2 and data["error"]["code"] == "NOT_PARQUET"
    code, data, _ = run_util(pm, [str(tmp_path / "none.parquet")], {}, capsys)
    assert code == 2 and data["error"]["code"] == "FILE_NOT_FOUND"
    assert run_util(pm, [], {}, capsys)[1]["error"]["code"] == "MISSING_INPUT"
