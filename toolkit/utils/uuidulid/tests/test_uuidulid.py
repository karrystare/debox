from __future__ import annotations

import json
import time
import uuid
from datetime import UTC, datetime

import pytest

from tool_harness import load_util

uu = load_util("uuidulid")


def _run(argv, capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(uu, "DEFAULT_ENV", tmp_path / "none")
    code = uu.main(["--json", *argv], {})
    return code, json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("version", ["1", "4", "6", "7", "8"])
def test_version_and_variant_bits(version, capsys, monkeypatch, tmp_path):
    code, data = _run(["gen", "--v", version, "--count", "20"], capsys, monkeypatch, tmp_path)
    assert code == 0
    for text in data["result"]["values"]:
        value = uuid.UUID(text)
        assert value.version == int(version) and value.variant == uuid.RFC_4122


def test_v3_v5_known_vectors(capsys, monkeypatch, tmp_path):
    _, data = _run(["gen", "--v", "3", "--name", "python.org"], capsys, monkeypatch, tmp_path)
    assert data["result"]["values"] == ["6fa459ea-ee8a-3ca4-894e-db77e160355e"]
    _, data = _run(["gen", "--v", "5", "--name", "python.org"], capsys, monkeypatch, tmp_path)
    assert data["result"]["values"] == ["886313e1-3b8a-5372-9b90-0c9aee199e5d"]
    code, data = _run(["gen", "--v", "5"], capsys, monkeypatch, tmp_path)
    assert code == 2 and data["error"]["code"] == "MISSING_NAME"


@pytest.mark.parametrize("version", ["7", "ulid"])
def test_time_ordered_ids_strictly_increase(version, capsys, monkeypatch, tmp_path):
    _, data = _run(["gen", "--v", version, "--count", "2000"], capsys, monkeypatch, tmp_path)
    values = data["result"]["values"]
    assert len(set(values)) == 2000 and values == sorted(values)


def test_ulid_round_trip_and_time(capsys, monkeypatch, tmp_path):
    before = time.time()
    _, data = _run(["gen", "--v", "ulid"], capsys, monkeypatch, tmp_path)
    value = data["result"]["values"][0]
    assert len(value) == 26
    _, data = _run(["decode", value], capsys, monkeypatch, tmp_path)
    row = data["result"]["decoded"][0]
    stamp = datetime.fromisoformat(row["time"]["utc"].replace("Z", "+00:00")).timestamp()
    assert row["type"] == "ulid" and abs(stamp - before) < 5
    assert uuid.UUID(row["as_uuid"]).int == uu.ulid_to_int(value)


def test_decode_v1_and_v6_time_and_node(capsys, monkeypatch, tmp_path):
    v1 = uuid.uuid1(node=0x0242AC110002)
    v6 = uu.uuid6()
    _, data = _run(["decode", str(v1), "{" + str(v6).upper() + "}"], capsys, monkeypatch, tmp_path)
    r1, r6 = data["result"]["decoded"]
    assert r1["version"] == 1 and r1["node"] == "02:42:ac:11:00:02"
    assert r6["version"] == 6
    for row in (r1, r6):
        stamp = datetime.fromisoformat(row["time"]["utc"].replace("Z", "+00:00"))
        assert abs((stamp - datetime.now(UTC)).total_seconds()) < 5


def test_decode_v7_time_nil_max(capsys, monkeypatch, tmp_path):
    v7 = uu.uuid7(uu.Clock())
    _, data = _run(
        ["decode", str(v7), str(uuid.UUID(int=0)), "ffffffff-ffff-ffff-ffff-ffffffffffff"],
        capsys,
        monkeypatch,
        tmp_path,
    )
    r7, nil, mx = data["result"]["decoded"]
    assert (
        r7["version"] == 7 and "time" in r7 and nil["version"] == "nil" and mx["version"] == "max"
    )


def test_bad_value_exits_2(capsys, monkeypatch, tmp_path):
    code, data = _run(["decode", "not-a-uuid"], capsys, monkeypatch, tmp_path)
    assert code == 2 and data["error"]["code"] == "BAD_VALUE"


def test_plain_output_is_one_per_line(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(uu, "DEFAULT_ENV", tmp_path / "none")
    assert uu.main(["gen", "--count", "3", "--upper", "--braces"], {}) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 3 and all(line.startswith("{") and line == line.upper() for line in lines)


def test_self_test(capsys):
    assert uu.main(["--self-test"], {}) == 0
