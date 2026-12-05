from __future__ import annotations

import base64
import io
import json
import struct
import urllib.error

import fastavro
import pytest

from tool_harness import load_util, run_util

ad = load_util("avrodecode")

ORDER = {"type": "record", "name": "Order", "fields": [
    {"name": "id", "type": "long"}, {"name": "customer", "type": "string"},
    {"name": "total", "type": {"type": "bytes", "logicalType": "decimal", "precision": 9,
                               "scale": 2}},
    {"name": "tags", "type": {"type": "array", "items": "string"}}]}  # fmt: skip
RECORD = {"id": 42, "customer": "Nguyễn An", "total": __import__("decimal").Decimal("12.50"),
          "tags": ["new"]}  # fmt: skip
SHOWN = {"id": 42, "customer": "Nguyễn An", "total": "12.50", "tags": ["new"]}


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(ad, "DEFAULT_ENV", tmp_path / "none")


def avro_bytes(record=RECORD, schema=ORDER):
    buffer = io.BytesIO()
    fastavro.schemaless_writer(buffer, fastavro.parse_schema(schema), record)
    return buffer.getvalue()


def framed(schema_id, payload):
    return b"\x00" + struct.pack(">I", schema_id) + payload


def schema_file(tmp_path, schema=ORDER):
    path = tmp_path / "order.avsc"
    path.write_text(json.dumps(schema), encoding="utf-8")
    return path


def test_framed_avro_with_schema_file(tmp_path, capsys):
    data = tmp_path / "msg.bin"
    data.write_bytes(framed(11, avro_bytes()))
    code, out, _ = run_util(ad, [str(data), "--schema", str(schema_file(tmp_path))], {}, capsys)
    assert code == 0, out
    assert out["result"]["framing"] == "confluent" and out["result"]["schema_id"] == 11
    assert out["result"]["value"] == SHOWN


@pytest.mark.parametrize("encode", [lambda b: b.hex(), lambda b: " ".join(f"{x:02x}" for x in b)])
def test_hex_input_and_raw_avro(encode, tmp_path, capsys):
    argv = ["--hex", encode(avro_bytes()), "--schema", str(schema_file(tmp_path))]
    code, out, _ = run_util(ad, argv, {}, capsys)
    assert code == 0 and out["result"]["framing"] == "none" and out["result"]["value"] == SHOWN


class Answer(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def registry(monkeypatch, answers):
    seen = []

    def fake(request, timeout, context):
        seen.append((request.full_url, dict(request.headers)))
        answer = answers.get(request.full_url)
        if answer is None:
            body = io.BytesIO(b'{"error_code": 40403, "message": "Schema not found"}')
            raise urllib.error.HTTPError(request.full_url, 404, "nf", {}, body)
        return Answer(json.dumps(answer).encode())

    monkeypatch.setattr(ad, "open_url", fake)
    return seen


REG = {"AVRODECODE_REGISTRY_URL": "http://reg:8081", "AVRODECODE_REGISTRY_USER": "k",
       "AVRODECODE_REGISTRY_PASSWORD": "pw-" + "av1"}  # fmt: skip


def test_registry_lookup_with_base64(monkeypatch, capsys):
    seen = registry(monkeypatch, {"http://reg:8081/schemas/ids/11": {"schema": json.dumps(ORDER)}})
    value = base64.b64encode(framed(11, avro_bytes())).decode()
    code, out, _ = run_util(ad, ["--base64", value], REG, capsys)
    assert code == 0, out
    assert out["result"]["value"] == SHOWN and out["result"]["schema"] == ORDER
    assert seen[0][1]["Authorization"].startswith("Basic ")
    assert "pw-av1" not in json.dumps(out)


def test_registry_unknown_id(monkeypatch, capsys):
    registry(monkeypatch, {})
    code, out, _ = run_util(ad, ["--hex", framed(99, b"\x02").hex()], REG, capsys)
    assert code == 2 and out["error"]["code"] == "NO_SCHEMA_ID"


def test_framed_protobuf_from_registry(monkeypatch, capsys):
    proto = 'syntax = "proto3"; message Payment { int64 id = 1; string note = 2; Inner in = 3; }'
    registry(
        monkeypatch, {"http://reg:8081/schemas/ids/7": {"schema": proto, "schemaType": "PROTOBUF"}}
    )
    body = bytes.fromhex("082a") + b"\x12\x02hi" + b"\x1a\x02\x08\x05"
    code, out, _ = run_util(ad, ["--hex", (framed(7, b"\x00") + body).hex()], REG, capsys)
    assert code == 0, out
    assert out["result"]["format"] == "protobuf" and out["result"]["message_indexes"] == [0]
    assert out["result"]["value"] == [
        {"field": 1, "wire": "varint", "value": 42},
        {"field": 2, "wire": "bytes", "value": "hi"},
        {"field": 3, "wire": "bytes", "value": [{"field": 1, "wire": "varint", "value": 5}]},
    ]


def test_protobuf_message_indexes_without_registry(capsys):
    # count 2 (zigzag 4), indexes 1 and 0 (zigzag 2, 0), then field 1 = 1
    data = framed(3, bytes([4, 2, 0]) + bytes.fromhex("0801"))
    code, out, _ = run_util(ad, ["--hex", data.hex(), "--format", "protobuf"], {}, capsys)
    assert code == 0 and out["result"]["message_indexes"] == [1, 0]
    assert out["result"]["value"] == [{"field": 1, "wire": "varint", "value": 1}]


def test_container_file(tmp_path, capsys):
    path = tmp_path / "part.avro"
    with path.open("wb") as handle:
        fastavro.writer(handle, fastavro.parse_schema(ORDER), [RECORD] * 5, codec="deflate")
    code, out, _ = run_util(ad, [str(path), "--max", "2"], {}, capsys)
    assert code == 0, out
    result = out["result"]
    assert result["framing"] == "container" and result["records"] == 5
    assert result["codec"] == "deflate" and result["value"] == [SHOWN, SHOWN]


def test_not_framed_and_need_schema(capsys):
    code, out, _ = run_util(ad, ["--hex", "7b7d"], {}, capsys)
    assert code == 2 and out["error"]["code"] == "NOT_FRAMED"
    code, out, _ = run_util(ad, ["--hex", framed(1, b"\x02").hex()], {}, capsys)
    assert code == 2 and out["error"]["code"] == "NEED_SCHEMA"


def test_wrong_schema_fails_or_warns(tmp_path, capsys):
    short = {"type": "record", "name": "R", "fields": [{"name": "id", "type": "long"}]}
    code, out, _ = run_util(ad, ["--hex", avro_bytes().hex(), "--schema",
                                 str(schema_file(tmp_path, short))], {}, capsys)  # fmt: skip
    assert code == 0 and "bytes left" in out["warnings"][0]
    code, out, _ = run_util(ad, ["--hex", "02", "--schema", str(schema_file(tmp_path))], {},
                            capsys)  # fmt: skip
    assert code == 1 and out["error"]["code"] == "DECODE_FAILED"


@pytest.mark.parametrize(
    ("argv", "error"),
    [
        (["--hex", "zz"], "BAD_INPUT"),
        (["--base64", "@@@"], "BAD_INPUT"),
        ([], "MISSING_INPUT"),
        (["nope.bin"], "FILE_NOT_FOUND"),
        (["--hex", "02", "--schema", "nope.avsc"], "FILE_NOT_FOUND"),
    ],
)
def test_bad_inputs(argv, error, capsys):
    code, out, _ = run_util(ad, argv, {}, capsys)
    assert code == 2 and out["error"]["code"] == error


def test_bad_schema_file(tmp_path, capsys):
    bad = tmp_path / "bad.avsc"
    bad.write_text("{", encoding="utf-8")
    code, out, _ = run_util(ad, ["--hex", "02", "--schema", str(bad)], {}, capsys)
    assert code == 2 and out["error"]["code"] == "BAD_SCHEMA"
    bad.write_text('{"type": "nothing"}', encoding="utf-8")
    code, out, _ = run_util(ad, ["--hex", "02", "--schema", str(bad)], {}, capsys)
    assert code == 2 and out["error"]["code"] == "BAD_SCHEMA"


def test_not_protobuf(capsys):
    code, out, _ = run_util(ad, ["--hex", "ff", "--format", "protobuf"], {}, capsys)
    assert code == 1 and out["error"]["code"] == "DECODE_FAILED"
