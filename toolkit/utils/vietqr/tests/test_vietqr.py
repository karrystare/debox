from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

vq = load_util("vietqr")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(vq, "DEFAULT_ENV", tmp_path / "none")


def make(args, capsys, env=None):
    return run_util(vq, args, env or {}, capsys)


def test_crc_check_value():
    assert vq.crc16("123456789") == "29B1"


def test_payload_fields_and_round_trip(capsys):
    code, data, _ = make(["--bank", "VCB", "--account", "0011001234567", "--amount", "150.000",
                          "--message", "Hóa đơn 1023"], capsys)  # fmt: skip
    assert code == 0
    payload = data["result"]["payload"]
    assert payload.startswith("000201010212")
    assert "0010A000000727" in payload and "0006970436" in payload
    assert "5406150000" in payload and "5802VN" in payload and "0812Hoa don 1023" in payload
    assert payload[-8:-4] == "6304" and vq.crc16(payload[:-4]) == payload[-4:]
    info = vq.decode(payload)
    assert info["account"] == "0011001234567" and info["amount"] == 150000
    assert info["bank"] == "Vietcombank" and info["dynamic"] and info["vietqr"]


def test_static_without_amount_and_settings(capsys):
    env = {"VIETQR_BANK": "970407", "VIETQR_ACCOUNT": "1903 1234 5678"}
    code, data, _ = make([], capsys, env)
    payload = data["result"]["payload"]
    assert code == 0 and payload.startswith("000201010211") and "54" not in payload[60:70]
    assert data["result"]["bank"] == "Techcombank" and data["result"]["account"] == "190312345678"
    assert vq.decode(payload)["amount"] is None


def test_card_service(capsys):
    code, data, _ = make(["--bank", "MB", "--account", "9704221234567890", "--card"], capsys)
    assert code == 0 and "QRIBFTTC" in data["result"]["payload"]
    assert vq.decode(data["result"]["payload"])["service"] == "card"


@pytest.mark.parametrize("args", [
    ["--bank", "NOPE", "--account", "123456"],
    ["--bank", "VCB", "--account", "12"],
    ["--bank", "VCB", "--account", "123456", "--amount", "12abc"],
    ["--bank", "VCB", "--account", "123456", "--message", "x" * 51],
    ["--bank", "VCB", "--account", "123456", "--message", "100% <ok>"],
    ["--account", "123456"],
])  # fmt: skip
def test_bad_input(args, capsys):
    code, data, _ = make(args, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"


def test_decode_rejects_tampering(capsys):
    payload = vq.build("970436", "0011001234567", 5000, "", "account")
    tampered = payload.replace("0011001234567", "0011001234568")
    code, data, _ = make(["--decode", tampered], capsys)
    assert code == 1 and data["error"]["code"] == "BAD_PAYLOAD"
    code, data, _ = make(["--decode", payload[:-10]], capsys)
    assert code == 1


def test_images_written_and_not_overwritten(tmp_path, capsys):
    pytest.importorskip("segno")
    png, svg = tmp_path / "a.png", tmp_path / "a.svg"
    code, _, _ = make(["--bank", "ACB", "--account", "123456", "--png", str(png),
                       "--svg", str(svg)], capsys)  # fmt: skip
    assert code == 0 and png.read_bytes()[:4] == b"\x89PNG" and b"<svg" in svg.read_bytes()
    code, data, _ = make(["--bank", "ACB", "--account", "123456", "--png", str(png)], capsys)
    assert code == 2 and "exists" in data["error"]["message"]


def test_banks_listed(capsys):
    code, data, _ = make(["--banks"], capsys)
    assert code == 0 and data["result"]["banks"]["BIDV"]["bin"] == "970418"
