from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

vn = load_util("vntext")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(vn, "DEFAULT_ENV", tmp_path / "none")


@pytest.mark.parametrize(
    ("legacy", "source", "expected"),
    [
        ("ViÖt Nam", "tcvn3", "Việt Nam"),
        ("Vieät Nam", "vni", "Việt Nam"),
        ("Ñaø Naüng", "vni", "Đà Nẵng"),
        ("§µ N½ng", "tcvn3", "Đà Nẵng"),
        ("Tr­êng häc", "tcvn3", "Trường học"),
    ],
)
def test_known_words(legacy, source, expected):
    assert vn.convert(legacy, source) == expected


def test_auto_detection(capsys):
    code, data, _ = run_util(vn, ["Vieät Nam"], capsys=capsys)
    assert code == 0 and data["result"]["from"] == "vni" and data["result"]["text"] == "Việt Nam"
    code, data, _ = run_util(vn, ["Tr­êng häc ViÖt Nam"], capsys=capsys)
    assert data["result"]["from"] == "tcvn3"
    assert data["result"]["text"] == "Trường học Việt Nam"


def test_unicode_is_left_alone(capsys):
    code, data, _ = run_util(vn, ["Thành phố Hồ Chí Minh"], capsys=capsys)
    assert code == 0 and data["result"]["from"] == "unicode"
    assert data["result"]["text"] == "Thành phố Hồ Chí Minh"


def test_forms_and_strip(capsys):
    _, data, _ = run_util(vn, ["Hồ", "--form", "nfd"], capsys=capsys)
    assert data["result"]["text"] == "Hồ"
    _, data, _ = run_util(vn, ["Đường Hồ Chí Minh", "--strip"], capsys=capsys)
    assert data["result"]["text"] == "Duong Ho Chi Minh"


def test_file_in_and_out(tmp_path, capsys):
    source = tmp_path / "old.txt"
    source.write_bytes("Ng­êi d©n\r\nViÖt Nam\r\n".encode("cp1252"))
    out = tmp_path / "new.txt"
    code, data, _ = run_util(vn, ["--file", str(source), "--out", str(out)], capsys=capsys)
    assert code == 0 and data["result"]["from"] == "tcvn3"
    assert out.read_bytes().decode("utf-8") == "Người dân\r\nViệt Nam\r\n"
    code, data, _ = run_util(vn, ["--file", str(source), "--out", str(out)], capsys=capsys)
    assert code == 2 and data["error"]["code"] == "EXISTS"


def test_mojibake_inside_utf8_file(tmp_path, capsys):
    source = tmp_path / "excel.csv"
    source.write_bytes("ten\nVieät Nam\n".encode())  # bytes: no newline translation on Windows
    code, data, _ = run_util(vn, ["--file", str(source)], capsys=capsys)
    assert code == 0 and data["result"]["text"] == "ten\nViệt Nam\n"


@pytest.mark.parametrize(
    ("argv", "error"),
    [
        ([], "MISSING_INPUT"),
        (["x", "--from", "viqr"], "BAD_SETTING"),
        (["--file", "nope"], "FILE_NOT_FOUND"),
    ],
)
def test_input_errors(argv, error, capsys):
    code, data, _ = run_util(vn, argv, capsys=capsys)
    assert code == 2 and data["error"]["code"] == error
