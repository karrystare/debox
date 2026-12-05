from __future__ import annotations

import csv
import socket

import pytest

from tool_harness import load_util, run_util

fm = load_util("firewallmatrix")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(fm, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def ports():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    closed = probe.getsockname()[1]
    probe.close()
    yield server.getsockname()[1], closed
    server.close()


def write(tmp_path, text):
    path = tmp_path / "request.csv"
    path.write_text(text, encoding="utf-8")
    return path


def rows(path):
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def test_all_pass_writes_result_csv(ports, tmp_path, capsys):
    open_port, closed = ports
    request = write(
        tmp_path,
        f"Name,Destination IP,Port(s),Expect\napp,127.0.0.1,{open_port},open\n"
        f"blocked,127.0.0.1,{closed},closed\n",
    )
    code, data, _ = run_util(fm, [str(request)], capsys=capsys)
    assert code == 0, data
    out = tmp_path / "request.result.csv"
    result = rows(out)
    assert [r["status"] for r in result] == ["open", "refused"]
    assert all(r["pass"] == "yes" for r in result)
    assert result[0]["name"] == "app" and result[0]["source_host"] and result[0]["source_ip"]
    assert data["result"]["out"] == str(out) and data["result"]["failed"] == 0


def test_ranges_lists_and_failures(ports, tmp_path, capsys):
    open_port, closed = ports
    request = write(tmp_path, f"host;ports\n127.0.0.1;{open_port},{closed}\n")
    code, data, _ = run_util(fm, [str(request), "--out", str(tmp_path / "r.csv")], capsys=capsys)
    assert code == 1 and data["error"]["code"] == "FAILED_ROWS"
    result = rows(tmp_path / "r.csv")
    assert [(r["port"], r["pass"]) for r in result] == [
        (str(open_port), "yes"),
        (str(closed), "no"),
    ]
    assert fm.expand_ports("8080-8082, 443") == [8080, 8081, 8082, 443]


def test_refuses_to_overwrite(ports, tmp_path, capsys):
    request = write(tmp_path, f"host,port\n127.0.0.1,{ports[0]}\n")
    assert run_util(fm, [str(request)], capsys=capsys)[0] == 0
    code, data, _ = run_util(fm, [str(request)], capsys=capsys)
    assert code == 2 and data["error"]["code"] == "EXISTS"
    assert run_util(fm, [str(request), "--force"], capsys=capsys)[0] == 0


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ("name,comment\na,b\n", "NO_COLUMNS"),
        ("host,port\nh,abc\n", "BAD_ROW"),
        ("host,port\n", "NO_ROWS"),
    ],
)
def test_bad_files(tmp_path, capsys, text, error):
    code, data, _ = run_util(fm, [str(write(tmp_path, text))], capsys=capsys)
    assert code == 2 and data["error"]["code"] == error


def test_missing_file(capsys):
    assert run_util(fm, [], capsys=capsys)[1]["error"]["code"] == "MISSING_INPUT"
    assert run_util(fm, ["nope.csv"], capsys=capsys)[1]["error"]["code"] == "FILE_NOT_FOUND"
