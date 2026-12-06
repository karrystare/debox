from __future__ import annotations

import ast

import pytest

from tool_harness import load_util, run_util

cc = load_util("curlconvert")
TOKEN = "tok-" + "cc1"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(cc, "DEFAULT_ENV", tmp_path / "none")


def test_browser_copy_to_python_with_secrets_moved_to_env(capsys):
    command = (
        f"curl 'https://api.test/items?page=2' \\\n  -H 'Authorization: Bearer {TOKEN}' "
        "\\\n  -H 'content-type: application/json' \\\n  --data-raw '{\"qty\": 3}' --compressed"
    )
    code, data, err = run_util(cc, [command], {}, capsys)
    assert code == 0, data["error"]
    python = data["result"]["python"]
    ast.parse(python)
    assert "requests.post(" in python and "params={'page': '2'}" in python
    assert "json={'qty': 3}" in python and "os.environ['AUTHORIZATION']" in python
    assert TOKEN not in str(data) + err
    assert data["result"]["env"] == ["AUTHORIZATION"]


def test_keep_secrets_and_options(capsys):
    command = f"curl -k -L -u admin:{TOKEN} -X PUT -d a=1 -d b=2 https://x.test/u"
    code, data, _ = run_util(cc, [command, "--keep-secrets"], {}, capsys)
    python = data["result"]["python"]
    ast.parse(python)
    assert code == 0 and "requests.put(" in python and "data='a=1&b=2'" in python
    assert f"auth=('admin', '{TOKEN}')" in python and "verify=False" in python
    assert "allow_redirects=True" in python


def test_get_mode_and_windows_continuations(capsys):
    command = 'curl -G https://x.test/s ^\n  --data-urlencode "q=a b" ^\n  -H "Accept: text/html"'
    code, data, _ = run_util(cc, [command], {}, capsys)
    python = data["result"]["python"]
    assert code == 0 and "requests.get(" in python and "'q': 'a b'" in python
    assert "allow_redirects=False" in python


def test_form_upload(tmp_path, capsys):
    path = tmp_path / "cmd.txt"
    path.write_text("curl -F name=report -F file=@out.csv https://x.test/up", encoding="utf-8")
    code, data, _ = run_util(cc, ["--file", str(path)], {}, capsys)
    python = data["result"]["python"]
    ast.parse(python)
    assert code == 0 and "files={'file': open('out.csv', 'rb')}" in python


def test_requests_back_to_curl(capsys):
    source = (
        f"import requests\nr = requests.post('https://a.test/x', params={{'q': 'a b'}}, "
        f"json={{'k': 1}}, headers={{'Authorization': 'Bearer {TOKEN}'}}, verify=False)"
    )
    code, data, err = run_util(cc, ["--to-curl", source], {}, capsys)
    assert code == 0, data["error"]
    curl = data["result"]["curl"]
    assert curl.startswith("curl ") and "--json '{\"k\": 1}'" in curl and " -k " in curl
    assert "'https://a.test/x?q=a+b'" in curl and TOKEN not in curl + err
    parsed = cc.parse_curl(cc.to_curl(cc.parse_requests(source)))
    assert parsed.method == "POST" and parsed.json_body == {"k": 1}


@pytest.mark.parametrize(("argv", "code_name"), [
    (["wget https://x"], "BAD_INPUT"), (["curl -X"], "BAD_INPUT"),
    (["curl --negotiate https://x"], "UNSUPPORTED"), (["--to-curl", "print(1)"], "BAD_INPUT"),
    (["--to-curl", "requests.get(URL)"], "UNSUPPORTED"),
])  # fmt: skip
def test_bad_input(argv, code_name, capsys):
    code, data, _ = run_util(cc, argv, {}, capsys)
    assert code == 2 and data["error"]["code"] == code_name
