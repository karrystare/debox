from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from tool_harness import load_util, run_util

ss = load_util("secretscan")

# Every sample is built from pieces so secret scanners do not flag this file.
AWS = "AKIA" + "QWERTYUIOPASDFGH"
GITHUB = "ghp" + "_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
SLACK = "xox" + "b-1234567890-abcdefghij"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9.eyJ" + "zdWIiOiJ4In0.c2lnbmF0dXJlMTIz"
KEY_HEADER = "-----BEGIN " + "RSA PRIVATE KEY-----"
DB_PASSWORD = "Sup3r-Secret-db"


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(ss, "DEFAULT_ENV", tmp_path / "none")


@pytest.mark.parametrize(
    ("line", "rule", "value"),
    [
        (f"aws_key = {AWS}", "aws_access_key", AWS),
        (f"token: {GITHUB}", "github_token", GITHUB),
        (f"SLACK={SLACK}", "slack_token", SLACK),
        (f"Authorization: Bearer {JWT}", "jwt", JWT),
        (KEY_HEADER, "private_key", KEY_HEADER),
        (f"url = postgresql://etl:{DB_PASSWORD}@db1:5432/dw", "url_password", DB_PASSWORD),
        (f'"password": "{DB_PASSWORD}",', "password_assignment", DB_PASSWORD),
    ],
)
def test_each_rule_finds_its_sample(line, rule, value):
    assert (rule, value) in ss.scan_line(line)


@pytest.mark.parametrize(
    "line",
    [
        "password = ${DB_PASSWORD}",
        "password: <your-password>",
        'password = os.environ["DB_PASSWORD"]',
        "token = None",
        "url = postgresql://etl@db1/dw",
        "pwd = {{ vault_pw }}",
    ],
)
def test_placeholders_are_not_findings(line):
    assert ss.scan_line(line) == []


def test_a_token_in_an_assignment_is_reported_once():
    assert ss.scan_line(f"token = {GITHUB}") == [("github_token", GITHUB)]


def make_tree(root):
    (root / "conf").mkdir(parents=True)
    (root / "conf" / "app.yaml").write_text(f"db:\n  password: {DB_PASSWORD}\n", encoding="utf-8")
    (root / "clean.py").write_text("print('hello')\n", encoding="utf-8")
    (root / "image.bin").write_bytes(b"\x00\x01" + AWS.encode())
    (root / "node_modules").mkdir()
    (root / "node_modules" / "x.js").write_text(f"k='{AWS}'", encoding="utf-8")


def test_folder_scan_masks_and_skips(tmp_path, capsys):
    make_tree(tmp_path / "repo")
    code, data, err = run_util(ss, [str(tmp_path / "repo")], {}, capsys)
    assert code == 1 and data["error"]["code"] == "FOUND"
    (finding,) = data["result"]["findings"]
    assert finding["path"] == "conf/app.yaml" and finding["line"] == 2
    assert finding["masked"] == "Sup3... (15 chars)"
    assert DB_PASSWORD not in json.dumps(data) + err
    assert data["result"]["files_scanned"] == 2  # yaml and py; binary and node_modules skipped


def test_ignore_file_silences_a_checked_finding(tmp_path, capsys):
    make_tree(tmp_path / "repo")
    fp = ss.fingerprint("password_assignment", DB_PASSWORD)
    (tmp_path / "repo" / ".secretscan-ignore").write_text(f"{fp}  # test db\n", encoding="utf-8")
    code, data, _ = run_util(ss, [str(tmp_path / "repo")], {}, capsys)
    assert code == 0 and data["result"]["ignored"] == 1


def test_exclude_glob(tmp_path, capsys):
    make_tree(tmp_path / "repo")
    code, _, _ = run_util(ss, [str(tmp_path / "repo"), "--exclude", "conf/*"], {}, capsys)
    assert code == 0


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_history_finds_a_secret_removed_later(tmp_path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()

    def git(*args):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)

    git("init", "-q")
    git("config", "user.email", "kit@example.invalid")
    git("config", "user.name", "kit")
    (repo / "settings.ini").write_text(f"aws_key = {AWS}\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-q", "-m", "add")
    (repo / "settings.ini").write_text("aws_key = ${AWS_KEY}\n", encoding="utf-8")
    git("commit", "-q", "-am", "remove")
    code, data, _ = run_util(ss, [str(repo)], {}, capsys)
    assert code == 0
    code, data, _ = run_util(ss, [str(repo), "--history"], {}, capsys)
    assert code == 1
    (finding,) = data["result"]["findings"]
    assert finding["rule"] == "aws_access_key" and finding["path"] == "settings.ini"
    assert len(finding["commit"]) == 12
    assert AWS not in json.dumps(data)


def test_history_needs_a_repo(tmp_path, capsys):
    code, data, _ = run_util(ss, [str(tmp_path), "--history"], {}, capsys)
    assert code in (2, 4)


def test_missing_path_exits_2(tmp_path, capsys):
    code, data, _ = run_util(ss, [str(tmp_path / "nope")], {}, capsys)
    assert code == 2 and data["error"]["code"] == "PATH_NOT_FOUND"
