from __future__ import annotations

import bz2
import datetime as dt
import gzip
import io

import pytest

from tool_harness import load_util, run_util

lg = load_util("loggrep")
ENV = {"LOGGREP_TZ": "+07:00"}
LOG = """2026-12-06 01:00:00,100 INFO start
2026-12-06 01:05:00,200 ERROR order 42 failed
java.lang.IllegalStateException: bad
\tat a.b.C.run(C.java:10)
2026-12-06 01:10:00 WARN slow order 43
2026-12-06 01:20:00 DEBUG healthcheck ok
"""


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(lg, "DEFAULT_ENV", tmp_path / "none")


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "app.log"
    path.write_text(LOG, encoding="utf-8")
    return path


def texts(data):
    return [m["text"].splitlines()[0] for m in data["result"]["matches"]]


def test_level_keeps_stack_trace_with_its_line(capsys, log):
    code, data, _ = run_util(lg, [str(log), "--level", "warn"], ENV, capsys)
    assert code == 0, data
    first = data["result"]["matches"][0]
    assert first["level"] == "error" and "at a.b.C.run" in first["text"]
    assert texts(data) == ["2026-12-06 01:05:00,200 ERROR order 42 failed",
                           "2026-12-06 01:10:00 WARN slow order 43"]  # fmt: skip
    assert first["time"] == "2026-12-06T01:05:00.200000+07:00"


def test_time_window_in_local_zone_and_utc(capsys, log):
    _, data, _ = run_util(
        lg, [str(log), "--since", "2026-12-06 01:04", "--until", "2026-12-06 01:15"], ENV, capsys
    )
    assert len(texts(data)) == 2
    _, data, _ = run_util(lg, [str(log), "--since", "2026-12-05T18:09:00Z"], ENV, capsys)
    assert texts(data)[0].endswith("slow order 43")


def test_regexes_and_invert(capsys, log):
    _, data, _ = run_util(lg, [str(log), "-e", "order", "-e", "4[0-9]", "-v", "slow"], ENV, capsys)
    assert texts(data) == ["2026-12-06 01:05:00,200 ERROR order 42 failed"]
    _, data, _ = run_util(lg, [str(log), "-e", "ILLEGALSTATE", "-i"], ENV, capsys)
    assert len(texts(data)) == 1  # matched in the continuation line


def test_compressed_files_and_folders(capsys, tmp_path):
    (tmp_path / "logs").mkdir()
    with gzip.open(tmp_path / "logs" / "a.log.gz", "wt", encoding="utf-8") as handle:
        handle.write(LOG)
    with bz2.open(tmp_path / "logs" / "b.log.bz2", "wt", encoding="utf-8") as handle:
        handle.write(LOG)
    code, data, _ = run_util(
        lg, [str(tmp_path / "logs"), "--level", "error", "--count"], ENV, capsys
    )
    assert code == 0 and data["result"]["matched"] == 2 and data["result"]["files"] == 2


def test_other_formats(capsys, tmp_path):
    path = tmp_path / "mixed.log"
    path.write_text(
        '10.0.0.1 - - [06/Dec/2026:01:05:00 +0000] "GET / HTTP/1.1" 500 12\n'
        "Dec  6 01:06:00 host sshd[1]: error: auth failed\n"
        '{"ts": 1796519400000, "level": "ERROR", "msg": "json line"}\n',
        encoding="utf-8",
    )
    _, data, _ = run_util(lg, [str(path)], ENV, capsys)
    times = [m["time"] for m in data["result"]["matches"]]
    assert times[0] == "2026-12-06T01:05:00+00:00"
    assert times[1].startswith(f"{dt.date.today().year}-12-06T01:06:00")
    assert times[2] == dt.datetime.fromtimestamp(1796519400, dt.UTC).isoformat()
    assert data["result"]["matches"][2]["level"] == "error"


def test_max_and_no_match(capsys, log):
    code, data, _ = run_util(lg, [str(log), "--max", "1"], ENV, capsys)
    assert code == 0 and len(data["result"]["matches"]) == 1 and "--max" in data["warnings"][0]
    code, data, _ = run_util(lg, [str(log), "-e", "nothing-like-this"], ENV, capsys)
    assert code == 1 and data["error"]["code"] == "NO_MATCH"


def test_stdin(capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(LOG))
    _, data, _ = run_util(lg, ["-", "--level", "error"], ENV, capsys)
    assert data["result"]["matched"] == 1


@pytest.mark.parametrize(("argv", "error"), [
    ([], "NO_FILE"), (["nope-*.log"], "NO_FILE"), (["{log}", "--since", "soon"], "BAD_TIME"),
    (["{log}", "-e", "("], "BAD_REGEX")])  # fmt: skip
def test_bad_input(capsys, log, argv, error):
    code, data, _ = run_util(lg, [a.format(log=log) for a in argv], ENV, capsys)
    assert code == 2 and data["error"]["code"] == error


def test_bad_zone(capsys, log):
    code, data, _ = run_util(lg, [str(log)], {"LOGGREP_TZ": "Mars/Base"}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_SETTING"


def test_self_test(capsys):
    code, data, _ = run_util(lg, ["--self-test"], {}, capsys)
    assert code == 0, data
