from __future__ import annotations

import gzip
import json

import pytest

from tool_harness import load_util, run_util

sl = load_util("sparklog")
MB = 1024 * 1024


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(sl, "DEFAULT_ENV", tmp_path / "none")


def task(stage, task_id, ms, *, shuffle=MB, spill=0, executor="1", reason=None):
    end = {"Reason": "Success"} if reason is None else reason
    return {"Event": "SparkListenerTaskEnd", "Stage ID": stage, "Stage Attempt ID": 0,
            "Task End Reason": end,
            "Task Info": {"Task ID": task_id, "Launch Time": 1000, "Finish Time": 1000 + ms,
                          "Executor ID": executor, "Host": f"node{executor}",
                          "Failed": reason is not None, "Killed": False},
            "Task Metrics": {"Executor Run Time": ms, "JVM GC Time": ms // 10,
                             "Memory Bytes Spilled": spill, "Disk Bytes Spilled": spill // 2,
                             "Input Metrics": {"Bytes Read": 2 * MB},
                             "Shuffle Read Metrics": {"Remote Bytes Read": shuffle,
                                                      "Local Bytes Read": 0},
                             "Shuffle Write Metrics": {"Shuffle Bytes Written": MB}}}  # fmt: skip


def stage(stage_id, name, tasks, start, end, failure=None):
    info = {"Stage ID": stage_id, "Stage Attempt ID": 0, "Stage Name": name,
            "Number of Tasks": tasks, "Submission Time": start, "Completion Time": end}  # fmt: skip
    if failure:
        info["Failure Reason"] = failure + "\n\tat org.apache.spark..."
    return {"Event": "SparkListenerStageCompleted", "Stage Info": info}


def sample_events():
    skewed = [task(1, i, 200) for i in range(9)] + [
        task(1, 9, 9000, shuffle=300 * MB, executor="2")
    ]
    return [
        {"Event": "SparkListenerLogStart", "Spark Version": "3.5.5"},
        {"Event": "SparkListenerApplicationStart", "App Name": "orders", "App ID": "app-1",
         "Timestamp": 0, "User": "etl"},
        {"Event": "SparkListenerEnvironmentUpdate", "Spark Properties": {
            "spark.executor.memory": "4g", "spark.hadoop.fs.s3a.secret.key": "s3-" + "hidden"}},
        {"Event": "SparkListenerExecutorAdded", "Executor ID": "1"},
        {"Event": "SparkListenerExecutorAdded", "Executor ID": "2"},
        {"Event": "SparkListenerJobStart", "Job ID": 0},
        {"Event": "SparkListenerJobStart", "Job ID": 1},
        *[task(0, 100 + i, 100) for i in range(5)],
        stage(0, "load at orders.py:10", 5, 1000, 3000),
        *skewed,
        stage(1, "join at orders.py:20", 10, 3000, 13000),
        task(2, 50, 400, spill=64 * MB, reason={"Reason": "ExceptionFailure",
             "Class Name": "java.lang.OutOfMemoryError", "Description": "Java heap space\nmore"}),
        task(2, 51, 400, reason={"Reason": "ExceptionFailure",
             "Class Name": "java.lang.OutOfMemoryError", "Description": "Java heap space"}),
        stage(2, "write at orders.py:30", 4, 13000, 14000, failure="Job aborted"),
        {"Event": "SparkListenerJobEnd", "Job ID": 0, "Job Result": {"Result": "JobSucceeded"}},
        {"Event": "SparkListenerJobEnd", "Job ID": 1, "Job Result": {
            "Result": "JobFailed", "Exception": {"Message": "Job aborted due to stage failure"}}},
        {"Event": "SparkListenerExecutorRemoved", "Executor ID": "2",
         "Removed Reason": "Container killed by YARN for exceeding memory limits"},
        {"Event": "SparkListenerApplicationEnd", "Timestamp": 15000},
    ]  # fmt: skip


def write_log(path, events, tail=""):
    text = "\n".join(json.dumps(e) for e in events) + "\n" + tail
    if path.suffix == ".gz":
        path.write_bytes(gzip.compress(text.encode()))
    else:
        path.write_text(text, encoding="utf-8")
    return path


def summary(capsys, *argv, env=None):
    return run_util(sl, list(argv), env or {}, capsys)


def test_summary(capsys, tmp_path):
    log = write_log(tmp_path / "app-1", sample_events())
    code, data, _ = summary(capsys, str(log))
    assert code == 0, data
    result = data["result"]
    assert result["app"] == {"name": "orders", "id": "app-1", "user": "etl"}
    assert result["spark_version"] == "3.5.5" and result["duration_ms"] == 15000
    assert (result["jobs"], result["failed_jobs"], result["stages"]) == (2, 1, 3)
    assert (result["tasks"], result["failed_tasks"]) == (17, 2)
    assert (result["executors"], result["removed_executors"]) == (2, 1)
    assert [s["stage"] for s in result["slowest_stages"]] == ["1.0", "0.0", "2.0"]
    assert result["slowest_stages"][0]["shuffle_read"] == 309 * MB
    assert result["totals"]["spill_memory"] == 64 * MB
    assert result["gc_percent"] == pytest.approx(10, abs=0.5)


def test_skew_is_found_and_named(capsys, tmp_path):
    log = write_log(tmp_path / "app-1", sample_events())
    _, data, _ = summary(capsys, str(log))
    (skew,) = data["result"]["skewed_stages"]
    assert skew["stage"] == "1.0" and skew["task"] == 9 and skew["executor"] == "2"
    assert skew["ratio"] == 45.0 and skew["shuffle_read"] == 300 * MB
    _, data, _ = summary(capsys, str(log), "--skew", "50")
    assert data["result"]["skewed_stages"] == []


def test_failures_are_grouped(capsys, tmp_path):
    log = write_log(tmp_path / "app-1", sample_events())
    _, data, _ = summary(capsys, str(log))
    assert data["result"]["failures"] == [
        "job 1: Job aborted due to stage failure",
        "stage 2.0: Job aborted",
        "2 tasks in stage 2.0: ExceptionFailure java.lang.OutOfMemoryError Java heap space",
        "executor 2 lost: Container killed by YARN for exceeding memory limits",
    ]


def test_only_safe_settings_are_shown(capsys, tmp_path):
    log = write_log(tmp_path / "app-1", sample_events())
    code = sl.main([str(log)], {})
    out = capsys.readouterr().out
    assert code == 0 and "spark.executor.memory=4g" in out
    assert "s3-" + "hidden" not in out and "secret.key" not in out


def test_gzip_and_rolling_folder(capsys, tmp_path):
    events = sample_events()
    gz = write_log(tmp_path / "app-1.gz", events)
    _, data, _ = summary(capsys, str(gz))
    assert data["result"]["tasks"] == 17
    folder = tmp_path / "eventlog_v2_app-1"
    folder.mkdir()
    write_log(folder / "events_2_app-1", events[10:])
    write_log(folder / "events_1_app-1", events[:10])
    (folder / "appstatus_app-1").write_text("", encoding="utf-8")
    _, data, _ = summary(capsys, str(folder))
    assert data["result"]["tasks"] == 17 and data["result"]["duration_ms"] == 15000


def test_zstd(capsys, tmp_path):
    zstd = pytest.importorskip("zstandard")
    text = "\n".join(json.dumps(e) for e in sample_events()) + "\n"
    log = tmp_path / "app-1.zstd"
    log.write_bytes(zstd.ZstdCompressor().compress(text.encode()))
    _, data, _ = summary(capsys, str(log))
    assert data["result"]["tasks"] == 17


def test_cut_off_log_still_running(capsys, tmp_path):
    events = [e for e in sample_events() if e["Event"] != "SparkListenerApplicationEnd"]
    log = write_log(tmp_path / "app-1.inprogress", events, tail='{"Event": "SparkListenerTa')
    code, data, _ = summary(capsys, str(log))
    assert code == 0 and data["result"]["duration_ms"] is None
    assert any("cut off" in w for w in data["warnings"])
    assert any("No application end" in w for w in data["warnings"])


@pytest.mark.parametrize(
    ("name", "content", "error"),
    [
        ("notes.txt", "hello\nworld\n", "BAD_LOG"),
        ("app-1.lz4", "x", "UNSUPPORTED_CODEC"),
    ],
)
def test_bad_logs_exit_2(capsys, tmp_path, name, content, error):
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    code, data, _ = summary(capsys, str(path))
    assert code == 2 and data["error"]["code"] == error


def test_missing_file_and_empty_folder(capsys, tmp_path):
    code, data, _ = summary(capsys, str(tmp_path / "nope"))
    assert code == 2 and data["error"]["code"] == "FILE_NOT_FOUND"
    code, data, _ = summary(capsys, str(tmp_path))
    assert code == 2 and data["error"]["code"] == "BAD_LOG"


def test_self_test(capsys):
    assert sl.main(["--self-test", "--quiet"], {}) == 0
