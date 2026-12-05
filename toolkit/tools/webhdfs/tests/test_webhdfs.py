"""WebHDFS tool tests."""

from __future__ import annotations

import pytest

from tool_checks import items, steps
from tool_harness import FakeRequests, FakeResponse, isolate, load_script, run_json

hdfs = load_script("webhdfs")
HDFS_ENV = {"WEBHDFS_URL": "http://nn1:9870", "WEBHDFS_USER": "kit"}
BASE = "/webhdfs/v1"


def remote(status, exception, message="boom\n\tat java.stack"):
    return FakeResponse(status, {"RemoteException": {"exception": exception, "message": message}})


def hdfs_routes(**extra):
    routes = {
        f"{BASE}/?op=GETHOMEDIRECTORY": FakeResponse(200, {"Path": "/user/kit"}),
        f"{BASE}/user/kit?op=GETFILESTATUS": FakeResponse(
            200,
            {
                "FileStatus": {
                    "type": "DIRECTORY",
                    "owner": "kit",
                    "group": "hdfs",
                    "permission": "750",
                }
            },
        ),
        f"{BASE}/user/kit?op=LISTSTATUS": FakeResponse(
            200,
            {
                "FileStatuses": {
                    "FileStatus": [
                        {"pathSuffix": "in", "type": "DIRECTORY"},
                        {"pathSuffix": "a.csv", "type": "FILE"},
                    ]
                }
            },
        ),
        f"{BASE}/user/kit?op=GETCONTENTSUMMARY": FakeResponse(
            200, {"ContentSummary": {"directoryCount": 2, "fileCount": 1, "length": 9}}
        ),
        f"{BASE}/user/kit?op=CHECKACCESS": FakeResponse(200, None),
    }
    routes.update(extra)
    return routes


def test_webhdfs_ok_all(monkeypatch, tmp_path):
    isolate(monkeypatch, hdfs, tmp_path)
    driver = FakeRequests(hdfs_routes())
    code, data = run_json(hdfs, HDFS_ENV, driver, "--all")
    assert code == 0, data
    assert steps(data)["status"] == "/user/kit: directory kit:hdfs 750"
    perms = items(data, "permissions")
    assert perms["entries"] == ["a.csv", "in/"] and perms["access r--"] == "allowed"
    assert items(data, "info")["content_summary"] == "2 folders, 1 files, 9 bytes"
    assert driver.calls[0][2]["params"]["user.name"] == "kit"


def test_webhdfs_picks_the_active_namenode(monkeypatch, tmp_path):
    isolate(monkeypatch, hdfs, tmp_path)
    routes = hdfs_routes()
    standby = FakeRequests({f"{BASE}/?op=GETHOMEDIRECTORY": remote(403, "StandbyException")})

    class Both(FakeRequests):
        def Session(self):  # noqa: N802
            session = super().Session()
            original = session.request

            def request(method, url, **kw):
                if "nn1" in url:
                    return standby.Session().request(method, url, **kw)
                return original(method, url, **kw)

            session.request = request
            return session

    env = HDFS_ENV | {"WEBHDFS_URL": "http://nn1:9870,http://nn2:9870"}
    code, data = run_json(hdfs, env, Both(routes))
    assert code == 0, data
    assert any("standby" in w for w in data["warnings"])


def test_webhdfs_write_test_and_unreachable_datanode(monkeypatch, tmp_path):
    isolate(monkeypatch, hdfs, tmp_path)
    location = "http://dn1:9864/webhdfs/v1/user/kit/x?op=CREATE"
    routes = hdfs_routes(
        **{
            f"{BASE}/user/kit/.debox-kit-0.tmp?op=CREATE": FakeResponse(
                200, {"Location": location}
            ),
        }
    )
    monkeypatch.setattr(hdfs.time, "time", lambda: 0)
    routes["/webhdfs/v1/user/kit/x"] = FakeResponse(201, None)
    routes[f"{BASE}/user/kit/.debox-kit-0.tmp?op=DELETE"] = FakeResponse(200, {"boolean": True})
    driver = FakeRequests(routes)
    code, data = run_json(hdfs, HDFS_ENV | {"WEBHDFS_WRITE_TEST": "1"}, driver)
    assert code == 0, data
    assert steps(data)["write test"] == "created and deleted /user/kit/.debox-kit-0.tmp"

    class DeadDataNode(FakeRequests):
        def Session(self):  # noqa: N802
            session = super().Session()
            session.put = lambda url, **kw: (_ for _ in ()).throw(ConnectionError("refused"))
            return session

    code, data = run_json(hdfs, HDFS_ENV | {"WEBHDFS_WRITE_TEST": "1"}, DeadDataNode(routes))
    assert (code, data["error"]["code"]) == (1, "DATANODE_UNREACHABLE")
    assert "dn1:9864" in data["error"]["message"]


@pytest.mark.parametrize(
    ("response", "code", "exit_code"),
    [
        (remote(404, "FileNotFoundException", "File does not exist: /nope"), "NO_PATH", 2),
        (
            remote(403, "AccessControlException", "Permission denied: user=kit\n\tat x"),
            "ACCESS_DENIED",
            3,
        ),
        (FakeResponse(401, None), "AUTH_FAILED", 3),
        (FakeResponse(404, None), "NOT_WEBHDFS", 2),
    ],
)
def test_webhdfs_errors(response, code, exit_code, monkeypatch, tmp_path):
    isolate(monkeypatch, hdfs, tmp_path)
    routes = hdfs_routes(**{f"{BASE}/user/kit?op=GETFILESTATUS": response})
    got, data = run_json(hdfs, HDFS_ENV, FakeRequests(routes))
    assert (got, data["error"]["code"]) == (exit_code, code)
    assert "\tat" not in data["error"]["message"]


def test_webhdfs_bad_settings(monkeypatch, tmp_path):
    isolate(monkeypatch, hdfs, tmp_path)
    got, data = run_json(hdfs, {"WEBHDFS_URL": "nn1:9870", "WEBHDFS_USER": "u"}, FakeRequests({}))
    assert (got, data["error"]["code"]) == (2, "BAD_SETTING")
    got, data = run_json(hdfs, {"WEBHDFS_URL": "http://nn1"}, FakeRequests({}))
    assert (got, data["error"]["code"]) == (2, "MISSING_SETTING")
    assert (
        hdfs.base_url("https://knox/gateway/default/webhdfs/v1/")
        == "https://knox/gateway/default/webhdfs/v1"
    )
