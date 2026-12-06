from __future__ import annotations

import base64
import io
import json
import urllib.error
import urllib.parse

import pytest

from tool_harness import load_util, run_util

rc = load_util("registrycheck")

PASSWORD = "reg-" + "pw1"
INDEX = "application/vnd.oci.image.index.v1+json"
IMAGE = "application/vnd.oci.image.manifest.v1+json"
AMD = "sha256:" + "a" * 64
ARM = "sha256:" + "b" * 64
TOP = "sha256:" + "c" * 64
CONFIG = "sha256:" + "d" * 64
LAYER = "sha256:" + "e" * 64


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(rc, "DEFAULT_ENV", tmp_path / "none")
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path / "no-docker"))


class Response(io.BytesIO):
    def __init__(self, body, status=200, headers=None):
        super().__init__(body)
        self.status, self.headers = status, headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def index_body():
    return {"mediaType": INDEX, "manifests": [
        {"digest": AMD, "platform": {"os": "linux", "architecture": "amd64"}},
        {"digest": ARM, "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}},
        {"digest": "sha256:" + "f" * 64, "platform": {"os": "unknown", "architecture": "unknown"}},
    ]}  # fmt: skip


def image_body(size=1000):
    return {
        "mediaType": IMAGE,
        "config": {"digest": CONFIG},
        "layers": [{"digest": LAYER, "size": size}, {"digest": "sha256:" + "9" * 64, "size": 24}],
    }


class FakeRegistry:
    """Bearer-token registry at reg.example.com for team/api; records each request."""

    def __init__(self, *, login=None, layer_status=307, tags_pages=None):
        self.login, self.layer_status, self.requests = login, layer_status, []
        self.tags_pages = tags_pages or [["1.0", "1.10", "1.2", "latest"]]

    def __call__(self, request, timeout, context, follow):
        url = urllib.parse.urlsplit(request.full_url)
        auth = request.get_header("Authorization") or request.unredirected_hdrs.get("Authorization")
        self.requests.append((request.get_method(), url.path, url.query, auth))
        if url.path == "/token":
            expected = (
                "Basic " + base64.b64encode(f"{self.login[0]}:{self.login[1]}".encode()).decode()
                if self.login
                else None
            )
            if self.login and auth != expected:
                raise urllib.error.HTTPError(request.full_url, 401, "no", {}, io.BytesIO(b""))
            return Response(json.dumps({"token": "tok"}).encode())
        if auth != "Bearer tok":
            raise urllib.error.HTTPError(request.full_url, 401, "auth", {
                "WWW-Authenticate": 'Bearer realm="https://reg.example.com/token",service="reg"'},
                io.BytesIO(b""))  # fmt: skip
        return self.answer(request, url)

    def answer(self, request, url):
        path = url.path.removeprefix("/v2/team/api/")
        manifests = {"manifests/1.0": (index_body(), TOP), f"manifests/{TOP}": (index_body(), TOP),
                     f"manifests/{AMD}": (image_body(), AMD),
                     f"manifests/{ARM}": (image_body(5000), ARM)}  # fmt: skip
        if path in manifests:
            body, digest = manifests[path]
            return Response(json.dumps(body).encode(), headers={"Docker-Content-Digest": digest})
        if path == f"blobs/{CONFIG}":
            return Response(json.dumps({"created": "2026-11-30T10:00:00Z"}).encode())
        if path == f"blobs/{LAYER}":
            if self.layer_status >= 300:
                raise urllib.error.HTTPError(
                    request.full_url,
                    self.layer_status,
                    "x",
                    {"Location": "https://blobs/x"},
                    io.BytesIO(b""),
                )
            return Response(b"", self.layer_status)
        if path == "tags/list":
            page = 1 if "last=" in url.query else 0
            headers = (
                {"Link": '</v2/team/api/tags/list?n=1000&last=x>; rel="next"'}
                if page == 0 and len(self.tags_pages) > 1
                else {}
            )
            return Response(json.dumps({"tags": self.tags_pages[page]}).encode(), headers=headers)
        raise urllib.error.HTTPError(request.full_url, 404, "missing", {}, io.BytesIO(b"{}"))


def check(capsys, monkeypatch, fake, *argv, env=None):
    monkeypatch.setattr(rc, "open_url", fake)
    return run_util(rc, list(argv), env or {}, capsys)


def test_multi_arch_image(capsys, monkeypatch):
    fake = FakeRegistry()
    code, data, _ = check(capsys, monkeypatch, fake, "reg.example.com/team/api:1.0")
    assert code == 0, data
    result = data["result"]
    assert result["digest"] == TOP and result["platforms"] == ["linux/amd64", "linux/arm64/v8"]
    assert (result["platform"], result["image_digest"], result["size"]) == (
        "linux/amd64",
        AMD,
        1024,
    )
    assert result["created"] == "2026-11-30T10:00:00Z" and result["pullable"] is True
    assert result["login"] == "anonymous"


def test_platform_choice_and_missing_platform(capsys, monkeypatch):
    _, data, _ = check(capsys, monkeypatch, FakeRegistry(), "reg.example.com/team/api:1.0",
                       "--platform", "linux/arm64")  # fmt: skip
    assert data["result"]["image_digest"] == ARM and data["result"]["size"] == 5024
    code, data, _ = check(capsys, monkeypatch, FakeRegistry(), "reg.example.com/team/api:1.0",
                          "--platform", "windows/amd64")  # fmt: skip
    assert code == 2 and data["error"]["code"] == "NO_PLATFORM"


def test_by_digest_and_tags_over_pages(capsys, monkeypatch):
    fake = FakeRegistry(tags_pages=[["1.0", "1.10"], ["1.2", "latest"]])
    code, data, _ = check(capsys, monkeypatch, fake, f"reg.example.com/team/api@{TOP}", "--tags")
    assert code == 0, data
    assert data["result"]["tags"] == ["1.0", "1.2", "1.10", "latest"]


def test_login_from_settings_and_docker_config(capsys, monkeypatch, tmp_path):
    fake = FakeRegistry(login=("kit", PASSWORD))
    env = {"REGISTRYCHECK_USER": "kit", "REGISTRYCHECK_PASSWORD": PASSWORD}
    code, data, err = check(capsys, monkeypatch, fake, "reg.example.com/team/api:1.0", env=env)
    assert code == 0 and data["result"]["login"] == "yes"
    assert PASSWORD not in json.dumps(data) + err
    config = tmp_path / "docker" / "config.json"
    config.parent.mkdir()
    auth = base64.b64encode(f"kit:{PASSWORD}".encode()).decode()
    config.write_text(json.dumps({"auths": {"reg.example.com": {"auth": auth}}}))
    monkeypatch.setenv("DOCKER_CONFIG", str(config.parent))
    code, data, _ = check(capsys, monkeypatch, FakeRegistry(login=("kit", PASSWORD)),
                          "reg.example.com/team/api:1.0")  # fmt: skip
    assert code == 0 and data["result"]["login"] == "yes"


def test_wrong_login_exit_3(capsys, monkeypatch):
    env = {"REGISTRYCHECK_USER": "kit", "REGISTRYCHECK_PASSWORD": "wrong"}
    code, data, _ = check(capsys, monkeypatch, FakeRegistry(login=("kit", PASSWORD)),
                          "reg.example.com/team/api:1.0", env=env)  # fmt: skip
    assert code == 3 and data["error"]["code"] == "LOGIN_FAILED"


def test_missing_tag_and_blocked_layer(capsys, monkeypatch):
    code, data, _ = check(capsys, monkeypatch, FakeRegistry(), "reg.example.com/team/api:9.9")
    assert code == 2 and data["error"]["code"] == "NO_IMAGE"
    code, data, _ = check(capsys, monkeypatch, FakeRegistry(layer_status=403),
                          "reg.example.com/team/api:1.0")  # fmt: skip
    assert code == 1 and data["error"]["code"] == "NOT_PULLABLE"


def test_unreachable(capsys, monkeypatch):
    def down(request, timeout, context, follow):
        raise urllib.error.URLError("Name or service not known")

    code, data, _ = check(capsys, monkeypatch, down, "reg.example.com/team/api")
    assert code == 1 and data["error"]["code"] == "UNREACHABLE"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("alpine", ("docker.io", "library/alpine", "latest", None)),
        ("bitnami/redis:7.2", ("docker.io", "bitnami/redis", "7.2", None)),
        ("localhost:5000/app", ("localhost:5000", "app", "latest", None)),
        ("ghcr.io/org/app@sha256:" + "a" * 64, ("ghcr.io", "org/app", None, "sha256:" + "a" * 64)),
        (
            "123.dkr.ecr.eu-west-1.amazonaws.com/api:v1",
            ("123.dkr.ecr.eu-west-1.amazonaws.com", "api", "v1", None),
        ),
    ],
)
def test_parse_ref(text, expected):
    ref = rc.parse_ref(text)
    assert (ref.registry, ref.name, ref.tag, ref.digest) == expected


@pytest.mark.parametrize("text", ["Alpine", "a//b", "app@sha256:xyz", "app:bad tag"])
def test_bad_references(capsys, text):
    code, data, _ = run_util(rc, [text], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_REFERENCE"


def test_plain_http_for_localhost():
    client = rc.client_from(rc.Env({}), rc.parse_ref("localhost:5000/app"), rc.Report())
    assert client.scheme == "http"
