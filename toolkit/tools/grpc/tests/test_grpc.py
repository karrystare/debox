"""gRPC tool tests."""

from __future__ import annotations

import json
import types

import pytest

from tool_checks import SECRET, items, run, steps
from tool_harness import load_script

grpc_tool = load_script("grpc")
GRPC_ENV = {"GRPC_TARGET": "api.example:443", "GRPC_TOKEN": SECRET}


class RpcError(Exception):
    def __init__(self, status, details):
        super().__init__(details)
        self._status = types.SimpleNamespace(name=status)
        self._details = details

    def code(self):
        return self._status

    def details(self):
        return self._details


def grpc_driver(
    status="SERVING", health_error=None, services=("demo.Api",), ready=True, services_error=None
):
    calls = []

    class FutureTimeoutError(Exception):
        pass

    class Channel:
        def close(self):
            calls.append("close")

    class Future:
        def result(self, timeout):
            if not ready:
                raise FutureTimeoutError()

    def secure_channel(target, credentials, options):
        calls.append(("secure", target, credentials))
        return Channel()

    def insecure_channel(target, options):
        calls.append(("insecure", target))
        return Channel()

    class HealthStub:
        def __init__(self, channel):
            pass

        def Check(self, request, timeout, metadata):  # noqa: N802 - mirrors grpc stubs
            calls.append(("check", request, metadata))
            if health_error:
                raise health_error
            return types.SimpleNamespace(status=status)

    def list_services(channel, timeout, metadata):
        calls.append(("services", metadata))
        if services_error:
            raise services_error
        return list(services)

    grpc = types.SimpleNamespace(
        secure_channel=secure_channel,
        insecure_channel=insecure_channel,
        ssl_channel_credentials=lambda **kw: ("creds", kw["root_certificates"]),
        channel_ready_future=lambda channel: Future(),
        FutureTimeoutError=FutureTimeoutError,
    )
    return types.SimpleNamespace(
        grpc=grpc,
        __version__="1.70",
        HealthCheckRequest=lambda service: service,
        status_name=lambda value: value,
        HealthStub=HealthStub,
        services=list_services,
        calls=calls,
    )


def test_grpc_health_and_services(monkeypatch, tmp_path):
    driver = grpc_driver()
    got, data = run(grpc_tool, GRPC_ENV, driver, monkeypatch, tmp_path, "--all")
    assert got == 0, data
    assert steps(data)["health"] == "(server) SERVING"
    assert items(data, "info")["services"] == ["demo.Api"]
    check = next(c for c in driver.calls if c[0] == "check")
    assert check[2] == [("authorization", f"Bearer {SECRET}")]
    assert ("services", check[2]) in driver.calls and "close" in driver.calls


def test_grpc_plaintext_with_metadata(monkeypatch, tmp_path):
    driver = grpc_driver()
    env = {"GRPC_TARGET": "127.0.0.1:50051", "GRPC_TLS": "0", "GRPC_METADATA": "X-Key: abc"}
    got, data = run(grpc_tool, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    assert ("insecure", "127.0.0.1:50051") in driver.calls
    assert next(c for c in driver.calls if c[0] == "check")[2] == [("x-key", "abc")]
    assert any("unencrypted" in w for w in data["warnings"])


def test_grpc_mutual_tls_reads_files(monkeypatch, tmp_path):
    for name in ("ca.pem", "c.pem", "k.pem"):
        (tmp_path / name).write_bytes(name.encode())
    driver = grpc_driver()
    env = {
        "GRPC_TARGET": "api.example:443",
        "GRPC_CA": str(tmp_path / "ca.pem"),
        "GRPC_CLIENT_CERT": str(tmp_path / "c.pem"),
        "GRPC_CLIENT_KEY": str(tmp_path / "k.pem"),
    }
    got, data = run(grpc_tool, env, driver, monkeypatch, tmp_path)
    assert got == 0, data
    assert ("secure", "api.example:443", ("creds", b"ca.pem")) in driver.calls
    assert "mutual TLS" in steps(data)["settings"]


def test_grpc_without_health_service_warns(monkeypatch, tmp_path):
    driver = grpc_driver(health_error=RpcError("UNIMPLEMENTED", "Method not found"))
    got, data = run(grpc_tool, GRPC_ENV, driver, monkeypatch, tmp_path)
    assert got == 0, data
    assert any("health is unknown" in w for w in data["warnings"])


@pytest.mark.parametrize(
    ("kwargs", "code", "exit_code"),
    [
        ({"health_error": RpcError("UNAUTHENTICATED", "bad token")}, "AUTH_FAILED", 3),
        ({"health_error": RpcError("PERMISSION_DENIED", "nope")}, "ACCESS_DENIED", 3),
        ({"health_error": RpcError("NOT_FOUND", "unknown service")}, "NO_SERVICE", 2),
        ({"status": "NOT_SERVING"}, "NOT_SERVING", 1),
    ],
)
def test_grpc_errors(kwargs, code, exit_code, monkeypatch, tmp_path):
    got, data = run(grpc_tool, GRPC_ENV, grpc_driver(**kwargs), monkeypatch, tmp_path)
    assert (data["error"]["code"], got) == (code, exit_code), data


def test_grpc_channel_timeout_explains_tls(monkeypatch, tmp_path):
    monkeypatch.setattr(grpc_tool, "tls_problem", lambda settings: "self-signed certificate")
    got, data = run(grpc_tool, GRPC_ENV, grpc_driver(ready=False), monkeypatch, tmp_path)
    assert (data["error"]["code"], got) == ("TLS_FAILED", 2), data
    assert "self-signed certificate" in data["error"]["message"]


def test_grpc_channel_timeout_without_tls_problem(monkeypatch, tmp_path):
    monkeypatch.setattr(grpc_tool, "tls_problem", lambda settings: None)
    got, data = run(grpc_tool, GRPC_ENV, grpc_driver(ready=False), monkeypatch, tmp_path)
    assert (data["error"]["code"], got) == ("CANNOT_CONNECT", 1), data


def test_grpc_reflection_off_is_not_visible(monkeypatch, tmp_path):
    driver = grpc_driver(services_error=RpcError("UNIMPLEMENTED", "reflection off"))
    got, data = run(grpc_tool, GRPC_ENV, driver, monkeypatch, tmp_path, "--info")
    assert got == 0, data
    assert "not visible" in json.dumps(data["info"])


@pytest.mark.parametrize(
    "env",
    [
        {"GRPC_TARGET": "https://api.example"},
        {"GRPC_METADATA": "novalue"},
        {"GRPC_TLS": "0", "GRPC_CA": "/etc/hosts"},
        {"GRPC_CLIENT_CERT": "/etc/hosts"},
    ],
)
def test_grpc_settings(env, monkeypatch, tmp_path):
    got, data = run(grpc_tool, GRPC_ENV | env, grpc_driver(), monkeypatch, tmp_path)
    assert got == 2, data
