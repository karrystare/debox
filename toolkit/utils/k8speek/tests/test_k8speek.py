from __future__ import annotations

import datetime as dt
import json

import pytest

from tool_harness import load_util, run_util

kp = load_util("k8speek")
k8s = pytest.importorskip("kubernetes.client")
ApiException = pytest.importorskip("kubernetes.client.exceptions").ApiException
NOW = dt.datetime.now(dt.UTC)


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(kp, "DEFAULT_ENV", tmp_path / "none")


def container(name="app", *, ready=True, restarts=0, waiting=None, message=None, oom=False):
    state = k8s.V1ContainerState(
        waiting=k8s.V1ContainerStateWaiting(reason=waiting, message=message) if waiting else None
    )
    last = k8s.V1ContainerState(terminated=k8s.V1ContainerStateTerminated(
        exit_code=137, reason="OOMKilled")) if oom else None  # fmt: skip
    return k8s.V1ContainerStatus(name=name, ready=ready, restart_count=restarts, image="x",
                                 image_id="", state=state, last_state=last)  # fmt: skip


def pod(name, phase="Running", containers=(), conditions=None, namespace="shop"):
    return k8s.V1Pod(metadata=k8s.V1ObjectMeta(name=name, namespace=namespace),
                     status=k8s.V1PodStatus(phase=phase, container_statuses=list(containers),
                                            conditions=conditions))  # fmt: skip


def deployment(name, wanted, ready):
    return k8s.V1Deployment(
        metadata=k8s.V1ObjectMeta(name=name, namespace="shop"),
        spec=k8s.V1DeploymentSpec(
            replicas=wanted, selector=k8s.V1LabelSelector(), template=k8s.V1PodTemplateSpec()
        ),
        status=k8s.V1DeploymentStatus(ready_replicas=ready),
    )


def node(name, ready="True", pressure=None, cordoned=False):
    conditions = [k8s.V1NodeCondition(type="Ready", status=ready, reason="KubeletReady")]
    if pressure:
        conditions.append(k8s.V1NodeCondition(type=pressure, status="True"))
    return k8s.V1Node(
        metadata=k8s.V1ObjectMeta(name=name),
        spec=k8s.V1NodeSpec(unschedulable=cordoned),
        status=k8s.V1NodeStatus(conditions=conditions),
    )


def event(reason, name, minutes_ago, kind="Warning", count=1, message="boom"):
    return k8s.CoreV1Event(metadata=k8s.V1ObjectMeta(name=f"{name}.1"), type=kind, reason=reason,
                           count=count, message=message,
                           last_timestamp=NOW - dt.timedelta(minutes=minutes_ago),
                           involved_object=k8s.V1ObjectReference(kind="Pod", name=name,
                                                                 namespace="shop"))  # fmt: skip


class Listing:
    def __init__(self, items):
        self.items = items


class FakeCore:
    def __init__(self, pods=(), nodes=(), events=(), nodes_error=None, error=None):
        self.pods, self.nodes, self.events = list(pods), list(nodes), list(events)
        self.nodes_error, self.error, self.calls = nodes_error, error, []

    def _list(self, items, call, *args):
        self.calls.append((call, args))
        if self.error:
            raise ApiException(status=self.error)
        return Listing(items)

    def list_namespaced_pod(self, namespace):
        return self._list(self.pods, "pods", namespace)

    def list_pod_for_all_namespaces(self):
        return self._list(self.pods, "pods-all")

    def list_namespaced_event(self, namespace):
        return self._list(self.events, "events", namespace)

    def list_event_for_all_namespaces(self):
        return self._list(self.events, "events-all")

    def list_node(self):
        if self.nodes_error:
            raise ApiException(status=self.nodes_error)
        return Listing(self.nodes)


class FakeApps:
    def __init__(self, deployments=()):
        self.deployments = list(deployments)

    def list_namespaced_deployment(self, namespace):
        return Listing(self.deployments)

    def list_deployment_for_all_namespaces(self):
        return Listing(self.deployments)


def peek(capsys, monkeypatch, core, apps=None, argv=(), env=None):
    seen = {}

    def fake_apis(env_, context, report):
        seen["context"] = context
        return core, apps or FakeApps()

    monkeypatch.setattr(kp, "apis", fake_apis)
    code, data, out = run_util(kp, list(argv), env or {}, capsys)
    return code, data, out, seen


def test_healthy_cluster(capsys, monkeypatch):
    core = FakeCore(pods=[pod("web-1", containers=[container()]), pod("job-1", "Succeeded")],
                    nodes=[node("n1")], events=[event("BackOff", "old", 120)])  # fmt: skip
    code, data, _, _ = peek(capsys, monkeypatch, core, FakeApps([deployment("web", 1, 1)]))
    assert code == 0, data
    assert data["result"]["problems"] == [] and data["result"]["warning_events"] == []
    assert core.calls[0] == ("pods-all", ())


def test_problems_are_found(capsys, monkeypatch):
    unschedulable = [
        k8s.V1PodCondition(
            type="PodScheduled",
            status="False",
            message="0/3 nodes are available: Insufficient cpu.",
        )
    ]
    core = FakeCore(
        pods=[
            pod(
                "api-1", containers=[container(ready=False, waiting="CrashLoopBackOff", restarts=9)]
            ),
            pod(
                "img-1",
                "Pending",
                [container(ready=False, waiting="ImagePullBackOff", message="nope")],
            ),
            pod("big-1", "Pending", conditions=unschedulable),
            pod("mem-1", containers=[container(oom=True, restarts=1)]),
            pod("slow-1", containers=[container(ready=False)]),
        ],
        nodes=[node("n1", "False"), node("n2", pressure="DiskPressure", cordoned=True)],
        events=[
            event("BackOff", "api-1", 5, count=3),
            event("BackOff", "api-1", 2, count=4),
            event("Started", "api-1", 1, kind="Normal"),
        ],
    )
    code, data, out, _ = peek(capsys, monkeypatch, core, FakeApps([deployment("api", 3, 1)]),
                              ["-n", "shop"])  # fmt: skip
    assert code == 1 and data["error"]["code"] == "PROBLEMS"
    problems = [(p["kind"], p["name"], p["problem"]) for p in data["result"]["problems"]]
    assert ("pod", "api-1", "app: CrashLoopBackOff") in problems
    assert ("pod", "api-1", "app: 9 restarts") in problems
    assert ("pod", "img-1", "app: ImagePullBackOff (nope)") in problems
    assert ("pod", "big-1", "unschedulable: 0/3 nodes are available: Insufficient cpu.") in problems
    assert ("pod", "mem-1", "app: OOMKilled (raise its memory limit)") in problems
    assert ("pod", "slow-1", "not ready (0/1 containers)") in problems
    assert ("deployment", "api", "1/3 ready") in problems
    assert ("node", "n1", "not Ready (KubeletReady)") in problems
    assert {("node", "n2", "DiskPressure"), ("node", "n2", "cordoned")} <= set(problems)
    warnings = data["result"]["warning_events"]
    assert len(warnings) == 1 and warnings[0]["problem"].startswith("BackOff x7")
    assert core.calls[0] == ("pods", ("shop",))


def test_since_limits_events(capsys, monkeypatch):
    core = FakeCore(events=[event("FailedMount", "web-1", 50)])
    _, data, _, _ = peek(capsys, monkeypatch, core, argv=["--since", "30m"])
    assert data["result"]["warning_events"] == []
    _, data, _, _ = peek(capsys, monkeypatch, core, argv=["--since", "2h"])
    assert len(data["result"]["warning_events"]) == 1


def test_nodes_not_listable_only_warns(capsys, monkeypatch):
    code, data, _, _ = peek(capsys, monkeypatch, FakeCore(nodes_error=403), argv=["-n", "shop"])
    assert code == 0 and "Nodes not checked" in data["warnings"][0]


@pytest.mark.parametrize(
    ("status", "code", "exit_code"),
    [(401, "LOGIN_FAILED", 3), (403, "DENIED", 3), (404, "NO_NAMESPACE", 2), (500, "API_ERROR", 1)],
)
def test_api_errors(capsys, monkeypatch, status, code, exit_code):
    got, data, _, _ = peek(capsys, monkeypatch, FakeCore(error=status), argv=["-n", "x"])
    assert got == exit_code and data["error"]["code"] == code


def test_context_from_argument_or_setting(capsys, monkeypatch):
    _, _, _, seen = peek(capsys, monkeypatch, FakeCore(), argv=["--context", "prod"])
    assert seen["context"] == "prod"
    _, _, _, seen = peek(capsys, monkeypatch, FakeCore(), env={"K8SPEEK_CONTEXT": "stage"})
    assert seen["context"] == "stage"


KUBECONFIG = """apiVersion: v1
kind: Config
clusters:
- name: c
  cluster: {server: "https://127.0.0.1:1", insecure-skip-tls-verify: true}
users:
- name: u
  user: {token: TOKEN}
contexts:
- name: kind
  context: {cluster: c, user: u}
current-context: kind
"""


def test_kubeconfig_token_is_never_shown(capsys, tmp_path):
    token = "kube-" + "t0ken-abc"
    path = tmp_path / "config"
    path.write_text(KUBECONFIG.replace("TOKEN", token))
    code, data, out = run_util(kp, ["-n", "x"], {"K8SPEEK_KUBECONFIG": str(path)}, capsys)
    assert code == 1 and data["error"]["code"] == "UNREACHABLE"
    assert token not in json.dumps(data) + out


def test_missing_context(capsys, tmp_path):
    path = tmp_path / "config"
    path.write_text(KUBECONFIG)
    code, data, _ = run_util(kp, ["--context", "nope"], {"K8SPEEK_KUBECONFIG": str(path)}, capsys)
    assert code == 2 and data["error"]["code"] == "NO_CONTEXT"


def test_bad_since(capsys):
    code, data, _ = run_util(kp, ["--since", "soon"], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"


def test_self_test(capsys):
    code, data, _ = run_util(kp, ["--self-test"], {}, capsys)
    assert code == 0, data
