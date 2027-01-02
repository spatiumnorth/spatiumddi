"""#1261 — the appliance renders the operator's synchronous-replication setting.

The chart refuses ``number >= instances`` and a single instance, and the
instance count moves with the control-plane size, so the supervisor clamps the
saved setting to the live count rather than render something the chart would
reject (a failed render rolls the release back). A control plane that never
sends the field must change nothing.
"""

from __future__ import annotations

import inspect
import json

import yaml

from spatium_supervisor import heartbeat, k8s_api

_ON = {"enabled": True, "method": "first", "number": 2, "data_durability": "preferred"}


def _render(monkeypatch, instances: int, sync, written: dict | None = None) -> dict:
    written = {} if written is None else written

    def request(method, path, body=None, content_type=None):
        if "/helmchartconfigs" in path:
            if method == "GET":
                return (
                    (404, b"")
                    if "doc" not in written
                    else (200, json.dumps({"spec": {"valuesContent": written["doc"]}}).encode())
                )
            written["doc"] = json.loads(body)["spec"]["valuesContent"]
            return (201 if method == "POST" else 200), b"{}"
        if "/helmcharts/" in path:
            return 200, json.dumps({"spec": {"valuesContent": "{}"}}).encode()
        return 404, b""

    monkeypatch.setattr(k8s_api, "_request", request)
    k8s_api.apply_control_plane_overrides(
        instances, "", cnpg_instances=instances, postgres_synchronous=sync
    )
    return yaml.safe_load(written["doc"])["postgresql"]["cnpg"].get("synchronous")


def test_the_saved_setting_is_rendered_into_the_chart_values(monkeypatch) -> None:
    assert _render(monkeypatch, 3, _ON) == {
        "enabled": True,
        "method": "first",
        "number": 2,
        "dataDurability": "preferred",
    }


def test_no_setting_renders_nothing_so_firstboot_values_stand(monkeypatch) -> None:
    assert _render(monkeypatch, 3, None) is None


def test_turning_it_off_switches_off_what_was_rendered(monkeypatch) -> None:
    doc: dict = {}
    assert _render(monkeypatch, 3, _ON, doc)["enabled"] is True
    assert _render(monkeypatch, 3, {"enabled": False}, doc)["enabled"] is False


def test_number_is_clamped_to_the_live_instance_count(monkeypatch) -> None:
    got = _render(monkeypatch, 2, _ON)
    assert got["enabled"] is True and got["number"] == 1


def test_a_single_instance_renders_off_instead_of_failing_the_chart(monkeypatch) -> None:
    assert _render(monkeypatch, 1, _ON) is None


def test_garbage_values_fall_back_to_the_safe_defaults() -> None:
    got = k8s_api.postgres_synchronous_values(
        {"enabled": True, "method": "x", "number": "abc", "data_durability": 5}, 3
    )
    assert got == {"enabled": True, "method": "any", "number": 1, "dataDurability": "required"}
    assert k8s_api.postgres_synchronous_values("nope", 3)["enabled"] is False


def test_the_heartbeat_passes_the_desired_state_to_the_render() -> None:
    src = inspect.getsource(heartbeat.heartbeat_once)
    assert 'body_out.get("desired_postgres_synchronous")' in src


# ── a shrink must not be refused by CloudNativePG's webhook (#1261) ──────────


def _shrink_patch(monkeypatch, current: int, target: int, sync: dict | None) -> dict:
    spec: dict = {
        "instances": current,
        "affinity": {
            "enablePodAntiAffinity": True,
            "podAntiAffinityType": "required",
            "topologyKey": "kubernetes.io/hostname",
        },
    }
    if sync is not None:
        spec["postgresql"] = {"synchronous": sync}
    sent: list[bytes] = []

    def request(method, path, body=None, content_type=None):
        if method == "GET":
            return 200, json.dumps({"spec": spec, "status": {"readyInstances": 1, "instances": 1}})
        sent.append(body)
        return 200, "{}"

    monkeypatch.setattr(k8s_api, "_request", request)
    res = k8s_api.patch_cnpg_instances(target, shrink_past_unready=True)
    assert res.scaled
    return json.loads(sent[0])["spec"]


_BLOCK1 = {"method": "any", "number": 1, "dataDurability": "required"}


def test_shrink_to_one_removes_the_block_in_the_same_patch(monkeypatch) -> None:
    spec = _shrink_patch(monkeypatch, 3, 1, _BLOCK1)
    assert spec["instances"] == 1
    assert spec["postgresql"] == {"synchronous": None}


def test_shrink_to_two_lowers_number_below_instances(monkeypatch) -> None:
    spec = _shrink_patch(monkeypatch, 3, 2, {**_BLOCK1, "number": 2})
    assert spec["instances"] == 2
    assert spec["postgresql"] == {"synchronous": {"number": 1}}


def test_shrink_to_two_with_number_one_leaves_the_block(monkeypatch) -> None:
    spec = _shrink_patch(monkeypatch, 3, 2, _BLOCK1)
    assert "postgresql" not in spec


def test_shrink_without_a_block_touches_nothing(monkeypatch) -> None:
    assert "postgresql" not in _shrink_patch(monkeypatch, 3, 1, None)


def test_grow_never_touches_the_block(monkeypatch) -> None:
    spec = _shrink_patch(monkeypatch, 1, 3, _BLOCK1)
    assert spec["instances"] == 3 and "postgresql" not in spec


def test_render_clamps_on_the_size_the_cluster_is_moving_to(monkeypatch) -> None:
    """The Cluster still reads 3 (a refused shrink): the values must already
    carry the block off for a target of 1, and number 1 for a target of 2."""
    written: dict = {}

    def request(method, path, body=None, content_type=None):
        if "/helmchartconfigs" in path:
            if method == "GET":
                return (404, b"")
            written["doc"] = json.loads(body)["spec"]["valuesContent"]
            return 201, b"{}"
        if "/helmcharts/" in path:
            return 200, json.dumps({"spec": {"valuesContent": "{}"}}).encode()
        return 404, b""

    monkeypatch.setattr(k8s_api, "_request", request)
    cfg = {"enabled": True, "method": "any", "number": 2, "data_durability": "required"}
    for target, want in ((1, False), (2, True)):
        written.clear()
        k8s_api.apply_control_plane_overrides(
            target, "", cnpg_instances=3, cnpg_ready=3, postgres_synchronous=cfg
        )
        syn = yaml.safe_load(written["doc"])["postgresql"]["cnpg"].get("synchronous")
        if want:
            assert syn["enabled"] and syn["number"] == 1
        else:
            assert not syn or syn["enabled"] is False


# ── a demote lowers the block BEFORE the leavers go (#1261) ──────────────────

from .test_heartbeat_node_loss_3020 import seed  # noqa: E402,F401  (the seed-tick fixture)


class _FakeCluster:
    """A CNPG Cluster behind ``_request``: GET serves it, a merge-patch is
    applied and logged, in order, beside whatever else the test records."""

    def __init__(self, instances: int, sync: dict | None, log: list) -> None:
        self.spec: dict = {"instances": instances}
        if sync is not None:
            self.spec["postgresql"] = {"synchronous": dict(sync)}
        self.log = log

    def request(self, method, path, body=None, content_type=None):
        if method == "GET":
            return 200, json.dumps({"spec": self.spec, "status": {}})
        patch = json.loads(body)["spec"]
        self.log.append(("sync-patch", patch))
        pg = self.spec.setdefault("postgresql", {})
        sync = patch["postgresql"]["synchronous"]
        if sync is None:
            pg.pop("synchronous", None)
        else:
            pg["synchronous"] = {**pg.get("synchronous", {}), **sync}
        return 200, "{}"


def _demote_tick(seed, monkeypatch, *, instances, sync, target, cp_size=None):
    log: list = []
    cluster = _FakeCluster(instances, sync, log)
    monkeypatch.setattr(k8s_api, "_request", cluster.request)
    scale = k8s_api.CnpgScale(current=instances, ready=instances, reported=instances)

    def patch_cnpg_instances(*a, **k):
        log.append(("scale", a))
        return scale

    monkeypatch.setattr(k8s_api, "patch_cnpg_instances", patch_cnpg_instances)
    seed.answer["control_plane_size"] = cp_size or instances
    seed.answer["control_plane_size_target"] = target
    assert seed.tick() is True
    seed.keeper.drain(5.0)
    return log, cluster


def test_demote_three_to_one_drops_the_block_before_any_scale_down(seed, monkeypatch) -> None:
    log, cluster = _demote_tick(
        seed, monkeypatch, instances=3, sync={"number": 1, "method": "any"}, target=1
    )
    assert [e[0] for e in log] == ["sync-patch", "scale"]
    assert log[0][1] == {"postgresql": {"synchronous": None}}
    assert "synchronous" not in cluster.spec["postgresql"]
    assert cluster.spec["instances"] == 3  # only the block moved


def test_demote_five_to_three_lowers_number_first(seed, monkeypatch) -> None:
    log, cluster = _demote_tick(
        seed, monkeypatch, instances=5, sync={"number": 3, "method": "any"}, target=3
    )
    assert [e[0] for e in log] == ["sync-patch", "scale"]
    assert log[0][1] == {"postgresql": {"synchronous": {"number": 2}}}


def test_demote_with_the_block_off_issues_no_extra_patch(seed, monkeypatch) -> None:
    log, _ = _demote_tick(seed, monkeypatch, instances=3, sync=None, target=1)
    assert [e[0] for e in log] == ["scale"]


def test_a_block_that_already_fits_is_left_alone(seed, monkeypatch) -> None:
    log, _ = _demote_tick(
        seed, monkeypatch, instances=5, sync={"number": 1, "method": "any"}, target=3
    )
    assert [e[0] for e in log] == ["scale"]


def test_repeating_the_tick_after_the_lowering_is_a_no_op(seed, monkeypatch) -> None:
    log, cluster = _demote_tick(
        seed, monkeypatch, instances=3, sync={"number": 1, "method": "any"}, target=1
    )
    assert [e[0] for e in log] == ["sync-patch", "scale"]
    log.clear()
    assert seed.tick() is True
    seed.keeper.drain(5.0)
    assert [e[0] for e in log] == ["scale"]


def test_a_target_equal_to_the_size_changes_nothing(seed, monkeypatch) -> None:
    log, _ = _demote_tick(
        seed, monkeypatch, instances=3, sync={"number": 1, "method": "any"}, target=3
    )
    assert [e[0] for e in log] == ["scale"]


def test_lower_cnpg_synchronous_ignores_a_target_not_below_the_cluster(monkeypatch) -> None:
    log: list = []
    monkeypatch.setattr(k8s_api, "_request", _FakeCluster(3, {"number": 2}, log).request)
    assert k8s_api.lower_cnpg_synchronous(3) == (False, None)
    assert log == []


def test_the_render_clamps_on_the_demote_target_while_leavers_are_counted(
    monkeypatch,
) -> None:
    """cp_size 3 (leavers still counted), Cluster at 3, target 1: the values
    already carry the block off, so a later helm render cannot re-add it."""
    written: dict = {}

    def request(method, path, body=None, content_type=None):
        if "/helmchartconfigs" in path:
            if method == "GET":
                return 404, b""
            written["doc"] = json.loads(body)["spec"]["valuesContent"]
            return 201, b"{}"
        if "/helmcharts/" in path:
            return 200, json.dumps({"spec": {"valuesContent": "{}"}}).encode()
        return 404, b""

    monkeypatch.setattr(k8s_api, "_request", request)
    cfg = {"enabled": True, "method": "any", "number": 1, "data_durability": "preferred"}
    k8s_api.apply_control_plane_overrides(
        3, "", cnpg_instances=3, postgres_synchronous=cfg, cp_target=1
    )
    syn = yaml.safe_load(written["doc"])["postgresql"]["cnpg"].get("synchronous")
    assert not syn or syn["enabled"] is False


def test_a_target_back_at_the_committed_size_renders_the_block_again(monkeypatch) -> None:
    """The target returns to the committed size (the demoted rows' desired role restored):
    the values carry the saved block again, so the live Cluster gets it back
    through the render (the patch path only ever lowers)."""
    docs: list[str] = []
    stored = {"doc": "{}"}

    def request(method, path, body=None, content_type=None):
        if "/helmchartconfigs" in path:
            if method == "GET":
                return 200, json.dumps({"spec": {"valuesContent": stored["doc"]}}).encode()
            stored["doc"] = json.loads(body)["spec"]["valuesContent"]
            docs.append(stored["doc"])
            return 200, b"{}"
        if "/helmcharts/" in path:
            return 200, json.dumps({"spec": {"valuesContent": "{}"}}).encode()
        return 404, b""

    monkeypatch.setattr(k8s_api, "_request", request)
    cfg = {"enabled": True, "method": "any", "number": 1, "data_durability": "preferred"}
    for target in (1, 3):
        k8s_api.apply_control_plane_overrides(
            3, "", cnpg_instances=3, postgres_synchronous=cfg, cp_target=target
        )
    off, back = (yaml.safe_load(d)["postgresql"]["cnpg"].get("synchronous") for d in docs[-2:])
    assert not off or off["enabled"] is False
    assert back["enabled"] and back["number"] == 1


# ── a leaving member lowers the block BEFORE it fires its leave (#1261) ──────


def _leaver_tick(seed, monkeypatch, *, instances=3, sync=None, enabled=True, target=1, fail=None):
    """One heartbeat of a demoted member (the answer names ``desired_cluster_role
    none``); records the cluster patch and the leave trigger in call order."""
    from spatium_supervisor import appliance_state as st

    log: list = []
    cluster = _FakeCluster(instances, sync, log)

    def request(method, path, body=None, content_type=None):
        if fail and method == "PATCH":
            return fail
        return cluster.request(method, path, body, content_type)

    monkeypatch.setattr(k8s_api, "_request", request)
    monkeypatch.setattr(k8s_api, "patch_cnpg_instances", lambda *a, **k: None)
    monkeypatch.setattr(st, "detect_appliance_variant", lambda: "appliance")
    monkeypatch.setattr(st, "cluster_leave_pending", lambda: True, raising=False)
    monkeypatch.setattr(
        st, "maybe_fire_cluster_leave", lambda role: log.append(("leave", role)) or True
    )
    monkeypatch.setattr(heartbeat, "_leave_sync_gate", heartbeat._LeaveSyncGate())
    seed.answer.update(
        desired_cluster_role="none",
        control_plane_size=instances,
        control_plane_size_target=target,
        desired_postgres_synchronous={"enabled": enabled, "method": "any", "number": 1},
    )
    assert seed.tick() is True
    seed.keeper.drain(5.0)
    return log, cluster


def test_a_leaver_lowers_the_block_before_it_leaves(seed, monkeypatch) -> None:
    log, cluster = _leaver_tick(seed, monkeypatch, sync={"number": 1, "method": "any"})
    assert [e[0] for e in log] == ["sync-patch", "leave"]
    assert "synchronous" not in cluster.spec["postgresql"]


def test_a_leaver_holds_its_leave_while_the_lowering_fails(seed, monkeypatch) -> None:
    monkeypatch.setattr(k8s_api, "_SYNC_LOWER_BACKOFF_S", ())
    log, _ = _leaver_tick(
        seed, monkeypatch, sync={"number": 1, "method": "any"}, fail=(500, b"webhook down")
    )
    assert [e[0] for e in log] == []  # no leave this tick


def test_the_hold_is_bounded_so_a_broken_webhook_cannot_wedge_a_demote(
    seed, monkeypatch
) -> None:
    monkeypatch.setattr(k8s_api, "_SYNC_LOWER_BACKOFF_S", ())
    log, _ = _leaver_tick(
        seed, monkeypatch, sync={"number": 1, "method": "any"}, fail=(500, b"webhook down")
    )
    assert log == []
    gate = heartbeat._leave_sync_gate
    gate.since -= heartbeat._LeaveSyncGate.MAX_HOLD_S + 1  # the bound has passed
    assert seed.tick() is True
    seed.keeper.drain(5.0)
    assert [e[0] for e in log] == ["leave"]


def test_a_leaver_with_the_setting_off_leaves_at_once(seed, monkeypatch) -> None:
    log, _ = _leaver_tick(seed, monkeypatch, sync={"number": 1}, enabled=False)
    assert [e[0] for e in log] == ["leave"]


def test_a_leaver_whose_block_already_fits_leaves_at_once(seed, monkeypatch) -> None:
    # 3 -> 2 with number 1: target 2 > number, nothing to lower.
    log, _ = _leaver_tick(seed, monkeypatch, sync={"number": 1, "method": "any"}, target=2)
    assert [e[0] for e in log] == ["leave"]


# ── the lowering goes to this node's apiserver and is retried (#1261) ────────

import http.client  # noqa: E402
import ssl  # noqa: E402


def _use_config(monkeypatch, *, host_ip: str | None, in_cluster: bool = True) -> None:
    cfg = k8s_api.KubeConfig(
        host="10.43.0.1",
        port=443,
        token="tok",
        ca_path="/ca.crt",
        namespace="spatium",
        in_cluster=in_cluster,
    )
    monkeypatch.setattr(k8s_api, "get_config", lambda: cfg)
    monkeypatch.setattr(k8s_api, "_local_failed_at", None)
    monkeypatch.setattr(k8s_api, "_ssl_context", lambda ca: ssl.create_default_context())
    if host_ip is None:
        monkeypatch.delenv("HOST_IP", raising=False)
    else:
        monkeypatch.setenv("HOST_IP", host_ip)


def _fake_http(monkeypatch, behaviour: dict[str, object]) -> list[tuple[str, int, dict]]:
    """Replace ``HTTPSConnection``: ``behaviour[host]`` is an exception to
    raise on connect, or a status. Records (host, port, headers)."""
    seen: list[tuple[str, int, dict]] = []

    class Conn:
        def __init__(self, host, port, timeout=None, context=None):
            self.host, self.port = host, port

        def request(self, method, path, body=None, headers=None):
            seen.append((self.host, self.port, headers or {}))
            what = behaviour[self.host]
            if isinstance(what, BaseException):
                raise what

        def getresponse(self):
            class R:
                status = 200

                def read(self_inner):
                    return b"ok"

            return R()

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPSConnection", Conn)
    return seen


def test_the_request_goes_to_this_nodes_apiserver_first(monkeypatch) -> None:
    _use_config(monkeypatch, host_ip="192.0.2.7")
    seen = _fake_http(monkeypatch, {"192.0.2.7": 200, "10.43.0.1": 200})
    assert k8s_api._request("GET", "/x") == (200, b"ok")
    assert [(h, p) for h, p, _ in seen] == [("192.0.2.7", 6443)]
    assert seen[0][2]["Authorization"] == "Bearer tok"


def test_an_ipv6_host_ip_is_bracketed_in_the_host_header(monkeypatch) -> None:
    _use_config(monkeypatch, host_ip="2001:db8::7")
    seen = _fake_http(monkeypatch, {"2001:db8::7": 200})
    k8s_api._request("GET", "/x")
    assert seen[0][0] == "2001:db8::7"
    assert seen[0][2]["Host"] == "[2001:db8::7]"


def test_a_failed_local_call_falls_back_to_the_service(monkeypatch) -> None:
    _use_config(monkeypatch, host_ip="192.0.2.7")
    seen = _fake_http(
        monkeypatch, {"192.0.2.7": ConnectionRefusedError(111, "refused"), "10.43.0.1": 200}
    )
    assert k8s_api._request("GET", "/x") == (200, b"ok")
    assert [(h, p) for h, p, _ in seen] == [("192.0.2.7", 6443), ("10.43.0.1", 443)]


def test_a_dead_local_apiserver_is_skipped_for_a_minute(monkeypatch) -> None:
    _use_config(monkeypatch, host_ip="192.0.2.7")
    seen = _fake_http(monkeypatch, {"192.0.2.7": TimeoutError("timed out"), "10.43.0.1": 200})
    clock = [1000.0]
    monkeypatch.setattr(k8s_api.time, "monotonic", lambda: clock[0])
    k8s_api._request("GET", "/x")
    k8s_api._request("GET", "/x")
    assert [h for h, _, _ in seen] == ["192.0.2.7", "10.43.0.1", "10.43.0.1"]
    clock[0] += 61
    k8s_api._request("GET", "/x")
    assert [h for h, _, _ in seen][3:] == ["192.0.2.7", "10.43.0.1"]


def test_without_host_ip_the_service_is_used(monkeypatch) -> None:
    _use_config(monkeypatch, host_ip=None)
    seen = _fake_http(monkeypatch, {"10.43.0.1": 200})
    k8s_api._request("GET", "/x")
    assert [(h, p) for h, p, _ in seen] == [("10.43.0.1", 443)]


def test_the_appliance_chart_sets_host_ip_from_the_node() -> None:
    from pathlib import Path

    text = (
        Path(__file__).resolve().parents[3]
        / "charts/spatiumddi-appliance/templates/supervisor.yaml"
    ).read_text()
    assert "name: HOST_IP" in text and "fieldPath: status.hostIP" in text


class _Flaky:
    """``lower_cnpg_synchronous``'s ``_request``: the first ``fail`` calls
    fail with ``errors`` in turn, then it behaves as a healthy Cluster."""

    def __init__(self, errors: list) -> None:
        self.errors = list(errors)
        self.calls = 0
        self.cluster = _FakeCluster(3, {"number": 1, "method": "any"}, [])

    def request(self, method, path, body=None, content_type=None):
        self.calls += 1
        if self.errors:
            err = self.errors.pop(0)
            if isinstance(err, BaseException):
                raise err
            return err, b'{"message":"failed calling webhook"}'
        return self.cluster.request(method, path, body, content_type)


def test_the_lowering_retries_refused_tls_and_webhook_errors(monkeypatch) -> None:
    flaky = _Flaky(
        [
            RuntimeError("kubeapi GET /x: [Errno 111] Connection refused"),
            RuntimeError("kubeapi GET /x: [SSL: CERTIFICATE_VERIFY_FAILED]"),
            500,
        ]
    )
    monkeypatch.setattr(k8s_api, "_request", flaky.request)
    slept: list[float] = []
    changed, err = k8s_api.lower_cnpg_synchronous_with_retry(1, sleep=slept.append)
    assert (changed, err) == (True, None)
    assert slept == [2.0, 4.0, 8.0]
    assert "synchronous" not in flaky.cluster.spec["postgresql"]


def test_the_lowering_gives_up_after_its_bound(monkeypatch) -> None:
    flaky = _Flaky([RuntimeError("refused")] * 20)
    monkeypatch.setattr(k8s_api, "_request", flaky.request)
    slept: list[float] = []
    changed, err = k8s_api.lower_cnpg_synchronous_with_retry(1, sleep=slept.append)
    assert changed is False and err and "refused" in err
    assert flaky.calls == 4 and len(slept) == 3
    assert sum(slept) <= 20


def test_a_webhook_refusal_is_not_retried(monkeypatch) -> None:
    for code in (403, 422):
        flaky = _Flaky([code] * 20)
        monkeypatch.setattr(k8s_api, "_request", flaky.request)
        slept: list[float] = []
        changed, err = k8s_api.lower_cnpg_synchronous_with_retry(1, sleep=slept.append)
        assert changed is False and err and str(code) in err
        assert slept == [] and flaky.calls == 1
    flaky = _Flaky([429, 408, 503])
    monkeypatch.setattr(k8s_api, "_request", flaky.request)
    assert k8s_api.lower_cnpg_synchronous_with_retry(1, sleep=lambda s: None) == (True, None)


def test_a_healthy_lowering_is_not_retried(monkeypatch) -> None:
    flaky = _Flaky([])
    monkeypatch.setattr(k8s_api, "_request", flaky.request)
    slept: list[float] = []
    assert k8s_api.lower_cnpg_synchronous_with_retry(1, sleep=slept.append) == (True, None)
    assert slept == []


def test_the_heartbeat_retries_the_lowering_and_a_failed_cluster_read_does_not_skip_it(
    seed, monkeypatch
) -> None:
    """The tick's own Cluster read for the values fails (``spec_after`` None),
    and the lowering's first tries fail: it still lands, within the tick."""
    flaky = _Flaky([RuntimeError("kubeapi GET: refused"), 503])
    monkeypatch.setattr(k8s_api, "_request", flaky.request)
    monkeypatch.setattr(k8s_api.time, "sleep", lambda s: None)
    scale = k8s_api.CnpgScale(error="the Cluster could not be read")
    monkeypatch.setattr(k8s_api, "patch_cnpg_instances", lambda *a, **k: scale)
    seed.answer["control_plane_size"] = 3
    seed.answer["control_plane_size_target"] = 1
    assert seed.tick() is True
    seed.keeper.drain(5.0)
    assert "synchronous" not in flaky.cluster.spec["postgresql"]
    assert flaky.calls >= 3
