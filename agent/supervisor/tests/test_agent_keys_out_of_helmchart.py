"""The agents' pre-shared keys are not written into the role HelmChart CR.

``kubectl get helmchart -n kube-system -o yaml`` prints ``spec.valuesContent``,
which used to carry every ``<role>.agentKey``. The role apply now writes them
to a Secret next to the CR and references it from ``spec.valuesSecrets``;
helm-controller merges that Secret's values over ``valuesContent``, so the
chart still renders the same values (the #5619 Secrets read them as before).
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
import yaml

from spatium_supervisor import appliance_state, k8s_api, service_lifecycle
from spatium_supervisor.role_orchestrator import compute_target_env, render_env_file

# The autouse ``fake_secrets`` fixture replaces these on ``k8s_api`` for every
# test; the wire-format tests below need the real ones.
_real_apply_secret = k8s_api.apply_secret
_real_read_values_secret = k8s_api.read_values_secret

DNS_KEY = "a" * 48
DHCP_KEY = "b" * 48
LG_KEY = "c" * 48
SECRET = "spatiumddi-appliance-agent-keys"
ASSIGNMENT = {
    "roles": ["dhcp", "dns-bind9", "looking-glass"],
    "dns_group_name": "default",
    "dns_agent_key": DNS_KEY,
    "dhcp_agent_key": DHCP_KEY,
    "lg_agent_key": LG_KEY,
}


def _walk(doc: object):
    if isinstance(doc, dict):
        for k, v in doc.items():
            yield k, v
            yield from _walk(v)
    elif isinstance(doc, list):
        for v in doc:
            yield from _walk(v)


def _apply(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *, live: dict | None = None):
    """Run the role apply for ``ASSIGNMENT`` on a node alone in its k3s and
    return the kwargs ``apply_helmchart`` got."""
    env_file = tmp_path / "role-compose.env"
    target = compute_target_env(ASSIGNMENT)
    env_file.write_text(render_env_file(target), encoding="utf-8")
    got: dict = {}

    def capture(name: str, **kw: object) -> tuple[bool, None]:
        got.update(kw)
        return True, None

    monkeypatch.setattr(appliance_state, "detect_appliance_variant", lambda: "appliance")
    monkeypatch.setattr(appliance_state, "read_cluster_join_state", lambda: (None, None))
    monkeypatch.setattr(
        service_lifecycle,
        "k3s_available",
        lambda: service_lifecycle.K3sEnvironment(available=True),
    )
    monkeypatch.setattr(service_lifecycle, "_read_chart_tarball", lambda: b"chart")
    monkeypatch.setattr(service_lifecycle, "_resolve_node_name", lambda: "")
    monkeypatch.setattr(k8s_api, "_helmchart_values", lambda name, *, namespace: live or {})
    monkeypatch.setattr(k8s_api, "node_role_labels", lambda exclude="", timeout=5.0: (set(), None))
    monkeypatch.setattr(k8s_api, "cluster_node_names", lambda timeout=5.0: (["n"], None))
    monkeypatch.setattr(k8s_api, "apply_helmchart", capture)
    assert service_lifecycle.apply_role_assignment(target.profiles, env_file).state == "ready"
    return got


def test_no_key_is_in_the_values_written_to_the_cr(monkeypatch, tmp_path, fake_secrets) -> None:
    got = _apply(monkeypatch, tmp_path)
    text = yaml.safe_dump(got["values"])
    for key in (DNS_KEY, DHCP_KEY, LG_KEY):
        assert key not in text
    assert "agentKey" not in {k for k, _ in _walk(got["values"])}
    # What is not a key is still in the CR: the role is still switched on.
    assert got["values"]["dnsBind9"]["enabled"] is True
    assert got["values"]["dnsBind9"]["serverGroupName"] == "default"
    assert got["values_secret"] == (SECRET, "values.yaml")


def test_the_keys_are_in_the_secret(monkeypatch, tmp_path, fake_secrets) -> None:
    _apply(monkeypatch, tmp_path)
    keys = fake_secrets.values(SECRET)
    assert keys["dnsBind9"]["agentKey"] == DNS_KEY
    assert keys["dnsPowerdns"]["agentKey"] == DNS_KEY
    assert keys["dnsTechnitium"]["agentKey"] == DNS_KEY
    assert keys["dhcpKea"]["agentKey"] == DHCP_KEY
    assert keys["lookingGlass"]["agentKey"] == LG_KEY
    assert fake_secrets.applied == [("kube-system", SECRET)]


def test_an_older_chart_that_holds_its_keys_in_the_cr_loses_them(
    monkeypatch, tmp_path, fake_secrets
) -> None:
    """The upgrade shape: the live CR was written by a build that put the keys
    in ``valuesContent``. The next apply writes a CR without them and a Secret
    with them, so the helm values are unchanged and the CR is clean."""
    live = {"dnsBind9": {"enabled": True, "agentKey": DNS_KEY}}
    got = _apply(monkeypatch, tmp_path, live=live)
    assert "agentKey" not in {k for k, _ in _walk(got["values"])}
    assert fake_secrets.values(SECRET)["dnsBind9"]["agentKey"] == DNS_KEY


def test_a_kept_agents_key_comes_from_the_secret(monkeypatch, fake_secrets) -> None:
    """Another node's agent is kept on with the key a holder wrote, now read
    from the Secret rather than the CR."""
    fake_secrets.store[("kube-system", SECRET)] = {
        "values.yaml": yaml.safe_dump({"dhcpKea": {"agentKey": DHCP_KEY}})
    }
    monkeypatch.setattr(
        k8s_api,
        "_helmchart_values",
        lambda name, *, namespace: {"dhcpKea": {"enabled": True, "networkMode": "host"}},
    )
    live = service_lifecycle._live_chart_values()
    assert live == {"dhcpKea": {"enabled": True, "networkMode": "host", "agentKey": DHCP_KEY}}
    values = service_lifecycle._build_values([], {})
    out, kept = service_lifecycle.keep_other_nodes_agents(values, live, {"dhcp"})
    assert kept == ["dhcpKea"]
    assert out["dhcpKea"]["agentKey"] == DHCP_KEY


def test_an_unreadable_secret_is_unknown_not_empty(monkeypatch) -> None:
    monkeypatch.setattr(k8s_api, "_helmchart_values", lambda name, *, namespace: {})
    monkeypatch.setattr(k8s_api, "read_values_secret", lambda *a, **k: None)
    assert service_lifecycle._live_chart_values() is None


def test_split_agent_keys_does_not_mutate_its_input() -> None:
    values = {"a": {"enabled": True, "agentKey": "k"}, "b": {"agentKey": ""}, "c": 1}
    public, secret = service_lifecycle.split_agent_keys(values)
    assert public == {"a": {"enabled": True}, "b": {}, "c": 1}
    assert secret == {"a": {"agentKey": "k"}}
    assert values["a"]["agentKey"] == "k"


class _Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict]] = []

    def __call__(self, method, path, body=None, content_type=None, **_):
        self.calls.append((method, path, json.loads(body) if body else {}))
        return 200, b"{}"


def test_apply_helmchart_references_the_secret_and_apply_secret_carries_the_values(
    monkeypatch,
) -> None:
    rec = _Recorder()
    monkeypatch.setattr(k8s_api, "_request", rec)
    assert k8s_api.apply_helmchart(
        "x", chart_content_b64="Yw==", values={"a": 1}, values_secret=("s", "values.yaml")
    ) == (True, None)
    assert _real_apply_secret("s", {"values.yaml": "k: v\n"}) == (True, None)
    chart, secret = rec.calls[0][2], rec.calls[1][2]
    assert chart["spec"]["valuesSecrets"] == [{"name": "s", "keys": ["values.yaml"]}]
    assert "k: v" not in json.dumps(chart)
    assert secret["kind"] == "Secret"
    assert secret["stringData"] == {"values.yaml": "k: v\n"}
    assert rec.calls[1][1].startswith("/api/v1/namespaces/kube-system/secrets/s?")


def test_read_values_secret_decodes_the_key(monkeypatch) -> None:
    raw = base64.b64encode(b"dhcpKea:\n  agentKey: k\n").decode()
    monkeypatch.setattr(
        k8s_api,
        "_request",
        lambda *a, **k: (200, json.dumps({"data": {"values.yaml": raw}}).encode()),
    )
    assert _real_read_values_secret("s", "values.yaml") == {"dhcpKea": {"agentKey": "k"}}
    monkeypatch.setattr(k8s_api, "_request", lambda *a, **k: (404, b""))
    assert _real_read_values_secret("s", "values.yaml") == {}
    monkeypatch.setattr(k8s_api, "_request", lambda *a, **k: (500, b""))
    assert _real_read_values_secret("s", "values.yaml") is None


# ---- firstboot's two HelmCharts --------------------------------------------

FIRSTBOOT = (
    Path(__file__).resolve().parents[3] / "appliance/mkosi.extra/usr/local/bin/spatiumddi-firstboot"
)


def _firstboot_docs(fn_name: str, call: str) -> list[dict]:
    import re
    import subprocess

    src = FIRSTBOOT.read_text(encoding="utf-8")
    fn = re.search(rf"^{fn_name}\(\) \{{.*?^\}}$", src, re.DOTALL | re.MULTILINE)
    assert fn, f"firstboot no longer defines {fn_name}"
    script = f"""
        set -euo pipefail
        {fn.group(0)}
        SPATIUMDDI_VERSION=0.0.0-test
        APP_KEY_SECRET=spatium-control-app-keys
        CHART_APP_SECRET=spatium-control-spatiumddi-app
        DNS_AGENT_KEY_VAL={DNS_KEY}
        DHCP_AGENT_KEY_VAL={DHCP_KEY}
        LG_AGENT_KEY_VAL={LG_KEY}
        APPLIANCE_HOSTNAME_VAL=test
        APPLIANCE_HOST_IPS_VAL=10.0.0.1
        APPLIANCE_API_URL=http://api:8000
        INITIAL_NTP_SERVERS_VAL=""
        CHART_TGZ=/nonexistent
        {call}
    """
    out = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True)
    return [d for d in yaml.safe_load_all(out.stdout) if d]


def _helmchart(docs: list[dict]) -> dict:
    return next(d for d in docs if d["kind"] == "HelmChart")


@pytest.mark.parametrize("role_pods", ["true", "false"])
def test_bootstrap_helmchart_carries_no_agent_key(role_pods: str) -> None:
    docs = _firstboot_docs(
        "_render_appliance_helmchart", f'_render_appliance_helmchart "Yw==" true {role_pods} true'
    )
    spec = _helmchart(docs)["spec"]
    text = yaml.safe_dump(docs)
    assert DNS_KEY not in text and DHCP_KEY not in text
    assert "agentKey" not in {k for k, _ in _walk(yaml.safe_load(spec["valuesContent"]))}


def test_control_helmchart_reads_its_keys_from_a_secret() -> None:
    docs = _firstboot_docs("_render_control_helmchart", '_render_control_helmchart "Yw=="')
    chart = _helmchart(docs)
    # Nothing readable from the CR: not in its values, not anywhere in its spec.
    spec_text = yaml.safe_dump(chart["spec"])
    for key in (DNS_KEY, DHCP_KEY, LG_KEY):
        assert key not in spec_text
    assert chart["spec"]["valuesSecrets"] == [
        {"name": "spatium-control-agent-keys", "keys": ["values.yaml"]}
    ]
    secret = next(d for d in docs if d["kind"] == "Secret")
    assert secret["metadata"] == {"name": "spatium-control-agent-keys", "namespace": "kube-system"}
    keys = yaml.safe_load(secret["stringData"]["values.yaml"])
    assert keys["dnsAgents"]["agentKey"]["value"] == DNS_KEY
    assert keys["dhcpAgents"]["agentKey"]["value"] == DHCP_KEY
    assert keys["lookingGlass"]["agentKey"]["value"] == LG_KEY
    # The api reads it through a secretKeyRef the chart renders, never an api.env literal.
    assert "api" not in keys
    # The Secret is created before the CR that mounts it.
    assert [d["kind"] for d in docs].index("Secret") < [d["kind"] for d in docs].index("HelmChart")


def test_supervisors_rbac_for_the_key_secret_is_one_named_secret() -> None:
    rbac = (
        Path(__file__).resolve().parents[3]
        / "charts/spatiumddi-appliance/templates/supervisor-rbac.yaml"
    ).read_text(encoding="utf-8")
    assert rbac.count(f'resourceNames: ["{SECRET}"]') == 1
    assert 'resources: ["secrets"]' in rbac
    # Nothing but create is open on every Secret.
    assert rbac.count('verbs: ["create"]') == 1
