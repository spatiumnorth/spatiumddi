"""Shared fixtures for the supervisor tests."""

from __future__ import annotations

import pytest

from spatium_supervisor import k8s_api


@pytest.fixture(autouse=True)
def _node_memory_for_dns_sizing(monkeypatch: pytest.MonkeyPatch) -> None:
    """#2223 — the role apply reads the node list to size dns-bind9's memory
    limit. Tests that stub the kubeapi piecemeal did not stub that read, and an
    unreadable node list fails the apply by design, so give every test an 8 GiB
    cluster (the 2Gi floor, the chart's own default). The sizing tests replace
    it with their own."""
    monkeypatch.setattr(k8s_api, "dns_sizing_memory_mib", lambda **_k: (8192, None))


@pytest.fixture(autouse=True)
def _no_apply_grace_leak(monkeypatch: pytest.MonkeyPatch) -> None:
    """#2833 — ``watchdog.note_apply`` stamps module state, and a role apply in
    one test must not put the next test's watchdog pass inside its grace."""
    from spatium_supervisor import watchdog

    monkeypatch.setattr(watchdog, "_last_apply_at", None, raising=False)


@pytest.fixture(autouse=True)
def _signing_mode_reset() -> None:
    """#3631 — the signing form is process state a heartbeat answer moves;
    one test's mocked control plane must not set the next test's form."""
    from spatium_supervisor import cert_auth

    cert_auth._reset_signing_mode()


@pytest.fixture(autouse=True)
def _api_tls_upgrade_window(monkeypatch: pytest.MonkeyPatch) -> None:
    """#4430 — the in-cluster api is addressed over TLS unless the last attempt
    found no listener. The older node-local tests are about WHICH Service is
    used and how it fails over, not the scheme, so they run inside the
    upgrade window (plain http); ``test_api_tls_4430`` leaves the window."""
    from spatium_supervisor import heartbeat

    monkeypatch.setitem(heartbeat._api_tls, "seen", False)
    monkeypatch.setitem(heartbeat._api_tls, "http_until", float("inf"))


class FakeSecrets:
    """In-memory stand-in for the kubeapi Secrets the role apply writes (the
    agents' keys, kept out of the HelmChart CR). ``store`` maps
    ``(namespace, name)`` to the ``stringData`` last applied."""

    def __init__(self) -> None:
        self.store: dict[tuple[str, str], dict[str, str]] = {}
        self.applied: list[tuple[str, str]] = []

    def apply_secret(self, name, string_data, *, namespace="kube-system"):
        self.store[(namespace, name)] = dict(string_data)
        self.applied.append((namespace, name))
        return True, None

    def delete_secret(self, name, namespace="kube-system"):
        self.store.pop((namespace, name), None)
        return True, None

    def read_values_secret(self, name, key, *, namespace="kube-system"):
        import yaml

        raw = self.store.get((namespace, name), {}).get(key)
        return (yaml.safe_load(raw) or {}) if raw else {}

    def values(self, name: str, key: str = "values.yaml", namespace: str = "kube-system") -> dict:
        return self.read_values_secret(name, key, namespace=namespace)


@pytest.fixture(autouse=True)
def fake_secrets(monkeypatch: pytest.MonkeyPatch) -> FakeSecrets:
    """The role apply writes the agents' keys to a Secret before the HelmChart;
    tests that stub the kubeapi piecemeal did not stub that, so give every test
    a store. A test reads what was written through the returned object."""
    fake = FakeSecrets()
    monkeypatch.setattr(k8s_api, "apply_secret", fake.apply_secret)
    monkeypatch.setattr(k8s_api, "delete_secret", fake.delete_secret)
    monkeypatch.setattr(k8s_api, "read_values_secret", fake.read_values_secret)
    return fake
