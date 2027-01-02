"""Minimal Kubernetes API client for the k3s lifecycle path (#183).

Mirrors the ``docker_api.py`` shape: direct HTTP calls against the
local k3s apiserver, no shelling to ``kubectl``. Goes through the
same in-cluster service-account token + CA bundle the k8s Python
client would use, just without pulling in the full ``kubernetes``
library (which has ~30 transitive deps + significant import-time
cost).

The supervisor runs as an in-cluster pod once Phase 3 lands; the
service-account auto-mount at /var/run/secrets/kubernetes.io/
serviceaccount/{token,ca.crt} provides everything. When the
supervisor is launched outside of a pod (legacy compose path,
local dev), the env loader falls back to /etc/rancher/k3s/k3s.yaml
parsed for the operator-equivalent admin context.

Failure modes match docker_api: any error returns an empty / sentinel
result + a structlog warning. The supervisor's lifecycle module
converts those to a ``failed`` state so heartbeats surface them.
"""

from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

import structlog
import yaml

log = structlog.get_logger(__name__)

# Service-account-mount paths. Always present when the supervisor
# runs as an in-cluster pod; absent in legacy / dev / before-pod
# contexts.
_SA_TOKEN_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
_SA_CA_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
_SA_NAMESPACE_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/namespace")

# In-cluster apiserver — k8s exposes itself at this fixed env-derived
# host:port from inside any pod via the service-account auto-config.
_INCLUSTER_HOST_ENV = "KUBERNETES_SERVICE_HOST"
_INCLUSTER_PORT_ENV = "KUBERNETES_SERVICE_PORT"

# Fallback when the supervisor isn't running in a pod yet — read the
# operator's admin kubeconfig from the host bind mount.
_HOST_KUBECONFIG_PATH = Path("/etc/rancher/k3s/k3s.yaml")


@dataclass(frozen=True)
class KubeConfig:
    """Resolved connection params for the k3s apiserver.

    Three possible sources, in priority order:
      1. **In-cluster** — service-account token + ca.crt mounted by
         the kubelet. The standard "I'm a pod" path.
      2. **Host kubeconfig** — /etc/rancher/k3s/k3s.yaml mounted via
         hostPath on the supervisor pod (Phase 1 default). Used until
         the supervisor migrates to in-cluster auth.
      3. **None** — k3s isn't running here. Callers fall back to the
         docker-compose path.
    """

    host: str
    port: int
    token: str | None
    ca_path: str | None
    namespace: str
    # Mark whether this was an in-cluster resolution. Phase 4 widens
    # the kubeapi bind; for now host-kubeconfig means "we ARE on this
    # appliance + k3s is up but we're not yet a pod".
    in_cluster: bool = False


@dataclass
class PodStatus:
    """Trimmed kubeapi Pod state for the watchdog. Same shape the
    docker_api.list_running_containers result feeds into watchdog
    today — let's pretend the heartbeat-side renderer doesn't care
    which runtime answered."""

    name: str
    namespace: str
    status: str  # Pending / Running / Succeeded / Failed / Unknown
    container_statuses: list[dict[str, Any]] = field(default_factory=list)
    labels: dict[str, str] = field(default_factory=dict)
    # #2018 — ``spec.nodeName``, so the watchdog can tell this node's pod of
    # a DaemonSet from another node's, and each container's
    # ``resources.limits.memory`` (``"2Gi"``), so an ``OOMKilled`` report can
    # name the limit that was hit.
    node_name: str = ""
    memory_limits: dict[str, str] = field(default_factory=dict)


def _resolve_config() -> KubeConfig | None:
    """Pick the right kubeapi connection params for the current
    process. Returns ``None`` when neither in-cluster nor a host
    kubeconfig is available — the caller treats that as "k3s isn't
    here, fall back to docker compose"."""
    # Path 1: in-cluster pod with auto-mounted service account.
    host = os.environ.get(_INCLUSTER_HOST_ENV)
    port_s = os.environ.get(_INCLUSTER_PORT_ENV)
    if host and port_s and _SA_TOKEN_PATH.exists() and _SA_CA_PATH.exists():
        try:
            token = _SA_TOKEN_PATH.read_text(encoding="utf-8").strip()
            ns = (
                _SA_NAMESPACE_PATH.read_text(encoding="utf-8").strip()
                if _SA_NAMESPACE_PATH.exists()
                else "default"
            )
            return KubeConfig(
                host=host,
                port=int(port_s),
                token=token,
                ca_path=str(_SA_CA_PATH),
                namespace=ns,
                in_cluster=True,
            )
        except (OSError, ValueError) as exc:
            log.warning("supervisor.k8s_api.sa_read_failed", error=str(exc))

    # Path 2: host kubeconfig (operator-admin auth via the kubelet's
    # generated cert). Parse minimally — we only need host:port +
    # the embedded client cert/key for TLS.
    if _HOST_KUBECONFIG_PATH.exists():
        try:
            return _parse_host_kubeconfig(_HOST_KUBECONFIG_PATH)
        except (OSError, ValueError, KeyError) as exc:
            log.warning("supervisor.k8s_api.kubeconfig_parse_failed", error=str(exc))
    return None


def _parse_host_kubeconfig(path: Path) -> KubeConfig:
    """Read host kubeconfig at ``path`` and return a KubeConfig.

    Intentionally minimal — only extracts ``cluster.server`` (host +
    port) and ``user.token`` if present. Client-cert auth from the
    standard k3s kubeconfig isn't supported in this minimal client
    (would require parsing PEM + driving SSLContext mTLS — defer to
    the in-cluster path which uses service-account bearer tokens).
    Falls through to return a KubeConfig with token=None; callers
    that hit a 401 should log + return empty.

    Phase 4 widens this: once the supervisor's mTLS cert doubles as
    a k8s client cert, we'll thread the SupervisorIdentity's
    private key in here. Phase 3 sticks with the in-cluster SA path
    once the supervisor is podified — this branch is only used
    pre-podification (legacy compose where someone still wants
    introspection).
    """
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    contexts = {c["name"]: c["context"] for c in data.get("contexts") or []}
    current = data.get("current-context")
    if current not in contexts:
        raise KeyError(f"current-context {current!r} not in kubeconfig contexts")
    ctx = contexts[current]
    clusters = {c["name"]: c["cluster"] for c in data.get("clusters") or []}
    users = {u["name"]: u["user"] for u in data.get("users") or []}
    cluster = clusters[ctx["cluster"]]
    user = users[ctx["user"]]

    server = cluster["server"]
    # k3s default: https://127.0.0.1:6443
    if server.startswith("https://"):
        rest = server[len("https://") :]
    elif server.startswith("http://"):
        rest = server[len("http://") :]
    else:
        rest = server
    if ":" in rest:
        host_part, port_part = rest.rsplit(":", 1)
        port = int(port_part.split("/")[0])
    else:
        host_part = rest.split("/")[0]
        port = 6443

    # Host kubeconfig path doesn't ship a CA path we can use directly;
    # the CA bytes are inline (base64-encoded). Write a CA-bundle file
    # once at process start under the supervisor's own state dir —
    # NOT /tmp, which would be a predictable filename on a world-
    # writable dir (issue #235: symlink-race vector since the
    # supervisor runs privileged). ``O_NOFOLLOW`` defends against a
    # symlink even within state_dir on the off chance another
    # writer can drop one there.
    ca_path: str | None = None
    ca_b64 = cluster.get("certificate-authority-data")
    if ca_b64:
        import base64  # noqa: PLC0415

        state_dir = Path(os.environ.get("STATE_DIR", "/var/lib/spatium-supervisor"))
        try:
            state_dir.mkdir(parents=True, exist_ok=True)
            target = state_dir / ".k3s-ca.crt"
            # Open with O_NOFOLLOW so a pre-existing symlink at the
            # target path isn't followed. O_CREAT + O_TRUNC make the
            # write idempotent across process restarts.
            fd = os.open(
                str(target),
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
                0o600,
            )
            try:
                os.write(fd, base64.b64decode(ca_b64))
            finally:
                os.close(fd)
            ca_path = str(target)
        except OSError as exc:
            log.warning("supervisor.k8s_api.ca_write_failed", error=str(exc))

    return KubeConfig(
        host=host_part,
        port=port,
        token=user.get("token"),
        ca_path=ca_path,
        namespace="default",
        in_cluster=False,
    )


# Cache the resolved config (host / port / CA) for the supervisor's
# lifetime. The in-cluster service-account token is NOT part of that
# cache: the kubelet rotates the projected token file in place and the
# apiserver refuses the old one once its lifetime ends (#5587), so
# ``current_token`` re-reads it.
_config_cache: KubeConfig | None = None
_config_resolved: bool = False


def get_config() -> KubeConfig | None:
    """Resolve kubeapi connection params once + cache for the
    supervisor's lifetime."""
    global _config_cache, _config_resolved
    if not _config_resolved:
        _config_cache = _resolve_config()
        _config_resolved = True
    return _config_cache


# Re-read the projected token at most this often (client-go does the same).
_TOKEN_REFRESH_SECONDS = 60.0
_token_lock = threading.Lock()
_token_value: str | None = None
_token_read_at: float | None = None


def current_token(*, force: bool = False) -> str | None:
    """Bearer token for the kubeapi, re-read when the cached copy is older
    than 60 s (or immediately with ``force``). Only the in-cluster
    service-account token rotates; a kubeconfig token is returned as
    resolved. A failed read keeps the last good token. Never logged."""
    global _token_value, _token_read_at
    cfg = get_config()
    if cfg is None:
        return None
    if not cfg.in_cluster:
        return cfg.token
    with _token_lock:
        now = time.monotonic()
        if (
            force
            or _token_read_at is None
            or now - _token_read_at >= _TOKEN_REFRESH_SECONDS
        ):
            try:
                _token_value = _SA_TOKEN_PATH.read_text(encoding="utf-8").strip()
            except OSError as exc:
                log.warning("supervisor.k8s_api.token_reread_failed", error=str(exc))
                if _token_value is None:
                    _token_value = cfg.token
            _token_read_at = now
        return _token_value


def rotated_token_after_401(sent: str | None) -> str | None:
    """After a 401: re-read the token now and return it only if it differs
    from the one that was sent, i.e. a retry can help. ``None`` means do not
    retry, so a caller retries at most once and a genuinely refused token
    never loops."""
    new = current_token(force=True)
    return new if new and new != sent else None


def _ssl_context(ca_path: str | None) -> ssl.SSLContext:
    """Build an SSLContext that verifies the kubeapi server cert.

    Issue #233 — refuses to connect when no CA path is resolvable.
    The pre-#233 fallback silently dropped to ``verify_mode=CERT_NONE``
    with only a log.warning; the supervisor runs privileged and even
    a loopback channel is MITM-able by a tampered cni / sidecar.
    Operators on dev boxes pointed at a self-signed kubeapi can
    explicitly opt out by setting ``SPATIUM_INSECURE_SKIP_TLS_VERIFY=1``
    in the supervisor env.
    """
    ctx = ssl.create_default_context()
    if ca_path:
        ctx.load_verify_locations(cafile=ca_path)
        return ctx
    if os.environ.get("SPATIUM_INSECURE_SKIP_TLS_VERIFY") == "1":
        log.warning("supervisor.k8s_api.ssl_unverified_opt_in")
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    raise RuntimeError(
        "k8s_api: refusing to build TLS context — no CA path resolved "
        "and SPATIUM_INSECURE_SKIP_TLS_VERIFY is not set. Inspect the "
        "host kubeconfig at /etc/rancher/k3s/k3s.yaml for a missing "
        "``certificate-authority-data:`` field, or set the env var "
        "explicitly for a dev / self-signed setup."
    )


_HOST_IP_ENV = "HOST_IP"
# A local-apiserver attempt that finds nothing listening fails in milliseconds;
# the cap only bounds one that hangs, so the fallback still has its turn.
_LOCAL_APISERVER_TIMEOUT_S = 3.0
# k3s's apiserver port: the ``kubernetes`` Service exposes it as 443.
_LOCAL_APISERVER_PORT = 6443
# After a connection-level failure the local apiserver is not tried again for
# this long: a port that DROPs costs the whole timeout on every call, a refused
# one is instant but pointless to repeat. The fallback serves meanwhile.
_LOCAL_APISERVER_RETRY_AFTER_S = 60.0
_local_failed_at: float | None = None


def _local_apiserver_host(cfg: KubeConfig) -> str | None:
    """This node's own apiserver address (#1261): ``HOST_IP`` (the downward
    API's ``status.hostIP``), when the supervisor is a pod. k3s serves it on
    the same port as the ``kubernetes`` Service and its certificate carries
    the node's IPs as SANs, signed by the cluster CA the pod already trusts.

    The Service spreads requests over EVERY apiserver, a leaving member's
    included, and a member that is tearing k3s down refuses the connection or
    presents a certificate from a new CA. Node-local, the supervisor reaches
    the one apiserver that is staying. ``None`` off-cluster or with no
    ``HOST_IP``: the Service path, as before."""
    if not cfg.in_cluster:
        return None
    ip = os.environ.get(_HOST_IP_ENV, "").strip()
    return ip or None


def _http_request(
    host: str,
    port: int,
    cfg: KubeConfig,
    method: str,
    path: str,
    *,
    body: bytes | None,
    content_type: str | None,
    timeout: float,
    token: str | None,
) -> tuple[int, bytes]:
    conn = http.client.HTTPSConnection(
        host, port, timeout=timeout, context=_ssl_context(cfg.ca_path)
    )
    try:
        host_header = f"[{host}]" if ":" in host else host
        headers = {"Host": host_header, "Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if content_type:
            headers["Content-Type"] = content_type
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read()
    except (OSError, socket.timeout, ssl.SSLError) as exc:
        raise RuntimeError(f"kubeapi {method} {path}: {exc}") from exc
    finally:
        conn.close()


def _request(
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    content_type: str | None = None,
    timeout: float = 10.0,
    _retried: bool = False,
) -> tuple[int, bytes]:
    """Issue a request to the kubeapi server. Returns
    ``(status_code, response_body)``. Raises ``RuntimeError`` on
    transport-level failures (DNS, connect timeout, TLS handshake).

    In a pod with ``HOST_IP`` set the request goes to THIS node's apiserver
    first (#1261, ``_local_apiserver_host``), and falls back to the
    ``kubernetes`` Service only when that attempt fails at connection level
    (refused, timed out, TLS). An HTTP answer, error status included, is
    returned as it came: a request the apiserver took is not sent twice,
    with one exception (#5587): a 401 in a pod whose projected token has
    rotated since it was read is retried once with the new token."""
    cfg = get_config()
    if cfg is None:
        raise RuntimeError("k3s kubeapi not reachable (no config resolved)")
    global _local_failed_at
    token = current_token()
    status: int | None = None
    data = b""
    local = _local_apiserver_host(cfg)
    if (
        local
        and local != cfg.host
        and (
            _local_failed_at is None
            or time.monotonic() - _local_failed_at >= _LOCAL_APISERVER_RETRY_AFTER_S
        )
    ):
        try:
            resp = _http_request(
                local,
                _LOCAL_APISERVER_PORT,
                cfg,
                method,
                path,
                body=body,
                content_type=content_type,
                timeout=min(timeout, _LOCAL_APISERVER_TIMEOUT_S),
                token=token,
            )
            _local_failed_at = None
            status, data = resp
        except RuntimeError as exc:
            _local_failed_at = time.monotonic()
            log.info(
                "supervisor.k8s_api.local_apiserver_failed",
                error=str(exc),
                skipped_for_s=_LOCAL_APISERVER_RETRY_AFTER_S,
            )
    if status is None:
        status, data = _http_request(
            cfg.host,
            cfg.port,
            cfg,
            method,
            path,
            body=body,
            content_type=content_type,
            timeout=timeout,
            token=token,
        )
    if status == 401 and not _retried and cfg.in_cluster:
        # #5587 — the projected token rotated under us: retry once.
        if rotated_token_after_401(token):
            return _request(
                method,
                path,
                body=body,
                content_type=content_type,
                timeout=timeout,
                _retried=True,
            )
    return status, data


def check_kubeapi_ready(timeout: float = 2.0) -> bool:
    """Probe ``/readyz`` — returns True iff kubeapi reports OK.

    Used by the watchdog (Phase 3) to decide whether to take action.
    Sub-2s timeout so a wedged apiserver doesn't stall the heartbeat
    loop."""
    try:
        status, body = _request("GET", "/readyz", timeout=timeout)
    except RuntimeError as exc:
        log.warning("supervisor.k8s_api.readyz_failed", error=str(exc))
        return False
    return status == 200 and body.strip() == b"ok"


def list_pods(
    namespace: str = "spatium", label_selector: str | None = None
) -> list[PodStatus]:
    """List pods in ``namespace``, optionally filtered by
    ``label_selector`` (standard kubeapi label-selector syntax).

    Returns ``[]`` on any error — same fail-soft semantics as
    ``docker_api.list_running_containers``."""
    path = f"/api/v1/namespaces/{quote(namespace)}/pods"
    if label_selector:
        path += f"?labelSelector={quote(label_selector)}"
    try:
        status, body = _request("GET", path)
    except RuntimeError as exc:
        log.warning("supervisor.k8s_api.list_pods_failed", error=str(exc))
        return []
    if status != 200:
        log.warning(
            "supervisor.k8s_api.list_pods_status", status=status, body=body[:200]
        )
        return []
    try:
        data = json.loads(body)
    except json.JSONDecodeError as exc:
        log.warning("supervisor.k8s_api.list_pods_decode_failed", error=str(exc))
        return []
    out: list[PodStatus] = []
    for item in data.get("items") or []:
        meta = item.get("metadata") or {}
        spec = item.get("spec") or {}
        status_block = item.get("status") or {}
        limits: dict[str, str] = {}
        for c in spec.get("containers") or []:
            mem = ((c.get("resources") or {}).get("limits") or {}).get("memory")
            if c.get("name") and mem:
                limits[str(c["name"])] = str(mem)
        out.append(
            PodStatus(
                name=meta.get("name") or "",
                namespace=meta.get("namespace") or namespace,
                status=status_block.get("phase") or "Unknown",
                container_statuses=status_block.get("containerStatuses") or [],
                labels=meta.get("labels") or {},
                node_name=spec.get("nodeName") or "",
                memory_limits=limits,
            )
        )
    return out


def read_configmap(name: str, namespace: str = "spatium") -> dict[str, str] | None:
    """The ``data`` of a ConfigMap in THIS node's cluster, or None when there
    is none or it cannot be read."""
    path = f"/api/v1/namespaces/{quote(namespace)}/configmaps/{quote(name)}"
    try:
        status, body = _request("GET", path)
        if status != 200:
            return None
        return dict(json.loads(body).get("data") or {})
    except (RuntimeError, OSError, ValueError, TypeError, AttributeError):
        return None


def apply_secret(
    name: str,
    string_data: dict[str, str],
    *,
    namespace: str = "kube-system",
) -> tuple[bool, str | None]:
    """Create or update an ``Opaque`` Secret from ``string_data``.

    Server-side apply under the supervisor's field manager, so the keys the
    caller leaves out are dropped on the next write. Used for the chart values
    that must not sit in a ``HelmChart``'s ``spec.valuesContent``
    (:func:`apply_helmchart`'s ``values_secret``)."""
    body = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": name, "namespace": namespace},
        "type": "Opaque",
        "stringData": string_data,
    }
    path = (
        f"/api/v1/namespaces/{quote(namespace)}/secrets/{quote(name)}"
        "?fieldManager=spatium-supervisor&force=true"
    )
    try:
        status, resp = _request(
            "PATCH",
            path,
            body=json.dumps(body).encode("utf-8"),
            content_type="application/apply-patch+yaml",
        )
    except RuntimeError as exc:
        return False, str(exc)
    if status in (200, 201):
        return True, None
    return False, f"kubeapi status {status}: {resp[:200]!r}"


def delete_secret(name: str, namespace: str = "kube-system") -> tuple[bool, str | None]:
    """Delete a Secret; an absent one counts as deleted."""
    path = f"/api/v1/namespaces/{quote(namespace)}/secrets/{quote(name)}"
    try:
        status, resp = _request("DELETE", path)
    except RuntimeError as exc:
        return False, str(exc)
    if status in (200, 202, 404):
        return True, None
    return False, f"kubeapi status {status}: {resp[:200]!r}"


def read_values_secret(name: str, key: str, *, namespace: str = "kube-system") -> dict | None:
    """The YAML mapping stored under ``key`` of Secret ``name``.

    ``{}`` when the Secret or the key is absent or empty (nothing was ever
    written there); ``None`` when the answer is unknown (kubeapi unreachable,
    an unexpected status, an unparseable value). Same contract as
    :func:`_helmchart_values`: an unknown read is never an empty one."""
    path = f"/api/v1/namespaces/{quote(namespace)}/secrets/{quote(name)}"
    try:
        status, resp = _request("GET", path)
    except (RuntimeError, OSError) as exc:
        log.warning("supervisor.values_secret.read_failed", secret=name, error=str(exc))
        return None
    if status == 404:
        return {}
    if status != 200:
        log.warning("supervisor.values_secret.read_failed", secret=name, status=status)
        return None
    try:
        raw = ((json.loads(resp).get("data") or {}).get(key) or "").strip()
        doc = yaml.safe_load(base64.b64decode(raw).decode("utf-8")) if raw else None
    except (ValueError, AttributeError, yaml.YAMLError):
        log.warning("supervisor.values_secret.unparseable", secret=name)
        return None
    if doc is None:
        return {}
    if not isinstance(doc, dict):
        log.warning("supervisor.values_secret.not_a_mapping", secret=name)
        return None
    return doc


def apply_helmchart(
    name: str,
    *,
    chart_content_b64: str,
    values: dict[str, Any],
    target_namespace: str = "spatium",
    chart_namespace: str = "kube-system",
    values_secret: tuple[str, str] | None = None,
) -> tuple[bool, str | None]:
    """Create or update a ``HelmChart`` custom resource (k3s's
    built-in helm-controller picks it up + runs helm upgrade).

    ``chart_content_b64`` is the base64-encoded chart tarball (output
    of ``helm package`` then ``base64``). Air-gap-friendly: no chart
    repo lookup, no registry call — the entire chart ships in the
    HelmChart CR body.

    ``values`` is rendered as YAML in ``spec.valuesContent`` so the
    chart sees the operator's per-role flags + the supervisor's
    derived control-plane URL.

    ``values_secret`` is ``(secret name, key)`` of a Secret in
    ``chart_namespace`` whose YAML values helm-controller merges over
    ``valuesContent`` (``spec.valuesSecrets``): what must not be readable from
    the CR itself goes there.

    #6605 — this release carries the cluster's DNS and DHCP servers, so a run
    helm refuses must not uninstall it (``failurePolicy``, see
    ``_FAILURE_POLICY``), and a field of this chart that somebody set by hand
    must not refuse the next change: ``forceConflicts`` lets helm take it back.
    Helm applies only what the chart renders, so what else is written to these
    objects stays (a restart's ``restartedAt`` annotation). The control release
    does without the flag: the seed sizes the database Cluster by hand (#1313).

    Returns ``(success, error_string)``. Same idempotent shape as
    apply_role_assignment in the compose path: re-applying with the
    same content is a no-op for k3s's helm-controller (Helm tracks
    revision diffs internally).
    """
    values_yaml = yaml.safe_dump(values, default_flow_style=False, sort_keys=False)
    spec: dict[str, Any] = {
        "chartContent": chart_content_b64,
        "targetNamespace": target_namespace,
        "createNamespace": True,
        "failurePolicy": _FAILURE_POLICY,
        "forceConflicts": True,
        "valuesContent": values_yaml,
    }
    if values_secret:
        spec["valuesSecrets"] = [{"name": values_secret[0], "keys": [values_secret[1]]}]
    body = {
        "apiVersion": "helm.cattle.io/v1",
        "kind": "HelmChart",
        "metadata": {"name": name, "namespace": chart_namespace},
        "spec": spec,
    }
    payload = json.dumps(body).encode("utf-8")
    # Server-side apply with field manager — k3s's helm-controller is
    # the field manager for HelmChart objects on the same fields, so
    # we ack co-ownership.
    path = (
        f"/apis/helm.cattle.io/v1/namespaces/{quote(chart_namespace)}"
        f"/helmcharts/{quote(name)}"
        "?fieldManager=spatium-supervisor&force=true"
    )
    try:
        status, resp = _request(
            "PATCH",
            path,
            body=payload,
            content_type="application/apply-patch+yaml",
        )
    except RuntimeError as exc:
        return False, str(exc)
    if status in (200, 201):
        return True, None
    return False, f"kubeapi status {status}: {resp[:200]!r}"


def delete_helmchart(
    name: str, chart_namespace: str = "kube-system"
) -> tuple[bool, str | None]:
    """Delete a HelmChart CR. k3s's helm-controller catches the
    delete event and runs ``helm uninstall``. Idempotent — deleting
    a non-existent CR returns success."""
    path = f"/apis/helm.cattle.io/v1/namespaces/{quote(chart_namespace)}/helmcharts/{quote(name)}"
    try:
        status, resp = _request("DELETE", path)
    except RuntimeError as exc:
        return False, str(exc)
    if status in (200, 202, 404):
        return True, None
    return False, f"kubeapi status {status}: {resp[:200]!r}"


def list_etcd_snapshots() -> list[dict[str, Any]]:
    """List recoverable etcd snapshots from the k3s ``ETCDSnapshotFile``
    cluster-scoped CRs (#272 Phase 9b).

    k3s ≥ 1.26 materialises one ``etcdsnapshotfile.k3s.cattle.io`` object
    per on-disk (and S3) snapshot — the same source ``k3s etcd-snapshot
    list`` reads — so the supervisor reads them over the kubeapi it
    already talks to, with NO host ``k3s`` binary or etcd access needed.

    Returns ``[{name, location, node_name, size, created_at}]`` sorted
    newest-first, or ``[]`` on any error (older k3s without the CRD, a
    kubeapi blip, or a non-seed node whose read 403s)."""
    path = "/apis/k3s.cattle.io/v1/etcdsnapshotfiles"
    try:
        status, resp = _request("GET", path)
    except RuntimeError:
        return []
    if status != 200:
        # #389 — a 403 here is the common cause of an empty Fleet → etcd
        # snapshots list: the supervisor ServiceAccount needs a
        # ``k3s.cattle.io/etcdsnapshotfiles`` read grant
        # (supervisor-rbac.yaml). Log it so a missing grant is
        # self-diagnosing instead of an invisible empty list. A 404
        # (older k3s without the CRD) is benign → debug, not warning.
        emit = log.warning if status == 403 else log.debug
        emit(
            "supervisor.k8s_api.list_etcd_snapshots_status",
            status=status,
            body=resp[:200],
        )
        return []
    try:
        items = (json.loads(resp) or {}).get("items") or []
    except (json.JSONDecodeError, ValueError):
        return []
    out: list[dict[str, Any]] = []
    for it in items:
        spec = it.get("spec") or {}
        st = it.get("status") or {}
        out.append(
            {
                "name": spec.get("snapshotName")
                or (it.get("metadata") or {}).get("name")
                or "",
                "location": spec.get("location") or "",
                "node_name": spec.get("nodeName") or "",
                "size": st.get("size"),
                "created_at": st.get("creationTime"),
            }
        )
    # Newest-first by created_at (ISO 8601 sorts lexically); blanks last.
    out.sort(key=lambda s: s.get("created_at") or "", reverse=True)
    return out


def delete_node(name: str) -> tuple[bool, str | None]:
    """Delete a k8s Node. On k3s, deleting a server Node object makes
    the cluster drop its etcd member — so this is how a dead
    control-plane member is evicted (#272 Phase 9 dead-node
    replacement). Only the seed runs it (it holds the admin kubeconfig).
    Idempotent — a 404 (already gone) counts as success.

    #1284 — success here is about the Node only. A 404 also means "there
    never was a Node", and a node can be an etcd member without one (it
    became a voter before its Node registered), so the eviction is
    confirmed against etcd by etcd_evict, never by this answer."""
    # #1757 — k3s lowercases the host's name for its Node (RFC 1123); an old
    # backend may still send the hostname as stored.
    path = f"/api/v1/nodes/{quote(name.strip().rstrip('.').lower())}"
    try:
        status, resp = _request("DELETE", path)
    except RuntimeError as exc:
        return False, str(exc)
    if status in (200, 202, 404):
        return True, None
    return False, f"kubeapi status {status}: {resp[:200]!r}"


@dataclass
class RedisReclaim:
    """What one Redis sweep did (#2404). ``reclaimed``: the claims whose
    DELETE landed this sweep; ``terminating``: claims an earlier sweep
    deleted that pvc-protection still holds (their pod DELETE is retried,
    they are not counted again); ``nodes``: the hostnames the reclaimed
    claims were pinned to; ``sources``: per reclaimed claim, whether the
    bound PV's node affinity (``pv``) or the scheduler's selected-node
    annotation (``annotation``) decided it was stranded; ``error``: why the
    sweep stopped, quoting the start of the answer's body when it was
    refused; ``error_kind``: the same without the body (the request, and
    its status when the sweep has it), set wherever ``error`` can quote
    one. The heartbeat logs a failure once per kind, and an apiserver can
    answer every tick with another body (review of #2433)."""

    reclaimed: list[str] = field(default_factory=list)
    error: str | None = None
    terminating: list[str] = field(default_factory=list)
    nodes: list[str] = field(default_factory=list)
    sources: dict[str, str] = field(default_factory=dict)
    error_kind: str = ""

    def __iter__(self):
        # ``reclaimed, err = ...``, the shape #590's callers unpack.
        yield self.reclaimed
        yield self.error


_REDIS_CLAIM_MARK = "-redis-"
_PENDING_PODS_QUERY = f"?fieldSelector={quote('status.phase=Pending')}"


def _waits_on_redis_claim(pod: dict) -> bool:
    """A Pending pod that mounts a ``-redis-`` claim. A stranded claim's
    replica always is one: the scheduler cannot place it."""
    if ((pod or {}).get("status") or {}).get("phase") != "Pending":
        return False
    for volume in ((pod or {}).get("spec") or {}).get("volumes") or []:
        claim = ((volume or {}).get("persistentVolumeClaim") or {}).get("claimName")
        if _REDIS_CLAIM_MARK in str(claim or ""):
            return True
    return False


def _k3s_node_names(names: str | Iterable[str]) -> set[str]:
    """PURE: the names as k3s registers its Nodes, lowercased with no trailing
    dot (#1757), as delete_node sends them. A bare string is one name."""
    given = [names] if isinstance(names, str) else names
    return {str(n).strip().rstrip(".").lower() for n in given if n} - {""}


def reclaim_stranded_redis_storage(
    evicted_nodes: str | Iterable[str] = (),
    namespace: str = "spatium",
    *,
    owed_nodes: str | Iterable[str] = (),
) -> RedisReclaim:
    """Delete Redis PVCs (and their Pending consumer pods) stranded on a
    node that no longer exists. Returns a :class:`RedisReclaim`, which
    unpacks as ``(reclaimed_pvc_names, error)``.

    #590 — local-path PVs are node-affine, so evicting a dead node
    permanently strands every ReadWriteOnce PVC provisioned on it: the
    StatefulSet's replacement pod references the old claim and sits
    ``Pending`` forever ("volume node affinity conflict"). For the
    Sentinel Redis that is not cosmetic — the missing replica's sentinel
    silently drops the quorum from 3 to 2, and the NEXT node loss leaves
    one lone sentinel that can never authorize a failover: the master is
    stranded, ``sentinel://`` clients never resolve a new one, and the
    appliance API is down cluster-wide (observed live 2026-07-12; the
    chart README documented the manual PVC-delete repair — an appliance
    must do it itself).

    Redis here is cache + Celery broker; Postgres is the store of record,
    so the data is expendable and the replica resyncs from the master.
    Deliberately restricted to claims with ``-redis-`` in the name:
    anything else is not ours to reap here. CloudNativePG's instance
    claims have the same hazard but a stricter rule (a primary's claim
    is never expendable), so they get their own reclaim —
    :func:`reclaim_stranded_postgres_storage` (#1058). The PVC goes first
    (pvc-protection holds it until its pod is gone), then the pod — the
    StatefulSet then recreates both and the provisioner lands the new PV
    on a live node.

    #2404: level-triggered, like the Postgres reclaim (#1058). #590 ran
    this once, on the tick whose Node DELETE succeeded, keyed on the name
    it was given, and nothing looked again: the eviction loop skips a name
    it has handled for as long as the backend lists it, and the backend
    stops listing it once etcd drops the member. An error answer on that
    tick, a Node removed any other way, or a name sent in another form than
    the claim's annotation left the claim stranded for good (on a fresh
    three-node cluster, Redis still ran two of three 37 minutes after a
    replace). The seed calls it on every tick now:

    * ``evicted_nodes``: the names the caller deleted this tick (a bare
      name is one node). They are authoritative, as for Postgres: their
      claims go at once, with no Node read (the DELETE is milliseconds old
      and the Node can still be listed).
    * ``owed_nodes``: the names a failed sweep left owed. They were evicted
      on an earlier tick, and a run of failed sweeps can keep them owed
      while the node rejoins under the same hostname, its replica running
      on the claim again (review of #2433). So one Node read decides: a
      name the list no longer has goes as if evicted now, and one it lists
      again keeps its claim and pod. A Node list that cannot be read is an
      error, and nothing is freed.
    * otherwise one read, the namespace's Pending pods. Only while a pod
      that mounts a ``-redis-`` claim is Pending does the sweep read the
      Node list, and it reclaims each claim whose every pinned hostname
      the list no longer carries. NotReady is not gone: a claim whose node
      is still a Node is left alone, because that node can come back with
      its data.

    Where a claim lives is read as for Postgres and the mirror
    (:func:`_pvc_pinned_hostnames`): the bound PV's node affinity, the
    selected-node annotation only when there is no PV, and a PV read that
    fails is an error, never a guess. A claim an earlier sweep deleted is
    reported ``terminating``, not reclaimed again, and its pod DELETE is
    retried."""
    forced = _k3s_node_names(evicted_nodes)
    owed = _k3s_node_names(owed_nodes) - forced
    base = f"/api/v1/namespaces/{quote(namespace)}"
    if owed:
        # Owed, not evicted this tick: only while the Node list lacks the name.
        listed, nodes_err = cluster_node_names()
        if listed is None:
            return RedisReclaim(error=nodes_err, error_kind="list nodes")
        forced |= owed - set(listed)
    live: set[str] | None = None
    if not forced:
        try:
            status, resp = _request("GET", f"{base}/pods{_PENDING_PODS_QUERY}")
        except (RuntimeError, OSError) as exc:
            return RedisReclaim(error=str(exc))
        if status != 200:
            return RedisReclaim(
                error=f"kubeapi status {status}: {resp[:200]!r}",
                error_kind=f"list Pending pods: status {status}",
            )
        try:
            pending = json.loads(resp).get("items") or []
        except (ValueError, AttributeError):
            return RedisReclaim(error="unparseable pod list")
        if not any(_waits_on_redis_claim(pod) for pod in pending):
            return RedisReclaim()
        listed, nodes_err = cluster_node_names()
        if listed is None:
            return RedisReclaim(error=nodes_err, error_kind="list nodes")
        live = set(listed)

    try:
        status, resp = _request("GET", f"{base}/persistentvolumeclaims")
    except (RuntimeError, OSError) as exc:
        return RedisReclaim(error=str(exc))
    if status != 200:
        return RedisReclaim(
            error=f"kubeapi status {status}: {resp[:200]!r}",
            error_kind=f"list claims: status {status}",
        )
    try:
        items = json.loads(resp).get("items", [])
    except (ValueError, AttributeError):
        return RedisReclaim(error="unparseable PVC list")
    out = RedisReclaim()
    gone: set[str] = set()
    for pvc in items:
        meta = pvc.get("metadata") or {}
        name = str(meta.get("name") or "")
        if _REDIS_CLAIM_MARK not in name:
            continue
        pinned, source, pin_err = _pvc_pinned_hostnames(pvc)
        if pin_err:
            out.error, out.error_kind = f"{name}: {pin_err}", f"read the volume of {name}"
            break
        # Stranded: every hostname the volume is pinned to is gone, i.e. one
        # the caller evicted, or (on a sweep) one the Node list no longer has.
        if not pinned or not all(
            host in forced or (live is not None and host not in live) for host in pinned
        ):
            continue
        if meta.get("deletionTimestamp"):
            out.terminating.append(name)
        else:
            try:
                status, resp = _request(
                    "DELETE", f"{base}/persistentvolumeclaims/{quote(name)}"
                )
            except (RuntimeError, OSError) as exc:
                out.error = str(exc)
                break
            if status not in (200, 202, 404):
                out.error = f"kubeapi status {status}: {resp[:200]!r}"
                out.error_kind = f"delete claim {name}: status {status}"
                break
            if status != 404:  # 404: gone between the list and the delete
                out.reclaimed.append(name)
                out.sources[name] = source
                gone |= pinned
        # volumeClaimTemplate name is the prefix: data-<pod-name>. Delete
        # the Pending pod so the StatefulSet recreates it against a fresh
        # claim (an existing pod keeps referencing the deleted PVC). A
        # refusal is reported, so the heartbeat keeps the node owed and the
        # next tick retries it; a pod that is already gone (404) is the goal.
        pod = name.partition("-")[2]
        if pod:
            try:
                status, resp = _request("DELETE", f"{base}/pods/{quote(pod)}")
            except (RuntimeError, OSError) as exc:
                out.error = f"pod {pod}: {exc}"
                break
            if status not in (200, 202, 404):
                out.error = f"pod {pod}: kubeapi status {status}: {resp[:200]!r}"
                out.error_kind = f"delete pod {pod}: status {status}"
                break
    out.nodes = sorted(gone)
    return out


# #1541 — the slot-image mirror's claim, stranded on an evicted node.
_MIRROR_COMPONENT = "slot-image-mirror"
_MIRROR_CLAIM_SUFFIX = "-slot-image-mirror-data"
# Metadata the apiserver / provisioner / scheduler stamp on a bound claim.
# A re-created claim must carry none of them: ``selected-node`` names the
# node that is gone, and the bind annotations describe a PV the new claim
# does not have.
_CLAIM_RUNTIME_ANNOTATIONS = (
    "volume.kubernetes.io/selected-node",
    "pv.kubernetes.io/bind-completed",
    "pv.kubernetes.io/bound-by-controller",
    "volume.beta.kubernetes.io/storage-provisioner",
    "volume.kubernetes.io/storage-provisioner",
    "kubectl.kubernetes.io/last-applied-configuration",
)


def _recreatable_claim(pvc: dict) -> dict:
    """A copy of ``pvc`` the apiserver will accept as a NEW claim: its name,
    namespace, labels and Helm ownership annotations (so the release still
    owns it and its next upgrade patches it rather than refusing it), and its
    requested shape — never its binding (``volumeName``), its status, or the
    node the old volume was provisioned on."""
    meta = pvc.get("metadata") or {}
    spec = pvc.get("spec") or {}
    anns = {
        k: v
        for k, v in (meta.get("annotations") or {}).items()
        if k not in _CLAIM_RUNTIME_ANNOTATIONS
    }
    out_meta: dict[str, Any] = {"name": meta.get("name")}
    if meta.get("namespace"):
        out_meta["namespace"] = meta["namespace"]
    if meta.get("labels"):
        out_meta["labels"] = dict(meta["labels"])
    if anns:
        out_meta["annotations"] = anns
    out_spec: dict[str, Any] = {}
    for key in ("accessModes", "resources", "storageClassName", "volumeMode"):
        if spec.get(key) is not None:
            out_spec[key] = spec[key]
    return {
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": out_meta,
        "spec": out_spec,
    }


def reclaim_stranded_mirror_storage(
    node: str, namespace: str = "spatium"
) -> tuple[dict[str, dict], str | None]:
    """Delete the slot-image mirror's claim (and its Pending pod) when its
    volume is pinned to ``node``, a node that was just deleted — returns
    ``({claim_name: manifest_to_recreate}, error)``.

    #1541 — the mirror is a single-replica Deployment on a local-path RWO
    claim, so it has the Redis and Postgres hazard: once the node holding
    its volume is evicted (a dead-node Replace, or a demote's cleanup), the
    re-created pod sits Pending on the volume's node affinity for good. The
    shrink reclaimed Redis's and Postgres's claims and not the mirror's (the
    #1659 walk). Unlike those, nothing re-creates this claim: it is a plain
    Helm-owned PVC (``helm.sh/resource-policy: keep``), not a StatefulSet
    volumeClaimTemplate or a CNPG instance claim, and a Helm upgrade only
    restores it if one happens to run. So the caller keeps the returned
    manifest and hands it to :func:`recreate_reclaimed_claims` until the old
    claim has finished terminating.

    The bytes on the old volume are gone with the node either way; the
    mirror starts empty on a live node and the api's download handler falls
    back to its local copy, as it does after a promote.

    The bound PV's node affinity decides it, with the scheduler's
    ``selected-node`` annotation standing in only when there is no PV to
    read (:func:`_pvc_pinned_hostnames`); a PV read that fails is an error,
    never a guess."""
    base = f"/api/v1/namespaces/{quote(namespace)}"
    try:
        status, resp = _request("GET", f"{base}/persistentvolumeclaims")
    except RuntimeError as exc:
        return {}, str(exc)
    if status != 200:
        return {}, f"kubeapi status {status}: {resp[:200]!r}"
    try:
        items = json.loads(resp).get("items", [])
    except ValueError:
        return {}, "unparseable PVC list"
    owed: dict[str, dict] = {}
    for pvc in items:
        meta = pvc.get("metadata") or {}
        name = str(meta.get("name") or "")
        if not name.endswith(_MIRROR_CLAIM_SUFFIX) or meta.get("deletionTimestamp"):
            continue
        hostnames, _source, err = _pvc_pinned_hostnames(pvc)
        if err:
            return owed, err
        if node not in hostnames:
            continue
        manifest = _recreatable_claim(pvc)
        try:
            status, resp = _request(
                "DELETE", f"{base}/persistentvolumeclaims/{quote(name)}"
            )
        except RuntimeError as exc:
            return owed, str(exc)
        if status not in (200, 202, 404):
            return owed, f"kubeapi status {status}: {resp[:200]!r}"
        owed[name] = manifest
        _delete_component_pods(_MIRROR_COMPONENT, namespace)
    return owed, None


def _delete_component_pods(component: str, namespace: str) -> None:
    """Delete every pod carrying ``app.kubernetes.io/component=<component>``
    so pvc-protection releases the claim it references and the Deployment
    re-creates the pod against the new one. Best effort: the claim reclaim
    is what matters, and a pod that is already gone is the goal."""
    for pod in list_pods(
        namespace, label_selector=f"app.kubernetes.io/component={component}"
    ):
        try:
            _request(
                "DELETE", f"/api/v1/namespaces/{quote(namespace)}/pods/{quote(pod.name)}"
            )
        except RuntimeError:
            pass  # gone already, or the next tick retries via the 409 path


def recreate_reclaimed_claims(
    owed: dict[str, dict], namespace: str = "spatium"
) -> tuple[list[str], dict[str, dict], str | None]:
    """Create each claim :func:`reclaim_stranded_mirror_storage` deleted —
    returns ``(created, still_owed, error)``.

    A claim still terminating answers 409 (pvc-protection holds it until no
    pod references it): it stays owed, and its consumer pods are deleted
    again in case the Deployment re-created one against the old claim in
    between. A 409 for a claim that is NOT terminating means somebody else
    (a Helm upgrade) has already re-created it, which is the outcome wanted,
    so it is settled without a second write."""
    base = f"/api/v1/namespaces/{quote(namespace)}/persistentvolumeclaims"
    created: list[str] = []
    still: dict[str, dict] = {}
    error: str | None = None
    for name, manifest in owed.items():
        try:
            status, resp = _request(
                "POST",
                base,
                body=json.dumps(manifest).encode(),
                content_type="application/json",
            )
        except RuntimeError as exc:
            still[name], error = manifest, str(exc)
            continue
        if status in (200, 201, 202):
            created.append(name)
            continue
        if status != 409:
            still[name] = manifest
            error = f"kubeapi status {status}: {resp[:200]!r}"
            continue
        try:
            status, resp = _request("GET", f"{base}/{quote(name)}")
        except RuntimeError as exc:
            still[name], error = manifest, str(exc)
            continue
        terminating = True
        if status == 200:
            try:
                terminating = bool(
                    (json.loads(resp).get("metadata") or {}).get("deletionTimestamp")
                )
            except ValueError:
                terminating = True
        elif status == 404:
            terminating = True  # gone between the two calls: create next tick
        if terminating:
            still[name] = manifest
            _delete_component_pods(_MIRROR_COMPONENT, namespace)
    return created, still, error


# #1058 — CloudNativePG instance storage stranded on an evicted node.
#
# CNPG's own labels on the claims and pods it creates (docs: "Labels and
# annotations"). The name fallback below follows the naming CNPG documents:
# ``<cluster>-<ordinal>`` for the PGDATA claim, with ``-wal`` / ``-tbs-<name>``
# suffixes for WAL and tablespace claims.
_CNPG_CLUSTER_LABEL = "cnpg.io/cluster"
_CNPG_INSTANCE_LABEL = "cnpg.io/instanceName"
_CNPG_DEFAULT_CLUSTER = "spatium-control-spatiumddi-postgresql"
_SELECTED_NODE_ANNOTATION = "volume.kubernetes.io/selected-node"


def _pv_affinity_hostnames(pv: dict) -> set[str]:
    """Every ``kubernetes.io/hostname`` a PV's *required* node affinity pins
    it to. The local-path provisioner writes exactly one; a network volume
    writes none, and an empty set means "not node-local" to the caller."""
    out: set[str] = set()
    required = ((pv.get("spec") or {}).get("nodeAffinity") or {}).get("required") or {}
    for term in required.get("nodeSelectorTerms") or []:
        for expr in (term or {}).get("matchExpressions") or []:
            if expr.get("key") == "kubernetes.io/hostname" and expr.get("operator") == "In":
                out.update(str(v) for v in expr.get("values") or [])
    return out


def _cnpg_instance_of(pvc: dict, cluster_name: str) -> str | None:
    """The CNPG instance a claim belongs to, or None when the claim is not
    this Cluster's (Redis, the slot-image mirror, agent state, …)."""
    meta = pvc.get("metadata") or {}
    labels = meta.get("labels") or {}
    name = str(meta.get("name") or "")
    owner = labels.get(_CNPG_CLUSTER_LABEL)
    if owner:
        if owner != cluster_name:
            return None
        instance = labels.get(_CNPG_INSTANCE_LABEL)
        if instance:
            return str(instance)
    prefix = f"{cluster_name}-"
    if not name.startswith(prefix):
        return None
    ordinal = name[len(prefix) :].split("-", 1)[0]
    if not ordinal.isdigit():
        return None
    return f"{cluster_name}-{ordinal}"


def _pvc_pinned_hostnames(pvc: dict) -> tuple[set[str], str, str | None]:
    """``(hostnames, source, error)`` — where a claim's storage lives.

    The bound PV's required node affinity is authoritative (it is what the
    scheduler enforces): ``source == "pv"``. A readable PV with no hostname
    affinity is network storage — nothing pins it, the set is empty. The
    scheduler's ``selected-node`` annotation — what the Redis reclaim keys
    on — stands in only when there is no PV to read (an unbound claim, or a
    PV object already gone: 404): ``source == "annotation"``. Anything else
    — 403, 5xx, a transport failure — is an ``error`` the caller surfaces
    instead of guessing from the annotation: the review of the first cut
    found the supervisor's ClusterRole had no ``persistentvolumes`` grant,
    so every production read was a 403 that silently decided on the
    annotation, and the network-storage guard above could never hold.
    """
    volume = str((pvc.get("spec") or {}).get("volumeName") or "")
    if volume:
        path = f"/api/v1/persistentvolumes/{quote(volume)}"
        try:
            status, resp = _request("GET", path)
        except RuntimeError as exc:
            return set(), "", str(exc)
        if status == 200:
            try:
                return _pv_affinity_hostnames(json.loads(resp)), "pv", None
            except ValueError:
                return set(), "", f"unparseable PV {volume}"
        if status != 404:
            return set(), "", f"kubeapi GET {path}: status {status}: {resp[:200]!r}"
    anns = (pvc.get("metadata") or {}).get("annotations") or {}
    selected = anns.get(_SELECTED_NODE_ANNOTATION)
    return ({str(selected)} if selected else set()), "annotation", None


@dataclass
class PostgresReclaim:
    """What one sweep did. ``sources`` says, per reclaimed claim, whether
    the bound PV's node affinity (``pv``) or the scheduler's selected-node
    annotation (``annotation``) decided it was stranded — the journal
    carries it so a live run can tell the two apart."""

    reclaimed: list[str] = field(default_factory=list)
    deferred: list[str] = field(default_factory=list)
    error: str | None = None
    sources: dict[str, str] = field(default_factory=dict)
    # why ``deferred`` is non-empty: the instance is the current or target
    # primary, or the Cluster names no primary at all
    deferred_reason: str = ""
    # hostnames whose stranded claims are still owed (deferred): the caller
    # hands them back as ``evicted_nodes`` next tick so the scan runs again
    # even while the Cluster reads whole
    pending_nodes: set[str] = field(default_factory=set)
    # claims an earlier tick already deleted that are still Terminating
    # (pvc-protection waits for the consumer pod) — reported as pending,
    # never counted as reclaimed again
    terminating: list[str] = field(default_factory=list)
    # the instances' Jobs that went first (#6439), and what kept one of them;
    # that alone is no ``error``: the claims of a copy that the database wants no
    # more go all the same, and those of one it still wants say so themselves
    jobs: list[str] = field(default_factory=list)
    jobs_error: str = ""

    def __iter__(self):
        # ``reclaimed, deferred, err = ...`` keeps working for callers that
        # only need the verdict.
        yield self.reclaimed
        yield self.deferred
        yield self.error


def _delete_jobs_of_instances(
    instances: Iterable[str], namespace: str, cluster_name: str
) -> tuple[list[str], str]:
    """Delete the Jobs of ``instances``, whose storage is about to be reclaimed:
    ``(deleted, error)``. The operator does the same when it removes an instance
    itself. The finished ones go first; one that cannot be deleted keeps no
    other from going."""
    wanted = set(instances)
    deleted: list[str] = []
    errors: list[str] = []
    if not wanted:
        return deleted, ""
    base = f"/apis/batch/v1/namespaces/{quote(namespace)}/jobs"
    selector = quote(f"{_CNPG_CLUSTER_LABEL}={cluster_name}", safe="")
    try:
        jobs = _get_items(f"{base}?labelSelector={selector}")
    except (RuntimeError, OSError) as exc:
        return deleted, str(exc)
    for job in sorted(jobs, key=_job_finished, reverse=True):
        meta = job.get("metadata") or {}
        if (meta.get("labels") or {}).get(_CNPG_INSTANCE_LABEL) not in wanted:
            continue
        if meta.get("deletionTimestamp"):
            continue
        try:
            # Its pod is being evicted right now, so its status moves; the
            # storage goes in any case.
            deleted.append(_delete_copy_job(base, job, whatever_state=True))
        except (RuntimeError, OSError) as exc:
            errors.append(str(exc))
    return deleted, "; ".join(errors)


def reclaim_stranded_postgres_storage(
    *,
    evicted_nodes: Iterable[str] = (),
    namespace: str = "spatium",
    cluster_name: str = _CNPG_DEFAULT_CLUSTER,
    keep_place: Callable[[list[dict]], bool] | None = None,
) -> PostgresReclaim:
    """Delete the CloudNativePG instance claims (with the instance's Jobs and
    its Pending pod) pinned to a node that no longer exists, so the operator
    re-creates the instance on a live node — returns a :class:`PostgresReclaim`
    (``reclaimed`` claim names, ``deferred`` instance names, ``error``,
    and the affinity ``sources``).

    #1058 — the Redis reclaim above rested on "CNPG manages (deletes +
    recreates) its own instance PVCs". It does not. After a dead-node
    replace (Node deleted here, replacement promoted under a new hostname)
    the evicted member's instance claim stays ``Bound`` to a local-path PV
    whose ``nodeAffinity`` names the deleted node; the operator re-creates
    the pod against that same claim and it sits ``Pending`` with "0/3 nodes
    are available: 3 node(s) didn't match PersistentVolume's node
    affinity". Observed live on a nested 3-node cluster: ``readyInstances
    2`` of ``instances 3`` for 77+ min after the replacement had joined,
    ``healthyPVC`` still listing the stranded claim, the operator log only
    reconciling, and ``cluster/health`` reporting the control plane HA
    with two of three Postgres instances. The chart README documents the
    manual repair (delete the claim, then the pod; CNPG re-clones the
    replica from the primary); an appliance has to do it itself.

    The rule that README states is enforced here, not assumed: **only a
    replica's claim is ever deleted**. An instance the Cluster still names
    as ``currentPrimary`` or ``targetPrimary`` is deferred — the caller
    retries on its next tick, by which time the operator has failed over
    (the primary's pod is gone with the node) and the same instance is a
    stranded replica. A Cluster that names no primary at all defers
    everything: an unknown primary is not "no primary".

    Bounded and idempotent: one GET of the Cluster CR when Postgres is
    whole (``readyInstances >= instances``) and nothing was evicted this
    tick; the node/claim/PV scan only runs while an instance is missing,
    or for the nodes in ``evicted_nodes`` — the names the caller evicted
    this tick (authoritative: a just-deleted Node can still be listed) and
    the ones a deferral left owed (``pending_nodes``).
    "Stranded" means every hostname the claim's PV is pinned to is absent
    from the Node list — a claim whose node is merely NotReady is left
    alone, because that node can come back and its data with it.

    #6439: the instance's Jobs go before its claims. One that is still copying
    would wait for the claim for good, and while a Job is unfinished the
    operator builds no other replica. One that has finished would be taken for
    the Job of the next copy: the operator finds that name in use, marks the
    new, empty claim as filled, and starts the replica on nothing. So the claims
    of a copy that the database still wants stay for as long as one of its Jobs
    cannot be read or deleted (#6736): ``keep_place`` below raises then, and the
    next sweep tries again. Those of a copy it wants no more go all the same. No
    other copy takes that number before the next promote, and until then
    :func:`delete_claimless_replica_job` finds the Job without its claim.

    #6609: with the claim gone the operator asks for the next copy at once, and
    after a Replace no node is free for it before the replacement is there: a live
    node that rebooted got it. So the claims of a copy that the database still
    wants are handed to ``keep_place``, which has them keep its place until there
    is a node. Only those it wants no more, after a demote, are deleted here.
    """
    forced = {str(n) for n in evicted_nodes if n}
    cr_path = (
        f"/apis/postgresql.cnpg.io/v1/namespaces/{quote(namespace)}"
        f"/clusters/{quote(cluster_name)}"
    )
    try:
        status, resp = _request("GET", cr_path)
    except RuntimeError as exc:
        return PostgresReclaim(error=str(exc))
    if status == 404:
        return PostgresReclaim()  # not a cnpg deployment / Cluster not up yet
    if status != 200:
        return PostgresReclaim(error=f"kubeapi status {status}: {resp[:200]!r}")
    try:
        cr = json.loads(resp)
        spec = cr.get("spec") or {}
        cr_status = cr.get("status") or {}
        want = int(spec.get("instances") or 0)
        ready = int(cr_status.get("readyInstances") or 0)
    except (ValueError, TypeError, AttributeError):
        return PostgresReclaim(error="unparseable Cluster CR")
    if ready >= want and not forced:
        return PostgresReclaim()
    primaries = {
        str(cr_status.get(key) or "") for key in ("currentPrimary", "targetPrimary")
    } - {""}
    # A Cluster that names NO primary (no status yet, a status wiped by an
    # operator restart, a bootstrap in progress) is not one where every
    # instance is a replica — it is one where the primary is unknown.
    # Deleting anything on that reading could be the primary's PGDATA
    # (review of the first cut, point 2), so nothing is; the next tick,
    # with a status, decides. The deferral costs one tick.
    primary_unknown = not primaries

    try:
        status, resp = _request("GET", "/api/v1/nodes")
    except RuntimeError as exc:
        return PostgresReclaim(error=str(exc))
    if status != 200:
        return PostgresReclaim(error=f"kubeapi status {status}: {resp[:200]!r}")
    try:
        live = {
            str(((n.get("metadata") or {}).get("name")) or "")
            for n in json.loads(resp).get("items", [])
        } - {""}
    except (ValueError, AttributeError):
        return PostgresReclaim(error="unparseable node list")
    # A node the caller just evicted is gone whatever the list says: on the
    # eviction tick the Node DELETE is milliseconds old and the name can
    # still be listed, which made the first cut's eviction tick a silent
    # no-op (review, point 3) — the reclaim then waited for a later tick
    # that the scaled-down spec kept early-outing until the replacement
    # had joined. delete_node's success is the authority here.
    live -= forced

    base = f"/api/v1/namespaces/{quote(namespace)}"
    try:
        status, resp = _request("GET", f"{base}/persistentvolumeclaims")
    except RuntimeError as exc:
        return PostgresReclaim(error=str(exc))
    if status != 200:
        return PostgresReclaim(error=f"kubeapi status {status}: {resp[:200]!r}")
    try:
        items = json.loads(resp).get("items", [])
    except (ValueError, AttributeError):
        return PostgresReclaim(error="unparseable PVC list")

    stranded: dict[str, list[str]] = {}
    sources: dict[str, str] = {}
    pinned_to: dict[str, set[str]] = {}
    already_terminating: set[str] = set()
    counted: set[str] = set()  # as the operator does, whatever a claim's status is
    objects: dict[str, dict] = {}
    for pvc in items:
        instance = _cnpg_instance_of(pvc, cluster_name)
        if instance is None:
            continue
        meta = pvc.get("metadata") or {}
        name = str(meta.get("name") or "")
        objects[name] = pvc
        if not meta.get("deletionTimestamp"):
            counted.add(instance)
        pinned, source, pin_err = _pvc_pinned_hostnames(pvc)
        if pin_err:
            return PostgresReclaim(error=f"{name}: {pin_err}")
        if not pinned or pinned & live:
            continue
        stranded.setdefault(instance, []).append(name)
        sources[name] = source
        pinned_to.setdefault(instance, set()).update(pinned)
        if meta.get("deletionTimestamp"):
            already_terminating.add(name)

    jobs, jobs_error = _delete_jobs_of_instances(
        () if primary_unknown else stranded.keys() - primaries, namespace, cluster_name
    )
    answer = partial(PostgresReclaim, jobs=jobs, jobs_error=jobs_error)

    reclaimed: list[str] = []
    deferred: list[str] = []
    terminating: list[str] = []
    deferred_reason = ""
    unwanted = len(counted) - want
    for instance, claims in sorted(stranded.items()):
        if primary_unknown:
            deferred.append(instance)
            deferred_reason = "the Cluster names no current or target primary; retrying next tick"
            continue
        if instance in primaries:
            deferred.append(instance)
            deferred_reason = "instance is the current or target primary; retrying next tick"
            continue
        if keep_place and unwanted <= 0 and not already_terminating & set(claims):
            try:
                kept = keep_place([objects[name] for name in sorted(claims)])
            except RuntimeError as exc:
                return answer(reclaimed, deferred, str(exc), sources,
                              deferred_reason, terminating=terminating)
            if not kept:
                deferred.append(instance)
                deferred_reason = "a claim has changed since it was read; retrying next tick"
                continue
            claims = []  # they stay, and only the pod goes
        elif instance in counted:
            unwanted -= 1
        for name in sorted(claims):
            if name in already_terminating:
                # Deleted on an earlier tick; pvc-protection is holding it
                # until its pod is gone. Not ours to count again — the first
                # cut re-reported it as "reclaimed" every tick for ever
                # (review, point 4). The pod delete below is what it waits on.
                terminating.append(name)
                continue
            try:
                status, resp = _request(
                    "DELETE", f"{base}/persistentvolumeclaims/{quote(name)}"
                )
            except RuntimeError as exc:
                return answer(reclaimed, deferred, str(exc), sources,
                              deferred_reason, terminating=terminating)
            if status not in (200, 202, 404):
                return answer(reclaimed, deferred,
                              f"kubeapi status {status}: {resp[:200]!r}",
                              sources, deferred_reason, terminating=terminating)
            if status != 404:  # 404: vanished between the list and the delete — not ours
                reclaimed.append(name)
        # The pod the operator re-created against the stranded claim is
        # unscheduled, so a plain DELETE removes it at once and releases
        # pvc-protection; CNPG then sees a missing instance and joins a
        # fresh one (pg_basebackup from the primary) on a live node. A
        # refused delete leaves the claim Terminating under pvc-protection
        # and CNPG unable to re-create a claim of that name, so it is an
        # error, not a shrug (review, point 4).
        pod_path = f"{base}/pods/{quote(instance)}"
        try:
            status, resp = _request("DELETE", pod_path)
        except RuntimeError as exc:
            return answer(reclaimed, deferred, f"pod {instance}: {exc}", sources,
                          deferred_reason, terminating=terminating)
        if status not in (200, 202, 404):
            return answer(reclaimed, deferred,
                          f"pod {instance}: kubeapi status {status}: {resp[:200]!r}",
                          sources, deferred_reason, terminating=terminating)
    pending = set()
    for instance in deferred:
        pending |= pinned_to.get(instance, set())
    return answer(reclaimed, deferred, None, sources, deferred_reason, pending,
                  terminating)


# #2132 — re-clone a CloudNativePG instance stuck on WAL it can never get.
#
# A former primary that cannot ``pg_rewind`` (the WAL it needs was recycled,
# or cut short by the kill that made it a former primary, and the appliance
# has no WAL archive to restore it from), or a standby whose replication slot
# #2317's ``max_slot_wal_keep_size`` invalidated, loops for ever: CNPG retries,
# never re-clones, and the cluster runs one copy short until someone deletes
# the PVC by hand. CNPG documents one way to ask it for that re-clone, the
# ``alpha.cnpg.io/unrecoverable`` pod annotation: the operator deletes the pod
# and its PVCs and joins a fresh instance from the primary, and ignores the
# annotation on the current or target primary.
_CNPG_UNRECOVERABLE_ANNOTATION = "alpha.cnpg.io/unrecoverable"
_CNPG_JOB_ROLE_LABEL = "cnpg.io/jobRole"

# The loops that never end on their own while no WAL archive is configured,
# MOST SPECIFIC FIRST: when several repeat in one window, the earliest here
# names the loop. Each is a substring of a line CNPG's instance manager or
# PostgreSQL writes to the instance pod's log; a hit only counts once it has
# held for STUCK_INSTANCE_AFTER_S, so one transient line (a pg_rewind
# attempted while the new primary was still promoting) is never enough.
_STUCK_SIGNATURES: tuple[tuple[str, tuple[str, ...]], ...] = (
    # #2132's first signature: pg_rewind asks the (absent) archive for a
    # segment the former primary no longer has.
    ("pg_rewind_archive", ("could not restore file", "from archive")),
    # #2132's fourth occurrence: the segment is the instance's own, cut short
    # ("could not read file ... read 0 of 8192"); every pg_rewind failure
    # ends in this line.
    ("pg_rewind_failed", ("Failed to execute pg_rewind",)),
    # A standby whose slot the #2317 cap invalidated, or asking for WAL the
    # primary has recycled.
    ("slot_invalidated", ("can no longer get changes from replication slot",)),
    ("wal_removed", ("has already been removed",)),
    # #2132's second and third occurrences. LAST, because it is the least
    # specific: CNPG's restore_command logs it on every walreceiver retry once
    # the cluster is past timeline 1, so it rides along with each of the loops
    # above (case 4 of the #2765 walk logged it once per wal_removed line, and
    # a count-based pick named every such run future_timeline) and with a
    # standby that merely cannot connect to the primary, which heals.
    ("future_timeline", ("Refusing to restore future timeline history file",)),
)

# Signatures that prove on their own that the WAL the instance needs is gone:
# a failed pg_rewind (the former primary's own WAL from the divergence point,
# which no slot on the new primary covers), or the primary saying it has
# removed the segment / invalidated the slot the standby asks for.
# ``future_timeline`` is not one: a standby cut off from the primary logs it
# just the same, and catches up once it reconnects (#2765's walk re-cloned
# exactly such a standby, its slot ``reserved`` 32 MB behind).
_REWIND_SIGNATURES = frozenset({"pg_rewind_archive", "pg_rewind_failed"})
_WAL_GONE_SIGNATURES = frozenset({"slot_invalidated", "wal_removed"})

# How long a signature must keep appearing before the instance is re-cloned.
# The QA desk's drill gate is 15 minutes; a rewind that is going to work does
# so within a minute or two of the instance coming back.
STUCK_INSTANCE_AFTER_S = 600
# The log window read per instance per tick: three heartbeats (30 s each), and
# room for the slowest loop above (pg_rewind every 10-20 s) to repeat.
_STUCK_LOG_WINDOW_S = 90
_STUCK_LOG_LIMIT_BYTES = 256 * 1024
# A signature counts only when it REPEATS in the window, i.e. the instance is
# looping now. A replica joining a forming cluster logs "Refusing to restore
# future timeline history file" once or twice in its first seconds (the
# Cluster's recorded timeline lags the history file it was cloned with) and
# then streams; the walk on #2765 saw exactly one such line per joiner, 11 s
# and 24 s after start. Every real loop repeats far faster than this needs:
# pg_rewind fails every 10-20 s (4-9 lines in the window), the future-timeline
# refusal and the WAL-removed / slot-invalidated walreceiver errors every 1-5 s.
STUCK_MIN_REPEATS = 3
# A loop that has held this long across ticks is reported as stuck (a
# warning). Before that it is only "looping" (info): one tick is not evidence.
STUCK_REPORT_AFTER_S = 120

# CNPG's instance manager serves its own status, including the primary's
# ``pg_replication_slots`` (``replicationSlotsInfo``: slot name, walStatus),
# on this port of every instance pod. ``kubectl cnpg status`` reads the same
# document. Reading it straight off the pod IP needs no grant on the pods
# themselves, where the alternatives each need one much wider than the
# question: pods/exec (a shell in any pod of the namespace, unless an
# admission policy narrows it, as for the history files below) or pods/proxy.
#
# The endpoint presents the cluster's server certificate, signed by the
# cluster CA (``<cluster>-ca``) with the cluster's service names as SANs
# (``<cluster>-rw``, ``-r``, ``-ro`` and their namespace / svc forms; never
# the pod IP or the pod name). So the read connects to the pod IP and checks
# the certificate against the CA under the name ``<cluster>-rw``, which every
# instance's certificate carries. The CA reaches the supervisor as its public
# certificate only, in the ConfigMap ``<cluster>-ca-crt`` the control chart's
# publisher CronJob keeps in step with the CA secret
# (charts/spatiumddi/templates/cnpg-ca-publisher.yaml): the secret also holds
# the CA private key, so the supervisor is never granted it.
_CNPG_STATUS_PORT = 8000
_CNPG_STATUS_PATH = "/pg/status"
_CNPG_STATUS_TIMEOUT_S = 4.0
# The ConfigMap (and its key) the control chart publishes the cluster CA's
# public certificate into.
_CNPG_CA_CONFIGMAP_SUFFIX = "-ca-crt"
_CNPG_CA_CONFIGMAP_KEY = "ca.crt"
# The SAN the status endpoint's certificate is checked against.
_CNPG_STATUS_NAME_SUFFIX = "-rw"
# The slot name CNPG gives each instance's HA slot on the primary is
# ``<prefix><instance name with - as _>``, prefix ``_cnpg_`` by default.
_CNPG_SLOT_PREFIX = "_cnpg_"
# #7044 — where CNPG keeps an instance's WAL, and so its timeline history
# files. The ``pods/exec`` the supervisor may run there is narrowed to the two
# commands below by the ValidatingAdmissionPolicy in the appliance chart
# (supervisor-rbac.yaml, ``spatium-supervisor-exec``): change them in both.
_PG_WAL_DIR = "/var/lib/postgresql/data/pgdata/pg_wal"
_PG_CONTAINER = "postgres"
_PG_HISTORY_NAME = re.compile(r"([0-9A-F]{8})\.history")
_PG_HISTORY_LINE = re.compile(r"(\d+)\t([0-9A-F]{1,8})/([0-9A-F]{1,8})(?:\t.*)?")
_EXEC_TIMEOUT_S = 5.0
_EXEC_LIMIT_BYTES = 1024 * 1024
# walStatus values under which the WAL from the slot's restart_lsn is still
# on the primary (``unreserved``: past max_wal_size, kept until the next
# checkpoint): the standby can stream it once it reconnects.
_SLOT_WAL_PRESENT = frozenset({"reserved", "extended", "unreserved"})


def repeating_signatures(log_text: str) -> list[str]:
    """Every never-heals signature that repeats at least
    :data:`STUCK_MIN_REPEATS` times in ``log_text`` (one match per line),
    most specific first (the order of :data:`_STUCK_SIGNATURES`)."""
    counts: dict[str, int] = {}
    for line in log_text.splitlines():
        for name, parts in _STUCK_SIGNATURES:
            if all(part in line for part in parts):
                counts[name] = counts.get(name, 0) + 1
                break
    return [name for name, _ in _STUCK_SIGNATURES if counts.get(name, 0) >= STUCK_MIN_REPEATS]


def stuck_signature(log_text: str) -> str | None:
    """The most specific never-heals signature that repeats in ``log_text``,
    or None. Specificity, not line count, picks it: ``future_timeline`` is
    logged alongside every other loop, so it only names a loop that shows
    nothing else."""
    repeating = repeating_signatures(log_text)
    return repeating[0] if repeating else None


def _newest_match_stamp(log_text: str) -> str:
    """The kubelet timestamp (``timestamps=true``) of the newest line in
    ``log_text`` that matches any signature, or "" when the lines carry
    none. Two ticks reporting the same newest line mean the loop logged
    nothing new between them."""
    newest = ""
    for line in log_text.splitlines():
        if any(all(part in line for part in parts) for _, parts in _STUCK_SIGNATURES):
            stamp, _, _ = line.partition(" ")
            if stamp[:1].isdigit() and "T" in stamp:
                newest = stamp
    return newest


@dataclass
class StuckSighting:
    """An instance first seen looping at ``since`` (the caller's clock),
    under ``primary``. A change of primary starts the clock again: the
    instance may be able to follow the new one.

    ``confirmed`` is set once a later tick finds the loop still logging new
    lines (a newer matching line than the first tick saw): a healthy follower
    that logs a burst of future-timeline refusals across a switchover leaves
    those lines in the next two windows, but logs no new ones.
    ``evidence`` collects every repeating signature seen in this sighting."""

    primary: str
    since: float
    signature: str
    first_stamp: str = ""
    confirmed: bool = False
    evidence: set[str] = field(default_factory=set)


@dataclass
class PostgresReclone:
    """What one :func:`reclone_stuck_postgres_instances` call did.

    ``stuck`` maps each looping instance to ``{"signature", "seconds",
    "confirmed", "slot"}``; ``marked`` names the instance annotated for a
    re-clone this call (at most one); ``deferred_reason`` says why a due
    instance was not; ``held`` maps a due instance to why it is NOT being
    re-cloned at all (nothing proves it cannot recover);
    ``clock_reset`` maps an instance whose stuck clock restarted this call
    to why. ``history_forks`` maps an instance marked because its timeline
    history differs from the primary's to both switch points."""

    stuck: dict[str, dict[str, Any]] = field(default_factory=dict)
    marked: list[str] = field(default_factory=list)
    deferred_reason: str = ""
    held: dict[str, str] = field(default_factory=dict)
    clock_reset: dict[str, str] = field(default_factory=dict)
    history_forks: dict[str, str] = field(default_factory=dict)
    # Set on a call that read the primary's slots: ``slot_state_error`` says
    # why they could not be read (so every stuck instance reads ``unknown``
    # and none is re-cloned), "" when they were, with the endpoint's TLS
    # verified against the cluster CA (``slot_state_read``).
    slot_state_read: bool = False
    slot_state_error: str = ""
    error: str | None = None


def _pod_ready(pod: dict) -> bool:
    for cond in (pod.get("status") or {}).get("conditions") or []:
        if cond.get("type") == "Ready":
            return str(cond.get("status")) == "True"
    return False


def cnpg_ca_configmap_name(cluster_name: str = _CNPG_DEFAULT_CLUSTER) -> str:
    """The ConfigMap the control chart publishes ``cluster_name``'s CA
    certificate (public part only) into."""
    return cluster_name + _CNPG_CA_CONFIGMAP_SUFFIX


def _cnpg_status_ca(namespace: str, cluster_name: str) -> tuple[str | None, str]:
    """The cluster CA certificate (PEM) the status endpoint is verified
    against, read from :func:`cnpg_ca_configmap_name`, or ``(None, why)``.
    Never the CA secret: that holds the private key too."""
    name = cnpg_ca_configmap_name(cluster_name)
    try:
        status, resp = _request(
            "GET", f"/api/v1/namespaces/{quote(namespace)}/configmaps/{quote(name)}"
        )
    except RuntimeError as exc:
        return None, f"the CA ConfigMap {name} could not be read: {exc}"
    if status == 404:
        return None, (
            f"the CA ConfigMap {name} does not exist (the control chart's "
            "CA publisher has not run yet, or is not enabled)"
        )
    if status != 200:
        return None, f"the CA ConfigMap {name} could not be read: kubeapi status {status}"
    try:
        data = json.loads(resp).get("data") or {}
    except (ValueError, AttributeError):
        return None, f"the CA ConfigMap {name} is unparseable"
    pem = data.get(_CNPG_CA_CONFIGMAP_KEY) if isinstance(data, dict) else None
    if not isinstance(pem, str) or "-----BEGIN CERTIFICATE-----" not in pem:
        return None, f"the CA ConfigMap {name} carries no {_CNPG_CA_CONFIGMAP_KEY} certificate"
    return pem, ""


class _NamedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to an address, with the certificate checked against
    ``server_hostname`` (also sent as SNI) rather than the address: the
    status endpoint's certificate names the cluster's services, not pods."""

    def __init__(
        self, host: str, port: int, *, server_hostname: str, context: ssl.SSLContext, timeout: float
    ) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._server_hostname = server_hostname
        self._verify_context = context

    def connect(self) -> None:
        http.client.HTTPConnection.connect(self)
        self.sock = self._verify_context.wrap_socket(
            self.sock, server_hostname=self._server_hostname
        )


def _cnpg_instance_status(
    pod_ip: str, *, ca_pem: str, server_hostname: str
) -> tuple[dict | None, str]:
    """GET CNPG's instance-manager status document off ``pod_ip``, with its
    TLS certificate verified against ``ca_pem`` (the cluster CA) under the
    name ``server_hostname``. ``(doc, "")``, or ``(None, why)`` when it
    cannot be read or the certificate does not verify. Nothing is read from
    an endpoint whose certificate fails: a forged slot state is then no
    better than none, and none holds every re-clone."""
    try:
        ctx = ssl.create_default_context(cadata=ca_pem)
    except (ssl.SSLError, ValueError) as exc:
        return None, f"the cluster CA certificate could not be loaded: {exc}"
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    # Pinned rather than left to the interpreter's defaults, so the check is
    # the same on every Python the supervisor runs (the image ships 3.14;
    # 3.13 made both the default): RFC 5280 strict chain checks, and TLS 1.2
    # or later. CNPG's certificates pass the strict checks: Go's x509 gives
    # its CA a Subject Key Identifier and the server leaf an Authority Key
    # Identifier (verified live on a CNPG 1.30.1 cluster).
    ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    conn = _NamedHTTPSConnection(
        pod_ip,
        _CNPG_STATUS_PORT,
        server_hostname=server_hostname,
        context=ctx,
        timeout=_CNPG_STATUS_TIMEOUT_S,
    )
    try:
        conn.request("GET", _CNPG_STATUS_PATH, headers={"Accept": "application/json"})
        resp = conn.getresponse()
        body = resp.read()
        if resp.status != 200:
            return None, f"the primary's status endpoint answered {resp.status}"
        doc = json.loads(body)
        if not isinstance(doc, dict):
            return None, "the primary's status document is not an object"
        return doc, ""
    except ssl.SSLCertVerificationError as exc:
        return None, (
            "the primary's status endpoint certificate did not verify against the "
            f"cluster CA as {server_hostname}: {exc.verify_message or exc}"
        )
    except ssl.SSLError as exc:
        return None, f"TLS to the primary's status endpoint failed: {exc}"
    except (OSError, http.client.HTTPException) as exc:
        return None, f"the primary's status endpoint could not be read: {exc}"
    except ValueError:
        return None, "the primary's status document is unparseable"
    finally:
        conn.close()


def _slot_states(
    primary_pod: dict | None,
    *,
    namespace: str = "spatium",
    cluster_name: str = _CNPG_DEFAULT_CLUSTER,
) -> tuple[dict[str, str] | None, str]:
    """``{slot_name: walStatus}`` for the primary's replication slots (a
    NULL walStatus, a slot that never reserved WAL, reads ``"unset"``), and
    ``""``; or ``(None, why)`` when the primary's status cannot be read, or
    its certificate cannot be verified against the cluster CA."""
    if primary_pod is None:
        return None, "the primary's pod is not listed"
    pod_ip = str((primary_pod.get("status") or {}).get("podIP") or "")
    if not pod_ip:
        return None, "the primary's pod has no IP yet"
    ca_pem, why = _cnpg_status_ca(namespace, cluster_name)
    if ca_pem is None:
        return None, why
    doc, why = _cnpg_instance_status(
        pod_ip, ca_pem=ca_pem, server_hostname=cluster_name + _CNPG_STATUS_NAME_SUFFIX
    )
    if doc is None:
        return None, why
    if not doc.get("isPrimary"):
        # Not (or no longer) the primary: its slots say nothing about the
        # standby's WAL on the primary that counts.
        return None, "the instance read is no longer the primary"
    slots = doc.get("replicationSlotsInfo") or []
    if not isinstance(slots, list):
        return None, "the primary's status document carries no slot list"
    out: dict[str, str] = {}
    for slot in slots:
        if isinstance(slot, dict) and slot.get("slotName"):
            out[str(slot["slotName"])] = str(slot.get("walStatus") or "unset")
    return out, ""


def _instance_slot(instance: str, slots: dict[str, str] | None) -> str:
    """The walStatus of ``instance``'s HA slot on the primary: a walStatus
    value, ``"unset"``, ``"absent"`` (the primary has slots, none of them
    this instance's), ``"none"`` (the primary has no slots at all, so HA
    slots are off and nothing can be told from them), or ``"unknown"``."""
    if slots is None:
        return "unknown"
    if not slots:
        return "none"
    suffix = instance.replace("-", "_")
    exact = slots.get(_CNPG_SLOT_PREFIX + suffix)
    if exact is not None:
        return exact
    for name, wal_status in slots.items():
        if name.endswith(suffix):
            return wal_status
    return "absent"


def _websocket_message(stream: Any, limit: int, deadline: float) -> tuple[int, bytes]:
    """The next data message off a server's WebSocket ``stream`` as
    ``(opcode, payload)``, its fragments joined; a close frame reads as
    ``(8, b"")``. Pings and pongs are skipped, not answered: the exec has to
    end by ``deadline`` (``time.monotonic``), which the socket's own timeout
    cannot enforce while pings arrive. ``OSError`` past it, when the stream
    ends inside a frame, or when the message exceeds ``limit``."""

    def read(count: int) -> bytes:
        data = stream.read(count)
        if len(data) != count:
            raise OSError("the exec stream ended early")
        return data

    opcode = 0
    payload = b""
    while True:
        if time.monotonic() > deadline:
            raise OSError("the exec did not finish in time")
        first, second = read(2)
        length = second & 0x7F
        if length == 126:
            length = int.from_bytes(read(2), "big")
        elif length == 127:
            length = int.from_bytes(read(8), "big")
        if length + len(payload) > limit:
            raise OSError("the exec output is too long")
        mask = read(4) if second & 0x80 else b""
        data = read(length)
        if mask:
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        kind = first & 0x0F
        if kind == 8:
            return 8, b""
        if kind in (9, 10):
            continue
        opcode = kind or opcode
        payload += data
        if first & 0x80:
            return opcode, payload


def _exec_result(stream: Any) -> tuple[str | None, str]:
    """Read one ``v4.channel.k8s.io`` exec session to its end: ``(stdout, "")``
    when the command succeeded, else ``(None, why)``. Output without the
    closing success status is not used: it may be cut short."""
    out: dict[int, bytes] = {1: b"", 2: b"", 3: b""}
    size = 0
    deadline = time.monotonic() + _EXEC_TIMEOUT_S
    while True:
        opcode, message = _websocket_message(stream, _EXEC_LIMIT_BYTES, deadline)
        if opcode == 8:
            break
        if not message or message[0] not in out:
            continue
        out[message[0]] += message[1:]
        size += len(message)
        if size > _EXEC_LIMIT_BYTES:
            return None, "the exec output is too long"
        if message[0] == 3:
            break
    try:
        status = json.loads(out[3]) if out[3] else {}
    except ValueError:
        status = {}
    if not isinstance(status, dict) or status.get("status") != "Success":
        said = out[2].decode("utf-8", "replace").strip()
        if not said and isinstance(status, dict):
            said = str(status.get("message") or "")
        return None, said[:200] or "the command reported no result"
    try:
        return out[1].decode("utf-8"), ""
    except UnicodeDecodeError:
        return None, "the output is not text"


def _exec_at(
    host: str, port: int, cfg: KubeConfig, path: str, token: str | None
) -> tuple[int, str | None, str]:
    """One exec over a WebSocket against the apiserver at ``host``:
    ``(http_status, stdout, why)``. ``RuntimeError`` on a transport failure
    before the upgrade was answered."""
    conn = http.client.HTTPSConnection(
        host, port, timeout=_EXEC_TIMEOUT_S, context=_ssl_context(cfg.ca_path)
    )
    try:
        headers = {
            "Host": f"[{host}]" if ":" in host else host,
            "Connection": "Upgrade",
            "Upgrade": "websocket",
            "Sec-WebSocket-Version": "13",
            "Sec-WebSocket-Key": base64.b64encode(os.urandom(16)).decode(),
            "Sec-WebSocket-Protocol": "v4.channel.k8s.io",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
        except (OSError, http.client.HTTPException) as exc:
            raise RuntimeError(f"kubeapi exec: {exc}") from exc
        if resp.status != 101:
            try:
                body = resp.read(512).decode("utf-8", "replace")
            except (OSError, http.client.HTTPException) as exc:
                body = f"(body not read: {exc})"
            return resp.status, None, f"kubeapi status {resp.status}: {body[:200]}"
        try:
            # ``resp.fp`` is the buffered reader of the socket: frames that
            # arrived with the response headers are in its buffer.
            stdout, why = _exec_result(resp.fp)
        except (OSError, ValueError) as exc:
            return resp.status, None, f"the exec stream failed: {exc}"
        return resp.status, stdout, why
    finally:
        conn.close()


def _exec_in_postgres(namespace: str, pod: str, command: list[str]) -> tuple[str | None, str]:
    """stdout of ``command`` in ``pod``'s postgres container, or ``(None,
    why)``. The same apiserver order as :func:`_request`: this node's first,
    and not at all while it is skipped there after a failed attempt."""
    cfg = get_config()
    if cfg is None:
        return None, "k3s kubeapi not reachable (no config resolved)"
    query = urlencode(
        [("container", _PG_CONTAINER), ("stdout", "true"), ("stderr", "true")]
        + [("command", part) for part in command]
    )
    path = f"/api/v1/namespaces/{quote(namespace)}/pods/{quote(pod)}/exec?{query}"
    targets = [(cfg.host, cfg.port)]
    local = _local_apiserver_host(cfg)
    if (
        local
        and local != cfg.host
        and (
            _local_failed_at is None
            or time.monotonic() - _local_failed_at >= _LOCAL_APISERVER_RETRY_AFTER_S
        )
    ):
        targets.insert(0, (local, _LOCAL_APISERVER_PORT))
    why = ""
    for host, port in targets:
        try:
            _status, stdout, why = _exec_at(host, port, cfg, path, current_token())
        except RuntimeError as exc:
            why = str(exc)
            continue
        return stdout, why
    return None, why


def parse_timeline_history(text: str, timeline: int) -> list[tuple[int, int]] | None:
    """``[(parent_timeline, switch_point_lsn), ...]`` of the history file of
    ``timeline``, or None when ``text`` is not a whole, well-formed one: empty,
    a last line without its newline (cut short), a line PostgreSQL does not
    write, or parents that do not rise towards ``timeline``."""
    if not text.endswith("\n"):
        return None
    entries: list[tuple[int, int]] = []
    for line in text.split("\n"):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = _PG_HISTORY_LINE.fullmatch(line)
        if match is None:
            return None
        parent = int(match[1])
        if parent >= timeline or (entries and parent <= entries[-1][0]):
            return None
        entries.append((parent, (int(match[2], 16) << 32) | int(match[3], 16)))
    return entries or None


def _lsn(value: int) -> str:
    return f"{value >> 32:X}/{value & 0xFFFFFFFF:X}"


def _history_fork(
    copy: str, primary: str, *, primary_timeline: int, namespace: str
) -> tuple[str | None, str]:
    """#7044 — proof that ``copy`` is on a history the primary is not:
    ``(proof, "")``, or ``(None, why_not)``.

    Two copies can each promote to the same new timeline number at different
    points (all nodes down, the old primary started last). ``pg_rewind``
    compares the numbers only and says "no rewind required", and the copy can
    never follow. So its latest ``<timeline>.history`` is compared with the
    primary's file of the SAME number: two different switch points under one
    number never meet again. Anything that cannot be read is not a difference,
    nor is one list being the start of the other. A copy that is merely behind
    holds the same file as the primary, or one of an earlier number the primary
    holds too.

    The same file is not proof of the opposite: two copies that promoted from
    the very same position write the same lines and still cannot follow each
    other. That is not detected here, and such a copy stays held."""
    listing, why = _exec_in_postgres(namespace, copy, ["ls", _PG_WAL_DIR])
    if listing is None:
        return None, f"its timeline history could not be read: {why}"
    found = [m for m in map(_PG_HISTORY_NAME.fullmatch, listing.split()) if m]
    if not found:
        return None, "it has no timeline history file"
    name = max(m[0] for m in found)
    timeline = int(name.split(".")[0], 16)
    if primary_timeline <= 0 or timeline > primary_timeline:
        return None, (
            f"its latest history file is of timeline {timeline} and the primary's "
            f"timeline is {primary_timeline or 'not reported'}"
        )
    histories: list[list[tuple[int, int]]] = []
    for pod, whose in ((copy, "its"), (primary, "the primary's")):
        text, why = _exec_in_postgres(namespace, pod, ["cat", f"{_PG_WAL_DIR}/{name}"])
        if text is None:
            return None, f"{whose} {name} could not be read: {why}"
        history = parse_timeline_history(text, timeline)
        if history is None:
            return None, f"{whose} {name} is empty or not a whole history file"
        histories.append(history)
    for (mine, mine_at), (theirs, theirs_at) in zip(*histories, strict=False):
        if (mine, mine_at) != (theirs, theirs_at):
            return (
                f"timeline {timeline} has two histories: this copy left timeline {mine} at "
                f"{_lsn(mine_at)}, the primary {primary} left timeline {theirs} at "
                f"{_lsn(theirs_at)}"
            ), ""
    return None, f"its history of timeline {timeline} does not differ from the primary's"


def _same_primary(cr_path: str, current: str, since: str) -> bool:
    """True when the Cluster, read again, still names ``current`` as its one
    primary, promoted at the same ``since``."""
    try:
        status, resp = _request("GET", cr_path)
        if status != 200:
            return False
        cr_status = json.loads(resp).get("status") or {}
    except (RuntimeError, ValueError, AttributeError):
        return False
    return (
        cr_status.get("currentPrimary") == current
        and cr_status.get("targetPrimary") == current
        and str(cr_status.get("currentPrimaryTimestamp") or "") == since
    )


def reclone_blocker(signature: str, evidence: set[str], slot: str) -> str | None:
    """Why an instance that has looped for STUCK_INSTANCE_AFTER_S must NOT be
    re-cloned, or None when there is positive evidence it can never recover.

    A re-clone destroys the instance's volume and copies the whole database,
    so it needs proof the instance cannot recover, not just a loop. These are
    the proofs its log and its slot give; a timeline history that differs from
    the primary's (:func:`_history_fork`, #7044) is one more, which overrides
    every blocker here but the unreadable slot state:

    * the slot state could not be read: hold (fail towards keeping data);
    * a pg_rewind failure loop: re-clone. The former primary needs its own
      WAL from the divergence point, which no slot on the new primary covers;
    * the slot on the primary is ``lost`` or gone: re-clone;
    * the slot still holds the WAL (``reserved`` / ``extended`` /
      ``unreserved``): hold, it streams once it reconnects;
    * no slot speaks for it (never reserved WAL, or HA slots off): re-clone
      only when its log shows the primary removed the WAL it asks for;
      ``future_timeline`` alone is what a standby that merely cannot
      connect logs too.
    """
    if slot == "unknown":
        return (
            "the primary's replication-slot state could not be read, and a "
            "re-clone needs proof the WAL this instance needs is gone"
        )
    if evidence & _REWIND_SIGNATURES:
        return None
    if slot in ("lost", "absent"):
        return None
    if slot in _SLOT_WAL_PRESENT:
        return (
            f"its replication slot on the primary is {slot}: the WAL it needs "
            "still exists, so it can catch up once it reconnects"
        )
    if evidence & _WAL_GONE_SIGNATURES:
        return None
    return (
        f"its log shows only {signature} and no slot on the primary says its "
        f"WAL is gone (slot {slot}); a standby that cannot reach the primary "
        "logs the same and heals once it reconnects"
    )


def reclone_stuck_postgres_instances(
    tracker: dict[str, StuckSighting],
    *,
    now: float,
    namespace: str = "spatium",
    cluster_name: str = _CNPG_DEFAULT_CLUSTER,
    stuck_after_s: float = STUCK_INSTANCE_AFTER_S,
) -> PostgresReclone:
    """Find CNPG instances looping on WAL they can never get or never follow,
    and have CNPG re-clone one of them. ``tracker`` is the caller's state
    across ticks (mutated in place); ``now`` is a monotonic clock.

    An instance counts as stuck when one of :data:`_STUCK_SIGNATURES`
    repeats (:data:`STUCK_MIN_REPEATS` lines) in its pod's last
    ``_STUCK_LOG_WINDOW_S`` of log on every call for ``stuck_after_s``, under
    the same primary, and a later call has seen it log new lines
    (``confirmed``). A call where it does not repeat resets the clock, so a
    replica that logs a line or two while it joins and then streams is never
    counted (#2765's walk). Readiness is deliberately not a condition: a
    former primary looping on ``pg_rewind`` is not ready, but a standby that
    lost its slot (#2317) runs as a hot standby and reads Ready while it
    streams nothing.

    A due instance is annotated ``alpha.cnpg.io/unrecoverable`` only when:

    * the Cluster names one primary (``currentPrimary == targetPrimary``), so
      no failover or switchover is under way, and the instance is not it;
    * the primary's pod is Ready, since the re-clone copies from it;
    * no other re-clone is in flight: no instance pod already carries the
      annotation or is terminating, and no CNPG ``join`` Job pod is running.
      One copy is rebuilt at a time, as a person doing it by hand would, so
      a primary left alone (#2132's fourth occurrence: six stuck at once)
      is never asked for six base backups together;
    * there is positive evidence its WAL is gone (:func:`reclone_blocker`,
      read against the primary's ``pg_replication_slots``), or its latest
      timeline history file differs from the primary's file of the same
      number (:func:`_history_fork`, #7044), with the Cluster still naming the
      same primary after both were read. An instance that has neither is
      reported in ``held`` and keeps its clock.

    Kubeapi errors are returned, never guessed around; a 403 on the log read
    means the supervisor Role predates #2132 and nothing is marked.
    """
    cr_path = (
        f"/apis/postgresql.cnpg.io/v1/namespaces/{quote(namespace)}"
        f"/clusters/{quote(cluster_name)}"
    )
    try:
        status, resp = _request("GET", cr_path)
    except RuntimeError as exc:
        return PostgresReclone(error=str(exc))
    if status == 404:
        tracker.clear()
        return PostgresReclone()  # not a cnpg deployment / Cluster not up yet
    if status != 200:
        return PostgresReclone(error=f"kubeapi status {status}: {resp[:200]!r}")
    try:
        cr_status = json.loads(resp).get("status") or {}
    except (ValueError, AttributeError):
        return PostgresReclone(error="unparseable Cluster CR")
    current = str(cr_status.get("currentPrimary") or "")
    target = str(cr_status.get("targetPrimary") or "")
    current_since = str(cr_status.get("currentPrimaryTimestamp") or "")
    reported = (cr_status.get("instancesReportedState") or {}).get(current) or {}
    primary_timeline = int(reported.get("timeLineID") or 0)
    if not current or current != target:
        # A failover or switchover is under way, or the primary is unknown:
        # nothing seen now says anything about the next primary.
        reason = "the Cluster names no single primary (failover or switchover under way)"
        out = PostgresReclone(
            deferred_reason=reason,
            clock_reset={instance: reason for instance in tracker},
        )
        tracker.clear()
        return out

    base = f"/api/v1/namespaces/{quote(namespace)}"
    selector = quote(f"{_CNPG_CLUSTER_LABEL}={cluster_name}", safe="")
    try:
        status, resp = _request("GET", f"{base}/pods?labelSelector={selector}")
    except RuntimeError as exc:
        return PostgresReclone(error=str(exc))
    if status != 200:
        return PostgresReclone(error=f"kubeapi status {status}: {resp[:200]!r}")
    try:
        pods = json.loads(resp).get("items", [])
    except (ValueError, AttributeError):
        return PostgresReclone(error="unparseable pod list")

    instances: dict[str, dict] = {}
    rebuilding: list[str] = []
    for pod in pods:
        meta = pod.get("metadata") or {}
        labels = meta.get("labels") or {}
        name = str(meta.get("name") or "")
        if labels.get(_CNPG_JOB_ROLE_LABEL):
            phase = (pod.get("status") or {}).get("phase")
            if labels.get(_CNPG_JOB_ROLE_LABEL) == "join" and phase in ("Pending", "Running"):
                rebuilding.append(name)
            continue
        instance = str(labels.get(_CNPG_INSTANCE_LABEL) or "")
        if not instance:
            continue
        instances[instance] = pod
        if (meta.get("annotations") or {}).get(_CNPG_UNRECOVERABLE_ANNOTATION) or meta.get(
            "deletionTimestamp"
        ):
            rebuilding.append(instance)

    out = PostgresReclone()
    for gone in set(tracker) - (set(instances) - {current}):
        tracker.pop(gone, None)
    for instance, pod in sorted(instances.items()):
        if instance == current:
            continue
        name = str((pod.get("metadata") or {}).get("name") or instance)
        path = (
            f"{base}/pods/{quote(name)}/log?container=postgres"
            f"&sinceSeconds={_STUCK_LOG_WINDOW_S}&limitBytes={_STUCK_LOG_LIMIT_BYTES}"
            "&timestamps=true"
        )
        try:
            status, resp = _request("GET", path)
        except RuntimeError as exc:
            out.error = f"pod {name} log: {exc}"
            continue
        if status == 403:
            out.error = f"pod {name} log: kubeapi status 403 (pods/log not granted): {resp[:200]!r}"
            return out
        if status != 200:
            # A container not started yet (400) or a pod gone between the
            # list and the read: no evidence either way, so the clock is
            # neither advanced nor reset.
            continue
        text = resp.decode("utf-8", "replace")
        repeating = repeating_signatures(text)
        seen = tracker.get(instance)
        if not repeating:
            tracker.pop(instance, None)
            continue
        signature = repeating[0]
        stamp = _newest_match_stamp(text)
        if seen is not None and seen.primary != current:
            out.clock_reset[instance] = f"the primary changed from {seen.primary} to {current}"
            seen = None
        if seen is None:
            seen = tracker[instance] = StuckSighting(current, now, signature, first_stamp=stamp)
        elif not seen.confirmed and now > seen.since and (not stamp or stamp != seen.first_stamp):
            # Still repeating on a later tick, with lines newer than the
            # first tick's (or no timestamps to tell): a live loop.
            seen.confirmed = True
        seen.signature = signature
        seen.evidence.update(repeating)
        out.stuck[instance] = {
            "signature": signature,
            "seconds": int(now - seen.since),
            "confirmed": seen.confirmed,
        }

    if any(s["confirmed"] for s in out.stuck.values()):
        # One read of the primary's slots per tick, and only while something
        # loops; it rides on every stuck report so the journal can say why a
        # loop will not be re-cloned before it is due.
        slots, why = _slot_states(
            instances.get(current), namespace=namespace, cluster_name=cluster_name
        )
        out.slot_state_read = slots is not None
        out.slot_state_error = why
        for instance, seen_out in out.stuck.items():
            seen_out["slot"] = _instance_slot(instance, slots)

    due = sorted(
        (i for i, s in out.stuck.items() if s["confirmed"] and s["seconds"] >= stuck_after_s),
        key=lambda i: -out.stuck[i]["seconds"],
    )
    if not due:
        return out
    if out.error:
        out.deferred_reason = "a log read failed this tick; retrying next tick"
        return out
    primary_pod = instances.get(current)
    if primary_pod is None or not _pod_ready(primary_pod):
        out.deferred_reason = f"the primary {current} is not Ready; a re-clone copies from it"
        return out
    if rebuilding:
        out.deferred_reason = f"a re-clone is already in flight ({', '.join(sorted(rebuilding))})"
        return out
    eligible = []
    for instance in due:
        blocker = reclone_blocker(
            out.stuck[instance]["signature"],
            tracker[instance].evidence,
            out.stuck[instance].get("slot", "unknown"),
        )
        if blocker and out.stuck[instance].get("slot", "unknown") != "unknown":
            # #7044 — the WAL may well be there and still never fit: ask the
            # history files.
            proof, why = _history_fork(
                str((instances[instance].get("metadata") or {}).get("name") or instance),
                str((primary_pod.get("metadata") or {}).get("name") or current),
                primary_timeline=primary_timeline,
                namespace=namespace,
            )
            if proof is None:
                blocker = f"{blocker}; {why}"
            elif _same_primary(cr_path, current, current_since):
                out.history_forks[instance] = proof
                blocker = None
            else:
                blocker = f"{blocker}; the primary changed while the histories were read"
        if blocker:
            out.held[instance] = blocker
        else:
            eligible.append(instance)
    if not eligible:
        return out
    instance = eligible[0]
    name = str((instances[instance].get("metadata") or {}).get("name") or instance)
    patch = {"metadata": {"annotations": {_CNPG_UNRECOVERABLE_ANNOTATION: "true"}}}
    try:
        status, resp = _request(
            "PATCH",
            f"{base}/pods/{quote(name)}",
            body=json.dumps(patch).encode(),
            content_type="application/merge-patch+json",
        )
    except RuntimeError as exc:
        out.error = f"pod {name} annotate: {exc}"
        return out
    if status not in (200, 201):
        out.error = f"pod {name} annotate: kubeapi status {status}: {resp[:200]!r}"
        return out
    out.marked.append(instance)
    tracker.pop(instance, None)
    return out


# #6325 — a half-made replica that keeps the primary from coming back.
#
# While ANY Job of a CloudNativePG Cluster is unfinished, the operator returns
# before it creates or re-attaches a pod (1.30.1,
# internal/controller/cluster_controller.go: ``runningJobNames``). So when the
# primary's pod is evicted while the ``join`` Job of a new replica cannot start
# its pod, the Job waits for the primary (it clones from it) and the primary
# waits for the Job: the database stays down until someone deletes the Job. A
# ``join`` pod that did start is no better off: with no primary it logs "DB not
# available, will retry" with no limit, and runs for ever.
# CNPG 1.31 drops the Job but keeps the same gate for a Pending instance pod
# (``allInstancesAreActive``), so a bump does not cure it.
#
# Deleting the Job alone brings the primary back (the operator picks the claim
# labelled primary first). The joining instance's claim then stays
# ``initializing`` with no Job, which the operator waits on for ever, so it is
# deleted too, but only once the primary is Ready.
_CNPG_PVC_STATUS_ANNOTATION = "cnpg.io/pvcStatus"
_CNPG_PVC_INITIALIZING = "initializing"
_CNPG_PVC_READY = "ready"
_CNPG_INSTANCE_ROLE_LABEL = "cnpg.io/instanceRole"
_CNPG_PENDING_FAILOVER = "pending"
# The Job roles that build a replica from the primary. ``snapshot-recovery``
# also bootstraps a first primary from a volume snapshot; that one is told
# apart by its instance being the Cluster's primary.
_CNPG_REPLICA_JOB_ROLES = frozenset({"join", "snapshot-recovery"})
# How long the primary's pod must have been absent, with the Job's pod not
# running, before the Job is deleted; and the least time between two deletes.
BLOCKING_JOIN_AFTER_S = 300
BLOCKING_JOIN_MIN_INTERVAL_S = 600
# Two sightings further apart than this are not one unbroken wait.
_BLOCKING_JOIN_MAX_GAP_S = 180
_CONTROL_PLANE_NODE_LABEL = "node-role.kubernetes.io/control-plane"


@dataclass
class BlockingJoinSighting:
    """A Job seen keeping the primary away: when first, and when last."""

    since: float
    last: float


@dataclass
class BlockingJoinRepair:
    """What one :func:`repair_join_blocked_primary` call saw and did.

    ``job`` is the replica Job found keeping an absent primary away, or
    ``orphan`` the instance whose half-made volume claim no Job owns any
    more, and ``seconds`` how long it has been so; ``held`` says why nothing
    is being done about it; ``deleted_job`` and ``deleted_claims`` are what
    was removed (never both in one call)."""

    job: str = ""
    orphan: str = ""
    primary: str = ""
    seconds: int = 0
    pod_state: str = ""
    held: str = ""
    deleted_claims: list[str] = field(default_factory=list)
    deleted_job: str = ""
    error: str | None = None


def _get_items(path: str) -> list[dict]:
    """The ``items`` of a list request; ``RuntimeError`` when it failed, so
    that a failed read is never taken for an empty list."""
    status, resp = _request("GET", path)
    if status != 200:
        raise RuntimeError(f"kubeapi GET {path}: status {status}: {resp[:200]!r}")
    try:
        items = json.loads(resp).get("items")
    except (ValueError, AttributeError) as exc:
        raise RuntimeError(f"kubeapi GET {path}: unparseable list") from exc
    return items or []


def _job_finished(job: dict) -> bool:
    """CNPG's own test (``JobHasOneCompletion``): the Job has succeeded."""
    want = (job.get("spec") or {}).get("completions")
    got = (job.get("status") or {}).get("succeeded") or 0
    return got >= (1 if want is None else want)


def _join_pod_progressing(pod: dict) -> bool:
    """True when a Job pod can still get somewhere with no primary: it has
    succeeded, or it runs a container (init containers included) and is not a
    streaming ``join`` (a ``snapshot-recovery`` reads its snapshot, not the
    primary). A pod being deleted does not count: its containers are going
    away, or its node is gone and the status is the last one it sent."""
    meta = pod.get("metadata") or {}
    if meta.get("deletionTimestamp"):
        return False
    status = pod.get("status") or {}
    if status.get("phase") == "Succeeded":
        return True
    if (meta.get("labels") or {}).get(_CNPG_JOB_ROLE_LABEL) == "join":
        return False
    return any(
        "running" in (c.get("state") or {})
        for key in ("initContainerStatuses", "containerStatuses")
        for c in status.get(key) or []
    )


def _join_pod_state(pods: list[dict]) -> str:
    """One line for the journal on the state of the Job's pod."""
    for pod in pods:
        if (pod.get("metadata") or {}).get("deletionTimestamp"):
            continue
        status = pod.get("status") or {}
        for c in status.get("containerStatuses") or []:
            reason = ((c.get("state") or {}).get("waiting") or {}).get("reason")
            if reason:
                return f"{status.get('phase')}: {reason}"
        if not (pod.get("spec") or {}).get("nodeName"):
            return f"{status.get('phase')}: not scheduled"
        return str(status.get("phase"))
    return "no pod"


def _cluster_set_aside(cr: dict) -> str:
    """Why no replica Job or claim of the Cluster may be touched now; "" when
    it is an ordinary running one with one primary."""
    meta = cr.get("metadata") or {}
    status = cr.get("status") or {}
    annotations = meta.get("annotations") or {}
    current = str(status.get("currentPrimary") or "")
    if meta.get("deletionTimestamp"):
        return "the Cluster is being deleted"
    if (
        annotations.get("cnpg.io/hibernation") == "on"
        or annotations.get("cnpg.io/reconciliationLoop") == "disabled"
        or annotations.get("cnpg.io/fencedInstances") not in (None, "", "[]")
    ):
        return "the Cluster is hibernated, fenced or not being reconciled"
    if not current:
        return "the Cluster names no primary (being installed or restored)"
    if current != str(status.get("targetPrimary") or ""):
        return "a switchover or failover is under way"
    return ""


def _is_ready_instance(pod: dict) -> bool:
    labels = (pod.get("metadata") or {}).get("labels") or {}
    return not labels.get(_CNPG_JOB_ROLE_LABEL) and _pod_ready(pod)


def is_blocking_join_actor(node_name: str) -> bool:
    """True on the one node that may repair: the first, by name, of the
    control-plane nodes that are Ready. Not the seed as such: its node going
    away is one of the ways the primary is lost. ``RuntimeError`` when the
    node list cannot be read."""
    ready = []
    for node in _get_items("/api/v1/nodes"):
        meta = node.get("metadata") or {}
        if (meta.get("labels") or {}).get(_CONTROL_PLANE_NODE_LABEL) != "true":
            continue
        conditions = (node.get("status") or {}).get("conditions") or []
        if any(
            c.get("type") == "Ready" and c.get("status") == "True" for c in conditions
        ):
            ready.append(str(meta.get("name") or ""))
    return bool(ready) and min(ready) == node_name


def _delete_exact(path: str, meta: dict, **extra: Any) -> None:
    """DELETE the object that was read, not a later one of the same name, and
    only if it has not changed since (409 otherwise)."""
    preconditions = {
        key: meta[key] for key in ("uid", "resourceVersion") if meta.get(key)
    }
    status, resp = _request(
        "DELETE",
        path,
        body=json.dumps(
            {
                "apiVersion": "v1",
                "kind": "DeleteOptions",
                "preconditions": preconditions,
                **extra,
            }
        ).encode(),
        content_type="application/json",
    )
    if status not in (200, 202, 404):
        raise RuntimeError(f"kubeapi DELETE {path}: status {status}: {resp[:200]!r}")


def _delete_copy_job(jobs_base: str, job: dict, *, whatever_state: bool = False) -> str:
    """Delete a Job whose copy is lost; its name. A finished one is gone when
    this returns. Another one goes only after its pod, as when the operator
    removes an instance itself, so that this pod can never take the claim that
    the next Job of the same name gets. Never a later Job of that name, and one
    that has changed since it was read only with ``whatever_state``."""
    meta = job["metadata"]
    name = str(meta["name"])
    _delete_exact(
        f"{jobs_base}/{quote(name)}",
        {"uid": meta.get("uid")} if whatever_state else meta,
        propagationPolicy="Background" if _job_finished(job) else "Foreground",
    )
    return name


def _claims_of_half_made_replicas(
    claims: list[dict], jobs: list[dict], cluster_name: str
) -> dict[str, list[dict]]:
    """``{instance: claims}`` for every replica whose data claim is still
    marked ``initializing`` with no Job left to finish it. Only claims that
    carry that mark and that no Job mounts are listed, the data claim last,
    so that a delete that fails part way leaves it to be found again."""
    mounted: set[str] = set()
    for job in jobs:
        spec = ((job.get("spec") or {}).get("template") or {}).get("spec") or {}
        for volume in spec.get("volumes") or []:
            source = volume.get("persistentVolumeClaim") or {}
            mounted.add(str(source.get("claimName")))

    by_instance: dict[str, list[dict]] = {}
    for claim in claims:
        meta = claim.get("metadata") or {}
        labels = meta.get("labels") or {}
        instance = str(labels.get(_CNPG_INSTANCE_LABEL) or "")
        if (
            instance
            and labels.get(_CNPG_CLUSTER_LABEL) == cluster_name
            and labels.get(_CNPG_INSTANCE_ROLE_LABEL) != "primary"
            and (meta.get("annotations") or {}).get(_CNPG_PVC_STATUS_ANNOTATION)
            == _CNPG_PVC_INITIALIZING
            and not meta.get("deletionTimestamp")
            and str(meta.get("name")) not in mounted
        ):
            by_instance.setdefault(instance, []).append(claim)
    return {
        instance: sorted(found, key=lambda c: c["metadata"]["name"] == instance)
        for instance, found in by_instance.items()
        if any(c["metadata"]["name"] == instance for c in found)
    }


def _waited(tracker: dict[str, BlockingJoinSighting], key: str, now: float) -> int:
    """Seconds ``key`` has been seen without a break; nothing else is kept."""
    for gone in set(tracker) - {key}:
        tracker.pop(gone)
    seen = tracker.get(key)
    if seen is None or now - seen.last > _BLOCKING_JOIN_MAX_GAP_S:
        seen = tracker[key] = BlockingJoinSighting(now, now)
    seen.last = now
    return int(now - seen.since)


def repair_join_blocked_primary(
    tracker: dict[str, BlockingJoinSighting],
    *,
    now: float,
    node_name: str,
    last_action: float | None = None,
    namespace: str = "spatium",
    cluster_name: str = _CNPG_DEFAULT_CLUSTER,
) -> BlockingJoinRepair:
    """Delete the replica Job that keeps an absent primary from being
    re-created, and later the half-made claim it leaves behind. ``tracker``
    is the caller's state across calls (mutated in place, keyed by uid);
    ``now`` and ``last_action`` are monotonic.

    **The Job** goes when all of this has held on every call for
    :data:`BLOCKING_JOIN_AFTER_S`:

    * the Cluster has an unfinished ``join`` / ``snapshot-recovery`` Job, and
      no unfinished Job of another kind;
    * the Cluster is not being deleted, hibernated, fenced or set aside from
      reconciliation, names a primary that is not the Job's instance, and has
      no switchover or failover under way (current and target primary agree);
    * no pod of that primary exists, so no primary is up and none is on its
      way, and no other instance is Ready;
    * the primary's data claim is Bound, marked ``ready`` (it has been a
      working instance, not one still being installed or restored) and
      labelled primary, which is what makes the operator pick it first;
    * no Job pod has succeeded, and none runs that could still finish: a
      running ``join`` streams from the primary that is not there, so it
      cannot; a running ``snapshot-recovery`` is left alone.

    No volume is touched then: deleting the Job is all the primary needs.

    **The claim** goes only once the current primary is Ready again, so the
    copy it was being made from is known to be there: with no unfinished Job,
    a replica whose data claim has stayed ``initializing``, with no Job and
    no pod, for the same time. The operator never finishes such a claim by
    itself ("Selected PVC is not ready yet") and builds no replica while it
    exists. While the primary is not Ready the claim is kept: it may be a
    finished copy the cluster was never told about (a join node cut off).

    A failed read neither counts nor starts the wait again: the apiserver of an
    overloaded host fails one now and then, and five clean minutes may never
    come. Two successful checks more than :data:`_BLOCKING_JOIN_MAX_GAP_S`
    apart are not one wait. Only one node acts, and a Job is deleted at most
    once per :data:`BLOCKING_JOIN_MIN_INTERVAL_S`.
    """
    base = f"/api/v1/namespaces/{quote(namespace)}"
    jobs_base = f"/apis/batch/v1/namespaces/{quote(namespace)}/jobs"
    selector = quote(f"{_CNPG_CLUSTER_LABEL}={cluster_name}", safe="")
    out = BlockingJoinRepair()
    try:
        jobs = _get_items(f"{jobs_base}?labelSelector={selector}")
        unfinished = [
            job
            for job in jobs
            if not _job_finished(job)
            and not (job.get("metadata") or {}).get("deletionTimestamp")
        ]
        claims: list[dict] = []
        orphans: dict[str, list[dict]] = {}
        if not unfinished:
            claims = _get_items(f"{base}/persistentvolumeclaims")
            orphans = _claims_of_half_made_replicas(claims, jobs, cluster_name)
            if not orphans:
                tracker.clear()
                return out
        cr_path = (
            f"/apis/postgresql.cnpg.io/v1/namespaces/{quote(namespace)}"
            f"/clusters/{quote(cluster_name)}"
        )
        status, resp = _request("GET", cr_path)
        if status == 404:
            tracker.clear()
            return out
        if status != 200:
            raise RuntimeError(
                f"kubeapi GET {cr_path}: status {status}: {resp[:200]!r}"
            )
        cr = json.loads(resp)
        pods = _get_items(f"{base}/pods?labelSelector={selector}")

        cr_status = cr.get("status") or {}
        current = str(cr_status.get("currentPrimary") or "")
        target = str(cr_status.get("targetPrimary") or "")
        primaries = {current, target} - {"", _CNPG_PENDING_FAILOVER}
        # A pod that has ended (evicted by the kubelet) stays in the list: the
        # operator removes it only after its check for unfinished Jobs.
        primary_pods = [
            p
            for p in pods
            if str((p.get("metadata") or {}).get("name")) in primaries
            and (p.get("status") or {}).get("phase") not in ("Failed", "Succeeded")
        ]
        if unfinished and primary_pods:
            tracker.clear()  # a primary is up, or its pod is on the way
            return out

        out.primary = current
        if unfinished:
            job = min(unfinished, key=lambda j: str(j["metadata"].get("name")))
            meta = job.get("metadata") or {}
            name = str(meta.get("name") or "")
            instance = str((meta.get("labels") or {}).get(_CNPG_INSTANCE_LABEL) or "")
            out.job = name
        else:
            instance = min(orphans)
            out.orphan = instance

        def held(why: str) -> BlockingJoinRepair:
            tracker.clear()
            out.held = why
            return out

        why = _cluster_set_aside(cr)
        if why:
            return held(why)

        def act_now(key: str) -> bool:
            """Whether the wait is over and this is the node that acts."""
            out.seconds = _waited(tracker, key, now)
            if out.seconds < BLOCKING_JOIN_AFTER_S:
                return False
            if not is_blocking_join_actor(node_name):
                out.held = "another control-plane node does the repair"
                return False
            return True

        if not unfinished:
            if instance in primaries:
                return held("the unfinished volume claim is the primary's")
            if any(
                ((p.get("metadata") or {}).get("labels") or {}).get(
                    _CNPG_INSTANCE_LABEL
                )
                == instance
                for p in pods
            ):
                tracker.clear()  # the instance has a pod: not abandoned
                out.orphan = ""
                return out
            if not any(
                not (p.get("metadata") or {}).get("deletionTimestamp")
                and _is_ready_instance(p)
                for p in primary_pods
            ):
                return held(
                    "the primary is not Ready; the unfinished volume claim is kept"
                )
            found = orphans[instance]
            if not act_now(str(found[-1]["metadata"].get("uid") or instance)):
                return out
            for claim in found:
                claim_name = str(claim["metadata"]["name"])
                _delete_exact(
                    f"{base}/persistentvolumeclaims/{quote(claim_name)}",
                    claim["metadata"],
                )
                out.deleted_claims.append(claim_name)
            tracker.clear()
            return out

        if any(_is_ready_instance(p) for p in pods):
            return held("another instance is Ready")
        roles = {
            str((j.get("metadata") or {}).get("labels", {}).get(_CNPG_JOB_ROLE_LABEL))
            for j in unfinished
        }
        if not roles <= _CNPG_REPLICA_JOB_ROLES:
            return held(
                f"an unfinished Job is not a replica join ({', '.join(sorted(roles))})"
            )
        if not instance or instance in primaries:
            return held("the unfinished Job builds the primary itself")

        job_pods = [
            p
            for p in pods
            if ((p.get("metadata") or {}).get("labels") or {}).get(_CNPG_JOB_ROLE_LABEL)
        ]
        if any(_join_pod_progressing(p) for p in job_pods):
            return held("the Job can still finish without the primary")

        claims = _get_items(f"{base}/persistentvolumeclaims")
        by_name = {str((c.get("metadata") or {}).get("name")): c for c in claims}
        for primary in sorted(primaries):
            claim = by_name.get(primary)
            claim_meta = (claim or {}).get("metadata") or {}
            if (
                claim is None
                or claim_meta.get("deletionTimestamp")
                or (claim.get("status") or {}).get("phase") != "Bound"
                or (claim_meta.get("annotations") or {}).get(
                    _CNPG_PVC_STATUS_ANNOTATION
                )
                != _CNPG_PVC_READY
                or (claim_meta.get("labels") or {}).get(_CNPG_INSTANCE_ROLE_LABEL)
                != "primary"
            ):
                return held(
                    f"the primary's volume claim {primary} is not there, ready and "
                    "labelled primary"
                )

        out.pod_state = _join_pod_state(
            [
                p
                for p in job_pods
                if p["metadata"]["labels"].get(_CNPG_INSTANCE_LABEL) == instance
            ]
        )
        if not act_now(str(meta.get("uid") or name)):
            return out
        if last_action is not None and now - last_action < BLOCKING_JOIN_MIN_INTERVAL_S:
            out.held = "a Job was deleted less than 10 minutes ago"
            return out
        # resourceVersion too: a Job that finished since the list is left alone.
        _delete_exact(
            f"{jobs_base}/{quote(name)}", meta, propagationPolicy="Background"
        )
        out.deleted_job = name
        tracker.clear()
        return out
    except (RuntimeError, OSError, ValueError, KeyError, AttributeError) as exc:
        out.error = str(exc)
        return out


# #6439: a replica Job left behind without its volume claim.
#
# The gate above (while a Job is unfinished the operator makes no pod, no claim
# and no other Job) also holds while the primary is well. A node that leaves the
# cluster, or is replaced, while the database is being copied to it loses the
# instance's claim to ``reclaim_stranded_postgres_storage``. If its Job stays, it
# makes a new pod, which waits for that claim for good: the operator makes a
# replica's claims only together with the Job (1.30.1, ``joinReplicaInstance``),
# and removes an instance's Jobs itself only behind the same gate
# (``ensureInstanceJobAreDeleted``). The database then works on with the
# instances it had and never gets another replica.
#
# A FINISHED Job without its claim is a trap of its own. The operator removes
# finished Jobs only once every instance is up (``cleanupCompletedJobs``). Until
# then the next copy of that replica finds the name in use and takes the old Job
# for its own ("Job already exists, adopting it"), marks the new, empty claim as
# filled (``MarkPVCReadyForCompletedJobs``) and starts the replica on an empty
# volume, where it fails for good.
#
# The reclaim therefore takes an instance's Jobs along with its claims. What
# follows here finds the ones that are left all the same: from before an upgrade
# to this version, or because a delete failed.
#
# For an unfinished Job a claim that is missing once proves nothing: the operator
# makes the Job first and its claims right after, each with one request. An
# apiserver ends a request after 60 s, so a claim still missing after twice that
# is not on its way. A finished Job had its claim, so there is nothing to wait for.
CLAIMLESS_JOB_AFTER_S = 120


@dataclass
class ClaimlessJobRepair:
    """What one :func:`delete_claimless_replica_job` call saw and did: ``job``
    is the unfinished replica Job, ``claim`` the volume claim it waits for that
    does not exist, ``seconds`` how long that has been so, ``held`` why nothing
    is being done about it, and ``deleted`` that the Job was removed.
    ``finished`` names the finished Jobs without a claim that were removed."""

    finished: list[str] = field(default_factory=list)
    job: str = ""
    claim: str = ""
    seconds: int = 0
    pod_state: str = ""
    held: str = ""
    deleted: bool = False
    error: str | None = None


def _replica_data_claim(job: dict) -> str:
    """The data claim, named like its instance, that a replica Job mounts; ""
    for a Job of another kind."""
    labels = (job.get("metadata") or {}).get("labels") or {}
    if labels.get(_CNPG_JOB_ROLE_LABEL) not in _CNPG_REPLICA_JOB_ROLES:
        return ""
    instance = str(labels.get(_CNPG_INSTANCE_LABEL) or "")
    template = (job.get("spec") or {}).get("template") or {}
    mounted = {
        str((volume.get("persistentVolumeClaim") or {}).get("claimName"))
        for volume in (template.get("spec") or {}).get("volumes") or []
    }
    return instance if instance in mounted else ""


def delete_claimless_replica_job(
    tracker: dict[str, BlockingJoinSighting],
    *,
    now: float,
    node_name: str,
    namespace: str = "spatium",
    cluster_name: str = _CNPG_DEFAULT_CLUSTER,
) -> ClaimlessJobRepair:
    """Delete the replica Jobs whose volume claim does not exist, so that the
    operator builds the replica anew. ``tracker`` is the caller's state across
    calls, not the one of :func:`repair_join_blocked_primary`; ``now`` is
    monotonic.

    Only ``join`` / ``snapshot-recovery`` Jobs of the Cluster count, only while
    the data claim they mount does not exist (one that is being deleted still
    does: it waits for a pod that uses it), and never the primary's. Nothing is
    done while the Cluster is being deleted, hibernated, fenced or set aside
    from reconciliation, has a switchover or failover under way, or names no
    primary.

    **A finished one** goes when it is seen, and always before an unfinished
    one: with that gone the operator starts on the missing replicas at once,
    and would take the finished Job for a new copy. If it cannot be deleted,
    the unfinished one stays until the next call.

    **An unfinished one** goes when this has held on every call for
    :data:`CLAIMLESS_JOB_AFTER_S`, no pod of it runs, and the primary is Ready.
    With no primary pod the other repair decides, so the two never delete the
    same Job.

    Neither has any data, so nothing is lost with it; a wrong hit would cost
    one copy that is started again. Failed reads and gaps count as in
    :func:`repair_join_blocked_primary`, and one node acts.
    """
    base = f"/api/v1/namespaces/{quote(namespace)}"
    jobs_base = f"/apis/batch/v1/namespaces/{quote(namespace)}/jobs"
    selector = quote(f"{_CNPG_CLUSTER_LABEL}={cluster_name}", safe="")
    out = ClaimlessJobRepair()
    try:
        # The Jobs first, then the claims: a claim made in between is seen.
        claimless = [
            (instance, job)
            for job in _get_items(f"{jobs_base}?labelSelector={selector}")
            if (instance := _replica_data_claim(job))
        ]
        if claimless:
            claims = {
                str((claim.get("metadata") or {}).get("name"))
                for claim in _get_items(f"{base}/persistentvolumeclaims")
            }
            claimless = [found for found in claimless if found[0] not in claims]
        if not claimless:
            tracker.clear()
            return out
        cr_path = (
            f"/apis/postgresql.cnpg.io/v1/namespaces/{quote(namespace)}"
            f"/clusters/{quote(cluster_name)}"
        )
        status, resp = _request("GET", cr_path)
        if status == 404:
            tracker.clear()
            return out
        if status != 200:
            raise RuntimeError(
                f"kubeapi GET {cr_path}: status {status}: {resp[:200]!r}"
            )
        cr = json.loads(resp)
        why = _cluster_set_aside(cr)
        primary = str((cr.get("status") or {}).get("currentPrimary") or "")
        # Asked once: the node that may delete the unfinished one has seen the
        # finished ones go.
        acts = is_blocking_join_actor(node_name)
        waiting: dict[str, dict] = {}
        for instance, job in claimless:
            if not _job_finished(job):
                if not job["metadata"].get("deletionTimestamp"):
                    waiting[instance] = job
            elif acts and not why and instance != primary:
                out.finished.append(_delete_copy_job(jobs_base, job))
        if not waiting:
            tracker.clear()
            return out
        pods = _get_items(f"{base}/pods?labelSelector={selector}")

        instance = min(waiting)
        meta = waiting[instance]["metadata"]
        out.job, out.claim = str(meta["name"]), instance
        staying = [
            p for p in pods if not (p.get("metadata") or {}).get("deletionTimestamp")
        ]
        job_pods = [
            p
            for p in staying
            if ((p["metadata"].get("labels") or {}).get(_CNPG_JOB_ROLE_LABEL))
            and p["metadata"]["labels"].get(_CNPG_INSTANCE_LABEL) == instance
        ]
        out.pod_state = _join_pod_state(job_pods)
        if not why and instance == primary:
            why = "the unfinished Job builds the primary itself"
        if not why and any(
            (p.get("status") or {}).get("phase") == "Running" for p in job_pods
        ):
            why = "a pod of the Job is running"
        if not why and not any(
            p["metadata"].get("name") == primary and _is_ready_instance(p)
            for p in staying
        ):
            why = "the primary is not Ready"
        if why:
            tracker.clear()
            out.held = why
            return out

        out.seconds = _waited(tracker, str(meta.get("uid") or out.job), now)
        if out.seconds < CLAIMLESS_JOB_AFTER_S:
            return out
        if not acts:
            out.held = "another control-plane node does the repair"
            return out
        _delete_copy_job(jobs_base, waiting[instance])
        out.deleted = True
        tracker.clear()
        return out
    except (RuntimeError, OSError, ValueError, KeyError, AttributeError) as exc:
        out.error = str(exc)
        return out


# #272 — durable control-plane state via k3s HelmChartConfig.
#
# The seed supervisor reflects cluster state (control-plane member count,
# MetalLB pool + VIP) onto the helm releases. Patching the HelmChart CR's
# valuesContent directly is NOT reboot-safe: the HelmChart is a k3s
# auto-deploy manifest, so k3s re-applies the on-disk manifest (firstboot
# defaults: cp-size=1, metallb off, VIP "") to the CR on every k3s restart
# (i.e. every node reboot), clobbering the patch. A single seed reboot
# then scaled the control plane to 1 replica + dropped MetalLB/the VIP.
#
# A HelmChartConfig is the k3s-native fix: a SEPARATE CR (not derived from
# any manifest, so the deploy controller never touches it) whose
# valuesContent helm-controller MERGES on top of the same-named
# HelmChart's. We write the supervisor-owned overrides there → they
# survive the manifest re-apply. The firstboot HelmChart keeps the
# defaults as the floor.


def _merge_owned_overrides(
    name: str,
    owned: dict[str, Any] | Callable[[dict], dict[str, Any]],
    *,
    namespace: str = "kube-system",
) -> tuple[bool, str | None]:
    """Merge the supervisor's ``owned`` keys into the HelmChartConfig
    ``name`` and write it back only if that changes anything.

    The ONE write path for every supervisor-owned HelmChartConfig
    (``spatium-control``, ``spatium-metallb``, ``spatiumddi-appliance``).
    Returns ``(True, None)`` on a write, ``(False, None)`` when there was
    nothing to do, ``(False, error)`` otherwise.

    #2024 — the supervisor OWNS ITS KEYS, not the document. These CRs are
    also where an operator puts their own overrides (APPLIANCE.md sends
    them to ``spatiumddi-appliance`` to raise ``dnsBind9.resources``), and
    the backend's chart bump stamps ``image.tag`` onto ``spatium-control``
    (#792). This used to replace ``spec.valuesContent`` with the
    supervisor's keys alone whenever the string differed, so every such
    key was reverted on the next heartbeat. Now:

    * the live document is read and parsed; an unknown current state
      (unreachable, unparseable, not a mapping) ABORTS rather than merging
      onto ``{}`` — see ``_helmchartconfig_doc``;
    * ``owned`` is deep-merged on top (``owned`` wins on a collision —
      those keys are the supervisor's by definition), so every other key
      survives exactly as the operator wrote it;
    * nothing is written when the merge leaves the document as it is
      (compared PARSED, so an operator's formatting is not "a change"), nor
      when it leaves the EFFECTIVE values ``deep_merge(chart, config)``
      unchanged — #1005's guard against a helm revision for nothing;
    * the PATCH carries the ``resourceVersion`` of the document it merged
      into, so an operator edit landing between our read and our write is
      a 409 (retried next heartbeat against the new document) instead of
      being overwritten.

    Two consequences worth knowing:

    * **Removal is expressed by value, never by omission.** A merge cannot
      delete a key, so every owned key must be written explicitly in every
      state (``useMetalLBVIP: false`` + ``vip: ""`` when the VIP is off,
      ``enabled: false`` for MetalLB). A key the supervisor stops owning in
      a later release stays in the CR until someone removes it.
    * **Comments do not survive a write.** The document is re-dumped with
      ``yaml.safe_dump(sort_keys=True)`` — the same normalisation the
      backend's chart bump uses, so two writers converge on identical bytes
      — which keeps every operator KEY and VALUE but drops YAML comments and
      reorders keys. A beat that changes nothing does not write, so a
      comment lasts until the supervisor's own keys next change.

    ``owned`` may be a callable taking the current document, for overrides
    that depend on it (the slot-image mirror latch, #787).

    ``spec.failurePolicy`` is written when this call CREATES the CR, and never
    on a PATCH (#2826, #6605, see ``_FAILURE_POLICY``)."""
    path = (
        f"/apis/helm.cattle.io/v1/namespaces/{quote(namespace)}"
        f"/helmchartconfigs/{quote(name)}"
    )
    current_doc, exists, resource_version = _values_content_read(
        path, kind="helmchartconfig", name=name
    )
    if current_doc is None:
        # Unknown current state — writing would merge onto {} and delete
        # every key we do not own.
        # The read logged why. A CR an operator left unparseable stays
        # frozen — the supervisor's own keys included — until it is fixed or
        # deleted, so say so on every beat rather than once.
        return False, (
            f"could not read the current {name} values; nothing written "
            f"(if this persists, fix or delete the HelmChartConfig {name})"
        )
    owned_keys = owned(current_doc) if callable(owned) else owned
    merged = _deep_merge(current_doc, owned_keys)
    if exists and merged == current_doc:
        return False, None

    # #1005 — do not write a HelmChartConfig that changes nothing.
    #
    # helm-controller merges the Config on top of the HelmChart, so a
    # Config whose every key the Chart already carries changes no rendered
    # object but still records a helm revision and runs a helm-install Job.
    # The comparison is therefore on the EFFECTIVE values — what helm
    # actually renders — not on the CR alone.
    #
    # Deliberately not restricted to the create case. A create-only guard
    # would hand the write to the worst possible moment instead of removing
    # it: ``chart_bump._patch_image_tag`` creates ``spatium-control``
    # carrying only ``image.tag`` to roll the control plane to a new
    # version, and from the next heartbeat — at most 30 s later, i.e.
    # mid-upgrade — a create-only guard is bypassed and every owned key is
    # PATCHed in while the tag-bump apply is still in flight.
    #
    # Skipping is safe with a Config present precisely because it is a
    # skip: nothing is replaced, so no key we do not own can be dropped.
    # And it self-heals — a slot upgrade that ships a chart with different
    # defaults makes the comparison differ, and the next heartbeat writes.
    # An unreadable Chart falls through to the write: a redundant CR is the
    # status quo, suppressing a needed one is not.
    chart_values = _helmchart_values(name, namespace=namespace)
    if chart_values is not None and _deep_merge(chart_values, merged) == _deep_merge(
        chart_values, current_doc
    ):
        log.info(
            "supervisor.helmchartconfig.write_skipped",
            chart=name,
            reason="the HelmChart already carries every overridden value",
        )
        return False, None

    values_yaml = yaml.safe_dump(merged, sort_keys=True, default_flow_style=False)
    if exists:
        patch: dict[str, Any] = {"spec": {"valuesContent": values_yaml}}
        if resource_version:
            # Optimistic concurrency: kubeapi answers 409 Conflict when the
            # object has moved on since the read we merged into.
            patch["metadata"] = {"resourceVersion": resource_version}
        try:
            st, rb = _request(
                "PATCH",
                path,
                body=json.dumps(patch).encode("utf-8"),
                content_type="application/merge-patch+json",
            )
        except RuntimeError as exc:
            return False, str(exc)
        if st in (200, 201):
            return True, None
        if st == 409:
            return False, "HelmChartConfig changed under us; retrying next heartbeat"
        return False, f"PATCH status {st}: {rb[:200]!r}"
    base = f"/apis/helm.cattle.io/v1/namespaces/{quote(namespace)}/helmchartconfigs"
    spec = {"failurePolicy": _FAILURE_POLICY, "valuesContent": values_yaml}
    body = json.dumps(
        {
            "apiVersion": "helm.cattle.io/v1",
            "kind": "HelmChartConfig",
            "metadata": {"name": name, "namespace": namespace},
            "spec": spec,
        }
    ).encode("utf-8")
    try:
        st, rb = _request("POST", base, body=body, content_type="application/json")
    except RuntimeError as exc:
        return False, str(exc)
    if st in (200, 201):
        return True, None
    # 409 here is AlreadyExists — another node's supervisor (or an
    # operator) created it between our read and our write. Next heartbeat
    # merges into theirs.
    return False, f"POST status {st}: {rb[:200]!r}"


# Fast-evict tolerations for the CONTROL-PLANE workloads (api / frontend /
# worker). CoreDNS carried its own copy until #1753: with one CoreDNS replica
# per node an evicted DNS pod has nowhere to go, and the copy was the one
# template field k3s's manifest re-apply fought over. This one answers a
# different question (how fast must a control-plane replica leave a dead
# node) and is unchanged.
_CONTROL_PLANE_FAST_EVICT = [
    {
        "key": "node.kubernetes.io/unreachable",
        "operator": "Exists",
        "effect": "NoExecute",
        "tolerationSeconds": 20,
    },
    {
        "key": "node.kubernetes.io/not-ready",
        "operator": "Exists",
        "effect": "NoExecute",
        "tolerationSeconds": 20,
    },
]


#: #1805 — the api Service's ``trafficDistribution`` on the appliance. The
#: supervisor's heartbeat, the DNS and DHCP agents and the frontend's ``/api``
#: proxy reach the api through that Service, and kube-proxy spread their
#: connections over every api pod, so after a node's hard loss its api pod,
#: still listed until the node reads NotReady, held a share of every other
#: node's requests until their own timeout. ``PreferSameNode`` keeps a node's
#: callers on its own api pod while that pod is ready.
#:
#: The appliance's and not the umbrella chart's (whose default is ``""``):
#: here every control-plane node runs one api pod (``replicas`` = the
#: control-plane size, hard anti-affinity), while on a BYO-Kubernetes cluster
#: the field would pin each node's callers to whichever api pod shares their
#: node. Written at every size, because a merge cannot remove a key and one
#: api pod makes it inert. firstboot renders the same value, or the first
#: heartbeat of every install would add a helm revision (#1005).
_NODE_LOCAL_API = "PreferSameNode"
#: #3645 — ``api.service.nodeLocal``: the second, ``internalTrafficPolicy:
#: Local`` api Service the frontend's /api proxy and the members' supervisors
#: use, so their plain-http hop never crosses the node LAN. Written with
#: ``trafficDistribution`` (and rendered by firstboot, #1005).


def _deep_merge(base: dict, overlay: dict) -> dict:
    """``overlay`` wins, recursing into dicts so sibling keys survive.

    Lists and scalars are replaced wholesale — a partial merge of
    ``tolerations`` or ``loadBalancerSourceRanges`` would be meaningless.
    Neither input is mutated."""
    out = dict(base)
    for key, value in overlay.items():
        existing = out.get(key)
        if isinstance(value, dict) and isinstance(existing, dict):
            out[key] = _deep_merge(existing, value)
        else:
            out[key] = value
    return out


def _values_content_read(
    path: str, *, kind: str, name: str
) -> tuple[dict | None, bool, str | None]:
    """Shared reader for a helm.cattle.io CR's ``spec.valuesContent``.

    Returns ``(doc, exists, resource_version)``. ``doc`` is ``{}`` when the
    CR is absent (``exists`` False) or its ``valuesContent`` is empty, and
    ``None`` when the answer is unknown — see ``_helmchartconfig_doc``.
    ``resource_version`` is the CR's ``metadata.resourceVersion`` when the
    body carried one, so a writer can make its PATCH conditional on the
    document it merged into (#2024).

    ``kind`` only names the log event (``helmchart`` / ``helmchartconfig``);
    the semantics below are identical for both and must stay that way — the
    HelmChart read added in #1005 decides whether to SKIP a write, so a
    lenient reading of an unreadable document there suppresses an override
    rather than merely writing a redundant one."""
    try:
        st, resp = _request("GET", path)
    except (RuntimeError, OSError) as exc:
        log.warning(f"supervisor.{kind}.read_failed", chart=name, error=str(exc))
        return None, False, None
    if st == 404:
        return {}, False, None
    if st != 200:
        log.warning(f"supervisor.{kind}.read_failed", chart=name, status=st)
        return None, True, None
    try:
        body = json.loads(resp)
        raw = (body.get("spec") or {}).get("valuesContent") or ""
        rv = (body.get("metadata") or {}).get("resourceVersion") or None
    except (json.JSONDecodeError, ValueError, AttributeError):
        log.warning(f"supervisor.{kind}.unparseable_body", chart=name)
        return None, True, None
    if not str(raw).strip():
        return {}, True, rv
    try:
        doc = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        log.warning(f"supervisor.{kind}.unparseable_values", chart=name, error=str(exc))
        return None, True, rv
    if doc is None:
        # A document of only comments (or ``---`` / ``null``) is a YAML
        # empty document: helm reads it as no values, so there is nothing to
        # preserve. Refusing it would freeze every supervisor key in this CR
        # for good on an operator who commented their override out.
        return {}, True, rv
    if not isinstance(doc, dict):
        # A list or scalar at the top level is not something we can merge
        # into. Refusing beats replacing it with our own keys and calling
        # the operator's document a typo.
        log.warning(f"supervisor.{kind}.values_not_a_mapping", chart=name)
        return None, True, rv
    return doc, True, rv


def _values_content_doc(path: str, *, kind: str, name: str) -> dict | None:
    """``_values_content_read`` without the existence / version detail."""
    return _values_content_read(path, kind=kind, name=name)[0]


def _helmchart_values(name: str, *, namespace: str = "kube-system") -> dict | None:
    """Parsed ``spec.valuesContent`` of the **HelmChart** CR (the k3s
    auto-deploy manifest firstboot writes), as opposed to the
    HelmChartConfig the supervisor owns.

    #1005 — helm-controller merges the Config on top of the Chart, so a
    Config whose keys the Chart already satisfies changes nothing about the
    rendered release and exists only to add a helm revision. Reading the
    Chart is what lets the supervisor tell those two cases apart.

    Same ``None`` = "unknown, do not act on this" contract as
    ``_helmchartconfig_doc``: an unreadable Chart must not be mistaken for
    an empty one, or the skip below would never fire — which is merely
    today's behaviour — but, worse, a Chart we half-read could look like it
    already agrees."""
    path = (
        f"/apis/helm.cattle.io/v1/namespaces/{quote(namespace)}"
        f"/helmcharts/{quote(name)}"
    )
    return _values_content_doc(path, kind="helmchart", name=name)


def _helmchartconfig_doc(name: str, *, namespace: str = "kube-system") -> dict | None:
    """Current ``spec.valuesContent`` of the HelmChartConfig, parsed.

    Returns ``{}`` only when there is genuinely nothing to preserve: the CR
    does not exist (404), or it exists with an empty ``valuesContent`` (an
    all-comments document is empty too — YAML parses it to null).

    Returns ``None`` for every other non-answer — kubeapi unreachable, an
    unexpected status, a body we cannot parse, or a document that is not a
    mapping. "There is a document and I cannot read it" is NOT the same
    claim as "there is no document", and conflating them is how #792 comes
    back: a caller that merges onto ``{}`` writes a document containing only
    the keys it owns, so if the read failed but the write then succeeds (a
    blip between two calls milliseconds apart, or a CR whose YAML we choked
    on), that write DELETES ``image.tag`` — the exact key a cluster rolling
    upgrade is depending on mid-flight.

    So an unknown current state aborts the write. The supervisor retries
    every heartbeat, which costs ~30 s on a transient failure; a CR that
    stays unparseable needs an operator to fix or delete it, and the
    warning below is how they find out, rather than discovering it as a
    silently rolled-back control-plane version."""
    path = (
        f"/apis/helm.cattle.io/v1/namespaces/{quote(namespace)}"
        f"/helmchartconfigs/{quote(name)}"
    )
    return _values_content_doc(path, kind="helmchartconfig", name=name)


def _slot_image_mirror_enabled(cp_size: int, current_doc: dict) -> bool:
    """Whether ``slotImageMirror.enabled`` belongs in the overrides.

    #787 — an uploaded / GitHub-imported upgrade image lands on a
    node-local hostPath: on whichever api replica served the upload. The
    host runner's download then round-robins through the api Service, so
    on any control plane with more than one replica roughly half the
    downloads hit a replica without the bytes and get a 404 that reads
    "bytes missing on disk — re-upload required". Re-uploading cannot fix
    it; the bytes exist, on a node the operator cannot see.

    The mirror (a single-replica Deployment on its own node-pinned PVC,
    which every api replica proxies byte ops to) is the fix, and it
    shipped in #296 Phase B — but it defaults off and nothing on the
    appliance ever turned it on, so the feature was unreachable from the
    only deployment shape that needs it.

    Deriving it from ``cp_size`` here rather than defaulting it on in the
    chart is what makes that safe:

    * ``cp_size`` IS the api replica count (set from the same number a few
      lines below), so this tracks the actual invariant — "can a download
      land on a replica that did not serve the upload?" — and not a proxy
      for it. A schedule-time refusal keyed to appliance-node count, which
      an earlier revision of this branch tried, gets both directions
      wrong.
    * A single-node appliance that has never been promoted stays on the
      hostPath and never reserves the PVC. That was the stated reason the
      chart default is off, and it still holds — /var on a single box is
      the remainder of a 32 GiB minimum disk.

    It LATCHES: once enabled, a later demote leaves it on. That is not
    laziness, it is the only correct direction, for two independent
    reasons:

    * Turning it back off would not reclaim anything. The mirror's PVC and
      auth Secret both carry ``helm.sh/resource-policy: keep``, so Helm
      skips deleting them on the release update, and nothing else reaps
      them — ``reclaim_stranded_redis_storage`` only matches ``-redis-``
      claims. The disk stays committed either way.
    * It would strand every image the mirror holds. With
      ``SLOT_IMAGE_MIRROR_URL`` unset the api reads local FS only, so
      images that were staged after the promote — the ones that exist
      solely on the PVC — become unreachable, producing exactly the "bytes
      missing on disk" 404 this whole change exists to remove.

    So the answer is ``True`` if the cluster is multi-node OR the override
    already says true. It is written as an explicit value in BOTH states
    rather than omitted when false, because helm-controller MERGES a
    HelmChartConfig instead of diffing it — an absent key keeps whatever
    was written last, so a latch cannot be expressed by omission.

    ``current_doc`` is the parsed live ``valuesContent``; passing it in
    (rather than re-reading here) keeps this a pure function and the
    kubeapi read in one place.

    One transition remains, and it is handled outside this function: bytes
    uploaded BEFORE a promote sit on the seed's hostPath while the mirror's
    PVC starts empty. The api's download handler falls back to local FS
    when the mirror cannot serve, which recovers it on the seed, and
    re-uploading (or re-importing) now genuinely re-stores the bytes rather
    than short-circuiting on the duplicate hash."""
    if cp_size >= 2:
        return True
    block = current_doc.get("slotImageMirror")
    return bool(isinstance(block, dict) and block.get("enabled") is True)


# Appliance sizing (2026-09 resource-floor campaign, #947; whole-node budget
# #1115). The chart's defaults — api 512Mi, worker 1Gi with four prefork
# processes, Postgres 1Gi with shared_buffers 256MB — are BYO-cluster
# defaults, and on the appliance they gave way long before the VM did: the
# api could not build a 250k-record agent bundle under 512Mi (memcg-killed
# on every long-poll, so the bundle never reached the data plane), the
# worker's five ~220 MB processes were OOM-killed under 20k-device lease/DDNS
# churn with gigabytes free on the node, the CloudNativePG primary was
# OOM-killed at 1Gi under a bulk record load with 7.6 GiB free on a 12 GiB
# seed (#1115: CNPG failed over and every write in the window was lost), and
# any ``kubectl set resources`` an operator applied was wiped by the next
# k3s restart (k3s re-applies the on-disk HelmChart manifest). The supervisor
# knows the node's RAM, so it sizes the three workloads from it and writes
# the result where it survives (the same HelmChartConfig as the replica
# overrides, #272). ``limits`` for the api and the worker — their requests
# stay the chart's, so scheduling on a small box is unchanged. Postgres also
# gets its memory REQUEST, because CloudNativePG's admission webhook refuses
# a Cluster whose request is below ``shared_buffers`` ("Memory request is
# lower than PostgreSQL `shared_buffers` value"): on an 8 GiB node the sized
# 368MB against the chart's 256Mi request left the helm release failed, and
# k3s's helm-controller then uninstalled and reinstalled the whole control
# plane every few minutes (nightly-20260916-postqa, full lane, 2026-09-22).
# The request follows shared_buffers and never drops below the chart's
# 256Mi, so a node whose sizing lands on the chart's numbers renders exactly
# the chart's numbers.
#
# #1115 — the three are budgeted from the WHOLE node, not as independent
# fractions: a fixed reserve for the platform (k3s, the supervisor, the
# bind9/kea DaemonSets, the CNPG operator — about 2 GiB), then the remainder
# split api one half, worker one quarter, Postgres one quarter, each clamped
# (the floors are what the smallest node needs — Postgres' floor is the
# chart's own 1Gi, never below what it ships; the caps are what the largest
# node can use). Limits are ceilings, not reservations, so on a small node
# the floors may still sum past RAM as they did before; on every larger node
# the sum now fits beside the reserve. shared_buffers follows the Postgres
# cap at a quarter, Postgres' own guidance (the chart's 256MB-of-1Gi is the
# same ratio). The reserve, the shares and the caps are one table by design:
# a maintainer retunes them here and in firstboot's mirror
# (``_render_control_helmchart``), and ``tests/test_control_plane_sizing.py``
# holds the two copies together.
#
# #2240 — the worker's share is 0.40 of the budget, capped at 16 GiB, but
# never more than what the api and Postgres leave of it: one
# ``render_dns_bundle`` for a server at ~2M records peaked at 5.1-5.5 GiB and
# was OOM-killed at the old 4 GiB cap on every worker of a 7-node, 24 GiB
# lab. "What the others leave" keeps #1115's whole-node fit: below ~22 GiB the
# api's half and Postgres' quarter leave the worker its old quarter (an 8 GiB
# node is unchanged, 1536Mi), and from there the 0.40 share applies (a 24 GiB
# node gets ~8.8 GiB, a 32 GiB node 12 GiB, a 48 GiB node and up the 16 GiB cap).
_PLATFORM_RESERVE_MIB = 2048
_API_MEM_SHARE = 0.5
_API_MEM_MIN_MIB = 1024
_API_MEM_MAX_MIB = 8192
_WORKER_MEM_SHARE = 0.40
_WORKER_MEM_MIN_MIB = 1024
_WORKER_MEM_MAX_MIB = 16384
_POSTGRES_MEM_SHARE = 0.25
_POSTGRES_MEM_MIN_MIB = 1024
_POSTGRES_MEM_MAX_MIB = 4096
_POSTGRES_SHARED_BUFFERS_SHARE = 0.25
# charts/spatiumddi/values.yaml: postgresql.resources.requests.memory: 256Mi —
# the floor of the request the sizing writes beside shared_buffers.
_POSTGRES_MEM_REQUEST_MIN_MIB = 256
# Below this much RAM the worker runs two prefork processes instead of the
# chart's four: the campaign's 8 GiB single node OOMed the 1Gi worker at
# four, and the queues it serves (ipam/dns/dhcp/default) are latency-, not
# throughput-bound on an appliance.
_WORKER_SMALL_NODE_MIB = 12288

# #2240 — CPU limits sized from the node's CPU count. The chart ships
# Postgres at ``1000m`` and the api at ``1000m`` whatever the node has; at 1M
# devices on 8-vCPU nodes the CloudNativePG primary used 0.98 cores and was
# throttled in 89% of CFS periods, and the whole cluster wrote ~20 records/s.
# At 4 cores it used 2.8 (9% throttled) and wrote ~80/s. Postgres gets half
# the node's CPUs (floor 1, cap 8), the api a quarter (floor 1, cap 4), as
# whole cores written in the chart's millicore form ("4000m"), so a node whose
# sizing lands on the chart's own 1000m renders exactly the chart's string
# and the #1005 guard writes nothing for it. The worker keeps the chart's
# 2000m: its renders are memory-bound, not CPU-bound. Limits only: requests
# stay the chart's, so scheduling is unchanged. firstboot mirrors these with
# ``nproc`` (the same affinity count ``node_cpu_count`` reads).
_POSTGRES_CPU_DIVISOR = 2
_POSTGRES_CPU_MIN = 1
_POSTGRES_CPU_MAX = 8
_API_CPU_DIVISOR = 4
_API_CPU_MIN = 1
_API_CPU_MAX = 4

# #2156 — the Postgres memory limit has to hold the connections the cluster
# can open, and that number grows with the control-plane node count: every
# node runs an api pod with its own SQLAlchemy pool (``pool_size`` 10 +
# ``max_overflow`` 20, held open at idle because the agents' long-polls keep
# a session each) and a worker, and the primary runs one WAL sender per
# replica. The share above is sized from the seed's RAM alone, so at nine
# nodes it did not move while the backends did: the primary was killed at
# its 2479Mi limit on a node with 14 GiB free, with ~120 processes holding
# 1.6 GiB of private memory (~14 MiB each, most of it transparent huge
# pages), 660 MiB of shared buffers and 150 MiB of page tables.
#
# #6381 — 14 MiB is a young backend. They grow with the work they have done,
# and the api kept its connections for good: a long import on seven nodes
# averaged 46 MB a backend and the primary was killed nine times. The api now
# closes a pooled connection after 600 s (``app.db.REQUEST_POOL_RECYCLE_S``),
# and ten minutes into the fastest stretch of that import the primary held 31
# MB for each connection, which is the figure budgeted now — as far as the
# node can give it. A limit above what is free beside the other pods would
# only move the kill from Postgres to whatever the kernel picks, so the raise
# stops at MemTotal less the reserve and the pods of this node
# (``postgres_limit_mib``), and never goes below what 14 MiB a backend gave.
#
# Two halves, so the envelope is closed from both sides:
#
# * the api's pool per pod shrinks as pods are added, so the cluster's api
#   connections stop at ~120 instead of growing 30 per node (``api_db_pool``):
#   unchanged up to four nodes, 13 per pod at nine;
# * the limit holds shared_buffers + a fixed allowance + the connections that
#   can then be open (``postgres_connection_budget``) x what one backend
#   costs: always at 14 MiB, and at 32 MiB (#6381) as far as the node has the
#   room. To either, a backend adds its page tables for mapping
#   shared_buffers in 4 KiB pages (8 bytes per page, so shared_buffers / 512).
#
# #2782 — the after-commit event publisher and audit forwarder share one
# small engine per PROCESS (``pool_size=2, max_overflow=0``), outside the
# api's own pool: two more connections per api pod, per worker process and
# for the one celery-beat.
#
# #2944 — ``/health/ready`` checks the database over its own one-connection
# engine (``app.db.probe_engine``), outside the request pool and the hooks',
# so a pool saturated by load cannot fail the probe: one more connection per
# api pod, held open at idle.
#
# ``max_connections`` is the appliance's floor of 200 until the budget passes
# it (from five nodes with four worker processes, seven with two), then the
# budget, so a pool is never refused a connection it was sized for
# (``tests/test_postgres_connection_budget_2156.py`` holds that). It moves
# with the memory limit, so it costs no restart of its own.
_API_DB_POOL_SIZE = 10
_API_DB_CONN_PER_POD_MAX = 30
_API_DB_CONN_PER_POD_MIN = 12
_API_DB_CONN_CLUSTER = 120
_WORKER_DB_CONN_SLACK = 1
# #2782 — the after-commit hooks' engine, per api / worker / beat process.
_HOOK_DB_CONN_PER_PROCESS = 2
# #2944 — the readiness probe's own engine, per api pod.
_PROBE_DB_CONN_PER_API_POD = 1
_PG_CONN_RESERVE = 10
# One backend's private memory: a young one (#2156), which every node is given
# whatever its size, and one that has worked for ten minutes (#6381), which it
# is given as far as it fits.
_PG_BACKEND_GRANTED_MIB = 14
_PG_BACKEND_BASE_MIB = 32
# The other memory limits on a control-plane node beside the api and worker
# figures above: the frontend pod's and the api pod's TLS sidecar's
# (charts/spatiumddi/values.yaml).
_FRONTEND_MEM_MIB = 128
_TLS_LISTENER_MEM_MIB = 128
_PG_FIXED_MIB = 256
# The appliance's floor: charts/spatiumddi/values.yaml's pre-#2955 200. The
# chart now derives max_connections (and the memory limit) from its own pools
# when the value is empty, so the appliance always writes one; keeping 200
# below the crossing means an existing appliance does not roll.
_PG_CHART_MAX_CONNECTIONS = 200


def api_db_pool(cp_size: int) -> dict[str, int]:
    """PURE (#2156): the api's SQLAlchemy pool for ``cp_size`` api pods, as
    the chart's ``api.databasePool`` values. Each pod may open
    ``clamp(120 // cp_size, 12, 30)`` connections: the application's own
    10 + 20 up to four pods, then fewer per pod so the cluster's total stays
    near 120. ``size`` (the connections kept open) stays 10 while the total
    allows it, the rest is overflow."""
    per_pod = min(
        max(_API_DB_CONN_CLUSTER // max(cp_size, 1), _API_DB_CONN_PER_POD_MIN),
        _API_DB_CONN_PER_POD_MAX,
    )
    size = min(_API_DB_POOL_SIZE, per_pod)
    return {"size": size, "maxOverflow": per_pod - size}


def postgres_connection_budget(cp_size: int, worker_concurrency: int) -> int:
    """PURE (#2156): the backends the cluster can hold open on the primary —
    every api pod's whole pool, every worker's processes plus one, the
    #2782 after-commit hooks' two per api pod, per worker process and for
    celery-beat, the #2944 readiness probe's one per api pod, the WAL
    senders (one per replica) and a fixed reserve (CloudNativePG's own and superuser connections, celery-beat's own, a
    migrate Job, an operator's psql)."""
    cp = max(cp_size, 1)
    pool = api_db_pool(cp)
    hooks = _HOOK_DB_CONN_PER_PROCESS
    per_node = (
        pool["size"]
        + pool["maxOverflow"]
        + hooks  # the api pod's hooks (#2782)
        + _PROBE_DB_CONN_PER_API_POD  # the api pod's readiness probe (#2944)
        + worker_concurrency * (1 + hooks)  # each worker process, and its hooks
        + _WORKER_DB_CONN_SLACK
    )
    beat_hooks = hooks  # the one celery-beat's hooks (#2782)
    return cp * per_node + (cp - 1) + _PG_CONN_RESERVE + beat_hooks


def postgres_backend_mib(shared_buffers_mb: int, base_mib: int = _PG_BACKEND_BASE_MIB) -> int:
    """PURE (#2156): what one Postgres backend costs the instance's cgroup, in
    MiB: its private memory (``base_mib``, by default that of one that has
    worked for ten minutes, #6381) plus the page tables mapping shared_buffers
    (rounded up)."""
    return base_mib + (shared_buffers_mb + 511) // 512


def postgres_limit_mib(
    mem_total_mib: int,
    cp_size: int,
    share_mib: int,
    api_mib: int,
    worker_mib: int,
    shared_buffers_mb: int,
    connections: int,
) -> int:
    """PURE (#2156, #6381): the Postgres memory limit. ``granted`` is the share
    of the node, raised to hold ``connections`` young backends. It is raised
    further, to hold them at ten minutes old, only up to what the node has
    left beside the platform reserve and its api and worker pods (with more
    than one node, the frontend pod and the api's TLS sidecar as well).
    Never below ``granted``. firstboot's ``_pg_limit_mib`` is the same rule."""
    fixed = shared_buffers_mb + _PG_FIXED_MIB
    young = postgres_backend_mib(shared_buffers_mb, _PG_BACKEND_GRANTED_MIB)
    granted = max(share_mib, fixed + connections * young)
    wanted = fixed + connections * postgres_backend_mib(shared_buffers_mb)
    room = mem_total_mib - _PLATFORM_RESERVE_MIB - api_mib - worker_mib
    if cp_size > 1:
        room -= _FRONTEND_MEM_MIB + _TLS_LISTENER_MEM_MIB
    return max(granted, min(wanted, room))


def _clamp_mib(total_mib: int, fraction: float, lo: int, hi: int) -> int:
    return int(min(max(total_mib * fraction, lo), hi))


def _clamp_cores(cpu_count: int, divisor: int, lo: int, hi: int) -> int:
    return min(max(cpu_count // divisor, lo), hi)


def _millicores(cores: int) -> str:
    """Whole cores in the chart's own notation (``1000m``, ``2000m``)."""
    return f"{cores * 1000}m"


def control_plane_sizing(mem_total_mib: int, cp_size: int = 1) -> dict[str, int]:
    """PURE: the whole-node budget for a node with ``mem_total_mib`` of RAM —
    the ``api``, ``worker`` and ``postgres`` memory limits in MiB, Postgres'
    ``shared_buffers`` in MB (which Postgres reads as MiB) and the Postgres
    memory request in MiB (``postgres_request``, at or above
    ``shared_buffers``), the worker ``concurrency`` and (#2156) the
    connection budget the Postgres limit holds for a control plane of
    ``cp_size`` nodes. The one place the arithmetic lives;
    firstboot mirrors it in bash (at one node, the only size a fresh install
    has) so a fresh install's first render already carries these numbers."""
    budget = max(mem_total_mib - _PLATFORM_RESERVE_MIB, 0)
    api_mib = _clamp_mib(budget, _API_MEM_SHARE, _API_MEM_MIN_MIB, _API_MEM_MAX_MIB)
    postgres_mib = _clamp_mib(
        budget, _POSTGRES_MEM_SHARE, _POSTGRES_MEM_MIN_MIB, _POSTGRES_MEM_MAX_MIB
    )
    # #2240 — the worker's share, but never more than the api and Postgres
    # leave of the budget (and never below its floor).
    worker_mib = max(
        min(
            _clamp_mib(budget, _WORKER_MEM_SHARE, _WORKER_MEM_MIN_MIB, _WORKER_MEM_MAX_MIB),
            budget - api_mib - postgres_mib,
        ),
        _WORKER_MEM_MIN_MIB,
    )
    shared_buffers_mb = int(postgres_mib * _POSTGRES_SHARED_BUFFERS_SHARE)
    concurrency = 2 if mem_total_mib <= _WORKER_SMALL_NODE_MIB else 4
    # #2156 — the limit holds the connections the cluster can open. The share
    # still sets shared_buffers, the request and what the worker is left, so
    # this only ever RAISES the limit, and only where the share was too small
    # for the connections.
    connections = postgres_connection_budget(cp_size, concurrency)
    postgres_mib = postgres_limit_mib(
        mem_total_mib,
        cp_size,
        postgres_mib,
        api_mib,
        worker_mib,
        shared_buffers_mb,
        connections,
    )
    return {
        "api": api_mib,
        "worker": worker_mib,
        "postgres": postgres_mib,
        "shared_buffers": shared_buffers_mb,
        "concurrency": concurrency,
        "postgres_connections": connections,
        # The appliance floor of 200 until the budget passes it (#2156, #2782).
        "max_connections": max(_PG_CHART_MAX_CONNECTIONS, connections),
        # CloudNativePG refuses a Cluster whose memory request is below
        # shared_buffers (Postgres reads MB as MiB, so the two compare one
        # to one); the chart's own 256Mi is the floor.
        "postgres_request": max(_POSTGRES_MEM_REQUEST_MIN_MIB, shared_buffers_mb),
    }


def control_plane_cpu_sizing(cpu_count: int) -> dict[str, int]:
    """PURE: the ``postgres`` and ``api`` CPU limits, in whole cores, for a
    node with ``cpu_count`` CPUs (#2240): half the node for Postgres (1-8),
    a quarter for the api (1-4). An 8-vCPU node gets 4 and 2; a 4-vCPU node
    2 and 1. firstboot mirrors it in bash from ``nproc``."""
    return {
        "postgres": _clamp_cores(
            cpu_count, _POSTGRES_CPU_DIVISOR, _POSTGRES_CPU_MIN, _POSTGRES_CPU_MAX
        ),
        "api": _clamp_cores(cpu_count, _API_CPU_DIVISOR, _API_CPU_MIN, _API_CPU_MAX),
    }


def control_plane_resources(
    mem_total_mib: int | None, cpu_count: int | None = None, cp_size: int = 1
) -> dict[str, Any]:
    """PURE: the ``api`` / ``worker`` / ``postgresql`` resource overrides for
    a node with ``mem_total_mib`` of RAM and ``cpu_count`` CPUs. Each input
    sizes its own keys and an unknown one sizes nothing: ``{}`` when both are
    unknown (the chart's defaults then stand, exactly as before), only the
    memory keys when the CPU count is unknown, only the CPU limits
    (``api`` / ``postgresql`` ``resources.limits.cpu``, #2240) when the RAM is.

    The ``postgresql`` block carries the CloudNativePG instance limits (memory
    and, #2240, CPU), the matching ``shared_buffers`` and the memory request
    CloudNativePG's admission webhook demands at or above ``shared_buffers``
    (with the chart's 256Mi request alone the Cluster is refused as soon as
    the sizing moves off 256MB); the chart renders them straight into the
    Cluster CR (``templates/cnpg-cluster.yaml``), and a change to any of them
    on a formed cluster is a CNPG rolling restart — replicas first, then a
    switchover of the primary. On a fresh install firstboot renders the same
    numbers into the HelmChart, so the Cluster is created with them and
    nothing rolls; an appliance that upgrades into this sizing (#2240's CPU
    limits and worker memory included) takes that one rolling restart on its
    first heartbeat, and the #1005 guard keeps every later heartbeat quiet."""
    out: dict[str, Any] = {}
    if mem_total_mib and mem_total_mib > 0:
        sized = control_plane_sizing(mem_total_mib, cp_size)
        out = {
            "api": {"resources": {"limits": {"memory": f"{sized['api']}Mi"}}},
            "worker": {
                "concurrency": sized["concurrency"],
                "resources": {"limits": {"memory": f"{sized['worker']}Mi"}},
            },
            "postgresql": {
                "resources": {
                    "requests": {"memory": f"{sized['postgres_request']}Mi"},
                    "limits": {"memory": f"{sized['postgres']}Mi"},
                },
                "cnpg": {
                    "parameters": {
                        "shared_buffers": f"{sized['shared_buffers']}MB",
                        "max_connections": str(sized["max_connections"]),
                    }
                },
            },
        }
    if cpu_count and cpu_count > 0:
        cores = control_plane_cpu_sizing(cpu_count)
        out = _deep_merge(
            out,
            {
                "api": {"resources": {"limits": {"cpu": _millicores(cores["api"])}}},
                "postgresql": {
                    "resources": {"limits": {"cpu": _millicores(cores["postgres"])}}
                },
            },
        )
    return out


#: #5582 — how far past the current size ``_postgres_across_shrink`` looks for
#: the control plane the live Postgres limit was sized for.
_SHRINK_LOOKBACK_NODES = 32


def _postgres_across_shrink(
    sized: dict[str, Any], mem_total_mib: int | None, cp_size: int, current_doc: dict
) -> dict[str, Any]:
    """PURE (#5582): ``sized``, the ``postgresql`` block of
    ``control_plane_resources``, with the memory limit and ``max_connections``
    that are live in ``current_doc`` kept when they are exactly what this
    release sizes for a LARGER control plane on the same RAM.

    The limit holds the connections ``cp_size`` nodes can open (#2156), so it
    fell with the node count, and CloudNativePG restarts an instance to change
    its limit. After a demote to one node there is one instance left to
    restart: the database went away for the length of the restart, the api with
    it, and nothing had been gained, because a limit is a ceiling and not a
    reservation. The larger limit also holds every connection the smaller
    control plane can open, and a later promote back finds it in place.

    The two are kept as the pair one size gives, so whatever else is live (a
    RAM change, #1585; a release that sizes differently; a hand edit of a key
    the supervisor owns) is replaced by ``sized`` as before. ``shared_buffers``
    and the memory request do not depend on the node count."""

    def live(*keys: str) -> Any:
        node: Any = current_doc
        for key in keys:
            node = node.get(key) if isinstance(node, dict) else None
        return node

    if not mem_total_mib or mem_total_mib <= 0:
        return sized
    limit = live("postgresql", "resources", "limits", "memory")
    connections = live("postgresql", "cnpg", "parameters", "max_connections")
    for size in range(cp_size + 1, cp_size + 1 + _SHRINK_LOOKBACK_NODES):
        larger = control_plane_sizing(mem_total_mib, size)
        if (limit, connections) == (f"{larger['postgres']}Mi", str(larger["max_connections"])):
            return _deep_merge(
                sized,
                {
                    "resources": {"limits": {"memory": limit}},
                    "cnpg": {"parameters": {"max_connections": connections}},
                },
            )
    return sized


def node_memory_mib() -> int | None:
    """MemTotal from /proc/meminfo in MiB; ``None`` when unreadable."""
    try:
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


def node_cpu_count() -> int | None:
    """The CPUs this node schedules on (#2240), the count ``nproc`` prints:
    the process's CPU affinity, else ``os.cpu_count()``; ``None`` when
    unknown. In the supervisor's pod this is the node's vCPU count (a
    container's CPU limit is a CFS quota, not an affinity mask)."""
    # getattr: sched_getaffinity is Linux-only (and so absent to a type check
    # on a developer mac).
    affinity = getattr(os, "sched_getaffinity", None)
    try:
        count = len(affinity(0)) if affinity is not None else 0
    except OSError:
        count = 0
    if count <= 0:
        count = os.cpu_count() or 0
    return count if count > 0 else None


# #1585 — the size the control plane is budgeted from. A virtio balloon
# changes the guest's MemTotal while it runs (Proxmox inflates it by itself
# once the host passes 80 % RAM), and the sizing is linear at MiB
# resolution, so every balloon step re-rendered spatium-control: a new api
# rollout and migrate Job, and on a bigger seed a CNPG rolling restart, per
# step (about 110 helm revisions in five hours on one install). A balloon
# only ever takes memory away from what the guest booted with, so the
# largest MemTotal seen since this boot is the RAM the node really has. It is
# kept per boot_id in the supervisor's state dir, so a supervisor restart
# while ballooned does not size down either. A real RAM change needs a reboot
# (or a hot-plug, which raises MemTotal and so is taken at once).
_SIZING_MEMORY_FILE = "sizing-memory.json"
_BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")


def sizing_memory_mib(state_dir: Path | None = None) -> int | None:
    """The MemTotal (MiB) to size the control plane from: the largest
    ``node_memory_mib()`` seen since this boot (#1585); ``None`` when
    MemTotal is unreadable. Never raises."""
    current = node_memory_mib()
    if current is None:
        return None
    try:
        boot_id = _BOOT_ID_PATH.read_text(encoding="utf-8").strip()
    except OSError:
        boot_id = ""
    if state_dir is None or not boot_id:
        return current
    path = Path(state_dir) / _SIZING_MEMORY_FILE
    try:
        seen = json.loads(path.read_text(encoding="utf-8"))
        if seen.get("boot_id") == boot_id and int(seen.get("mem_mib", 0)) >= current:
            return int(seen["mem_mib"])
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    try:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"boot_id": boot_id, "mem_mib": current}), encoding="utf-8")
        os.replace(tmp, path)
    except OSError as exc:
        log.warning("supervisor.sizing_memory_unpersisted", error=str(exc))
    return current


# #2223 — the dns-bind9 memory limit, sized from node RAM. named holds every
# zone and RPZ in memory, so a fixed limit that fits a lab is OOM-killed at
# scale: ddi-pg's lab hit the old fixed 2Gi at about 2M records. A quarter of
# the node, floor 2Gi (the old fixed value, so no node gets less than it did),
# cap 8Gi (the rest of the node is the control plane's and the kernel's). The
# request keeps the chart's old ratio, an eighth of the limit (256Mi at 2Gi).
# Rounded to whole GiB so the value moves only when the node really changes
# size: a MiB-resolution limit would change with every few MiB of MemTotal,
# and every change is a rollout of named on every DNS node.
_DNS_BIND9_MEM_SHARE = 0.25
_DNS_BIND9_MEM_MIN_GIB = 2
_DNS_BIND9_MEM_MAX_GIB = 8
_DNS_BIND9_REQUEST_DIVISOR = 8


def dns_bind9_memory(mem_total_mib: int | None) -> dict[str, str]:
    """PURE: the ``dnsBind9.memory`` values (``limit`` / ``request``) for a
    node with ``mem_total_mib`` of RAM; ``{}`` when the size is unknown, so
    the chart's own default (2Gi / 256Mi) stands.

    The chart applies these only where ``dnsBind9.resources`` does not set
    the memory limit or request itself, so an operator's explicit override
    always wins (``templates/dns-bind9.yaml``)."""
    if not mem_total_mib or mem_total_mib <= 0:
        return {}
    quarter_gib = int(mem_total_mib * _DNS_BIND9_MEM_SHARE / 1024 + 0.5)
    limit_gib = min(max(quarter_gib, _DNS_BIND9_MEM_MIN_GIB), _DNS_BIND9_MEM_MAX_GIB)
    return {
        "limit": f"{limit_gib}Gi",
        "request": f"{limit_gib * 1024 // _DNS_BIND9_REQUEST_DIVISOR}Mi",
    }


_QUANTITY_UNITS = {
    "": 1, "k": 10**3, "M": 10**6, "G": 10**9, "T": 10**12,
    "Ki": 1 << 10, "Mi": 1 << 20, "Gi": 1 << 30, "Ti": 1 << 40,
}  # fmt: skip


def quantity_mib(value: Any) -> int | None:
    """PURE: a Kubernetes memory quantity (``"16374512Ki"``) in MiB; ``None``
    when it does not parse."""
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([A-Za-z]*)", str(value or "").strip())
    if not m or m.group(2) not in _QUANTITY_UNITS:
        return None
    return int(float(m.group(1)) * _QUANTITY_UNITS[m.group(2)]) >> 20


_DNS_BIND9_ROLE_LABEL = "spatium.io/role-dns-bind9"


def dns_sizing_memory_of(nodes_doc: Any) -> int | None:
    """PURE — #2223: the RAM (MiB) to size dns-bind9 from, out of a
    ``/api/v1/nodes`` list: the SMALLEST ``status.capacity.memory`` among the
    nodes labelled for dns-bind9, or among every node when none is yet.

    One value for the cluster, not this node's own: the role chart is ONE
    HelmChart every member applies whole, and a value two nodes render
    differently restarts named on every DNS node each time the other applies
    (#1137). The DaemonSet also takes one limit for all its pods, so the
    smallest node it runs on decides — a limit sized for a bigger node would
    let named take a small one down. The kubelet reads the capacity once at
    start, so a virtio balloon does not move it (#1585). ``None`` when no node
    reports a capacity."""
    items = nodes_doc.get("items") if isinstance(nodes_doc, dict) else None
    labelled: list[int] = []
    every: list[int] = []
    for node in items or []:
        node = node or {}
        mib = quantity_mib(((node.get("status") or {}).get("capacity") or {}).get("memory"))
        if mib is None or mib <= 0:
            continue
        every.append(mib)
        labels = (node.get("metadata") or {}).get("labels") or {}
        if labels.get(_DNS_BIND9_ROLE_LABEL) == "true":
            labelled.append(mib)
    pool = labelled or every
    return min(pool) if pool else None


def dns_sizing_memory_mib(timeout: float = 5.0) -> tuple[int | None, str | None]:
    """``(mib, error)``: :func:`dns_sizing_memory_of` over ``GET /api/v1/nodes``.

    ``None`` with an error means unknown, never "unsized": the role apply then
    writes nothing rather than dropping the sizing, which would put every DNS
    node back on the chart's 2Gi default and restart named cluster-wide."""
    try:
        status, body = _request("GET", "/api/v1/nodes", timeout=timeout)
    except (RuntimeError, OSError) as exc:
        return None, str(exc)
    if status != 200:
        return None, f"kubeapi status {status}: {body[:200]!r}"
    try:
        doc = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return None, "unparseable node list"
    mib = dns_sizing_memory_of(doc)
    if mib is None:
        return None, "no node reports a memory capacity"
    return mib, None


# #2826: the failure policy every HelmChartConfig is created with, and (#6605)
# the role HelmChart's own.
#
# helm-controller hands klipper-helm the HelmChartConfig's failurePolicy in
# place of the HelmChart's whenever the Config carries one, and the
# HelmChartConfig CRD defaults an omitted failurePolicy to 'reinstall' (k3s
# v1.36.5+k3s1 embeds helm-controller v0.17.9). A Config created with
# valuesContent alone therefore runs the release under 'reinstall', whatever
# firstboot's _render_control_helmchart asks for ('retry', #1299), and under
# 'reinstall' klipper-helm uninstalls a release it finds failed and installs it
# again. firstboot's pin_control_failure_policy sets 'retry' on every boot, but
# on a fresh appliance its first-boot read of the Config can fail ("failurePolicy
# not pinned this boot"). The first promote then CREATED the Config, and until
# the seed's next boot the formation's helm upgrades ran under 'reinstall': two
# override writes 44 s apart left the release failed and it was uninstalled and
# installed again, the seed's web ports refused for 34 s.
#
# #6605: the releases of the DNS and DHCP servers and of MetalLB ran under
# 'reinstall' on both objects, so one refused helm run stopped every DNS and
# DHCP server of the cluster at once; where the install was refused as well (a
# memory request above the limit in the operator's own values), they stayed
# away until the value was corrected. Under 'retry' they run on as they are.
#
# Only the create carries it. An existing Config's policy is the pin's to set
# (firstboot's pin_failure_policy), and every later write stays a merge-patch of
# valuesContent (#2024).
_FAILURE_POLICY = "retry"


def postgres_synchronous_values(cfg: Any, instances: int) -> dict[str, Any]:
    """PURE (#1261): the chart's ``postgresql.cnpg.synchronous`` block for the
    operator's setting ``cfg`` (the heartbeat's ``desired_postgres_synchronous``,
    ``{enabled, method, number, data_durability}``) on a cluster of
    ``instances``. Anything not a dict, or with ``enabled`` false, renders the
    chart's own defaults (asynchronous), so a control plane that never sets it
    changes nothing.

    The chart refuses to render ``number >= instances`` or a single instance,
    and the instance count moves with the control-plane size (a demote, a
    dead-node replace). A failed render here would roll the release back, so the
    saved setting is CLAMPED to the live count instead: ``number`` is held to
    ``instances - 1``, and below two instances the block renders off. It
    returns to the saved value by itself when the cluster grows back.

    ``instances`` is the size the cluster is moving to — the smaller of the
    control-plane size and the Cluster's current count — never the count a
    refused shrink left behind: CloudNativePG's webhook refuses
    ``instances`` <= ``number``, so keying on the stale count kept the block
    on forever and, with ``required``, every commit waited on a standby that
    was gone."""
    cfg = cfg if isinstance(cfg, dict) else {}
    method = cfg.get("method") if cfg.get("method") in ("any", "first") else "any"
    durability = (
        cfg.get("data_durability")
        if cfg.get("data_durability") in ("required", "preferred")
        else "required"
    )
    try:
        number = max(1, int(cfg.get("number") or 1))
    except (TypeError, ValueError):
        number = 1
    enabled = bool(cfg.get("enabled")) and instances >= 2
    if enabled:
        number = min(number, instances - 1)
    return {
        "enabled": enabled,
        "method": method,
        "number": number,
        "dataDurability": durability,
    }


def _synchronous_override(
    cfg: Any, instances: int, current_doc: dict, ready: int | None, streaming: int | None
) -> dict[str, Any]:
    """The ``cnpg.synchronous`` key for the owned overrides (#1261). Off is
    rendered as ``{"enabled": False}`` only to switch off a block this
    supervisor wrote earlier; otherwise it is left out, so an install that
    never opted in keeps the exact values firstboot rendered (#1005).

    #7107 — with ``required`` every commit waits for ``number`` copies beside
    the primary, so it asks for no more of them than there are. A new instance
    is asked for minutes before its copy exists, and the block used to be
    written with it: until that copy streamed nobody could sign in. A copy is
    there when it is Ready (``ready`` counts the primary too; None is not known,
    so none) and streams, by the control plane's count (``streaming``; None from
    one that does not say, and Ready decides). Ready alone comes late: a copy
    that stopped counts for another 20 seconds, and one that runs without
    replicating for good. What is in force already stays, or a copy that is away
    for a moment would take the guarantee off. The rest follows on the first
    heartbeat that finds the copies there."""
    vals = postgres_synchronous_values(cfg, instances)
    current = ((current_doc.get("postgresql") or {}).get("cnpg") or {}).get("synchronous") or {}
    if vals["enabled"]:
        if vals["dataDurability"] == "required":
            in_force = (
                int(current.get("number") or 1)
                if current.get("enabled") and current.get("dataDurability") == "required"
                else 0
            )
            there = (ready or 0) - 1
            if streaming is not None:
                there = min(there, streaming)
            vals["number"] = min(vals["number"], max(in_force, there))
        return {"synchronous": vals} if vals["number"] > 0 else {}
    return {"synchronous": {"enabled": False}} if current.get("enabled") else {}


#: #6129 — written beside ``frontend.trustedProxyCidrs`` whenever this
#: supervisor wrote it, so an empty setting clears only its own value and never
#: one an operator put into the HelmChartConfig by hand. The chart ignores it.
_TRUSTED_PROXY_MARKER = "trustedProxyCidrsManaged"


def _trusted_proxy_override(cidrs: list[str] | None, current_doc: dict) -> dict[str, Any]:
    """PURE (#6129): the ``frontend`` keys for the trusted reverse proxy.

    ``None`` — the control plane did not say (one that predates the field):
    nothing is owned, so the value in the release stays. A non-empty list is
    written as the comma-separated string the chart puts into
    ``FRONTEND_TRUSTED_PROXY_CIDRS``. An empty list writes ``""`` only over a
    value this supervisor wrote (a merge cannot remove a key); otherwise
    nothing, so an install that never used the setting keeps the values
    firstboot rendered and records no extra helm revision (#1005).

    Every entry is parsed again here: one that nginx refused would stop the
    frontend from starting. A list with no usable entry at all changes
    nothing."""
    if cidrs is None:
        return {}
    good: list[str] = []
    for raw in cidrs:
        entry = str(raw).strip()
        try:
            # strict: host bits are not masked off, which would widen the
            # entry. A zone id parses here and nginx refuses it.
            if "%" in entry:
                raise ValueError(entry)
            good.append(str(ipaddress.ip_network(entry)))
        except ValueError:
            log.warning("supervisor.trusted_proxy.entry_skipped", entry=str(raw)[:64])
    if good:
        return {"trustedProxyCidrs": ",".join(good), _TRUSTED_PROXY_MARKER: True}
    if cidrs:
        return {}
    frontend = current_doc.get("frontend")
    if isinstance(frontend, dict) and frontend.get(_TRUSTED_PROXY_MARKER):
        return {"trustedProxyCidrs": "", _TRUSTED_PROXY_MARKER: False}
    return {}


_FRONTEND_DEPLOYMENT = "spatium-control-spatiumddi-frontend"
_TRUSTED_PROXY_ENV = "FRONTEND_TRUSTED_PROXY_CIDRS"


def _trusted_proxy_reapply(current_doc: dict) -> dict[str, Any]:
    """PURE (#6129): a changed value, so that helm runs after the variable was
    removed even when the list itself did not change; otherwise the frontend
    would trust nothing until the next upgrade. The chart ignores it."""
    frontend = current_doc.get("frontend")
    last = frontend.get("trustedProxyCidrsReapplied") if isinstance(frontend, dict) else 0
    return {"trustedProxyCidrsReapplied": (last if isinstance(last, int) else 0) + 1}


def release_trusted_proxy_env(value: str) -> tuple[bool, str | None]:
    """#6129 — take back a hand-set ``FRONTEND_TRUSTED_PROXY_CIDRS``.

    Someone who ran ``kubectl set env`` on the frontend (the only way before
    this setting) owns that field, and helm applies server-side without
    forcing: every upgrade of the release then fails with a conflict, the
    setting never arrives, and nothing else in the release moves either.
    Remove the variable, so the next helm run can set it, only when a manager
    other than helm owns it and it differs from ``value``. Returns
    ``(removed, error)``."""
    path = f"/apis/apps/v1/namespaces/spatium/deployments/{_FRONTEND_DEPLOYMENT}"
    try:
        status, body = _request("GET", path)
        if status != 200:
            return False, f"GET status {status}"
        deployment = json.loads(body)
        containers = deployment["spec"]["template"]["spec"]["containers"]
        env = next(c.get("env") or [] for c in containers if c.get("name") == "frontend")
        live = next((e.get("value") for e in env if e.get("name") == _TRUSTED_PROXY_ENV), None)
        if live is None or live == value:
            return False, None
        for entry in deployment["metadata"].get("managedFields") or []:
            if entry.get("manager") == "helm":
                continue
            node: Any = entry.get("fieldsV1") or {}
            for key in (
                "f:spec",
                "f:template",
                "f:spec",
                "f:containers",
                'k:{"name":"frontend"}',
                "f:env",
            ):
                node = node.get(key) or {}
            if f'k:{{"name":"{_TRUSTED_PROXY_ENV}"}}' in node:
                break
        else:
            return False, None
        patch = {
            "spec": {
                "template": {
                    "spec": {
                        "containers": [
                            {
                                "name": "frontend",
                                "env": [{"name": _TRUSTED_PROXY_ENV, "$patch": "delete"}],
                            }
                        ]
                    }
                }
            }
        }
        status, body = _request(
            "PATCH",
            path,
            body=json.dumps(patch).encode("utf-8"),
            content_type="application/strategic-merge-patch+json",
        )
    except (RuntimeError, ValueError, KeyError, TypeError, AttributeError, StopIteration) as exc:
        return False, str(exc)
    if status != 200:
        return False, f"PATCH status {status}: {body[:200]!r}"
    log.info("supervisor.trusted_proxy.hand_set_env_removed", was=str(live)[:200])
    return True, None


def apply_control_plane_overrides(
    cp_size: int,
    control_plane_vip: str,
    web_ui_allowed_cidrs: list[str] | None = None,
    *,
    mem_total_mib: int | None = None,
    cpu_count: int | None = None,
    cnpg_instances: int | None = None,
    cnpg_ready: int | None = None,
    cnpg_streaming: int | None = None,
    postgres_synchronous: dict[str, Any] | None = None,
    cp_target: int | None = None,
    trusted_proxy_cidrs: list[str] | None = None,
) -> tuple[bool, str | None]:
    """Durably set the spatium-control overrides: api / frontend / worker
    replicas + CNPG instances + redis sentinel replicas = ``cp_size``,
    plus the frontend control-plane VIP, plus the api / worker / Postgres
    memory limits, Postgres' shared_buffers and the worker concurrency,
    sized from ``mem_total_mib``, and the api / Postgres CPU limits, sized
    from ``cpu_count`` (#2240; see ``control_plane_resources``), plus the api
    Service's ``trafficDistribution`` (#1805, see ``_NODE_LOCAL_API``),
    plus (#2156) the api's database pool per pod, with the Postgres limit
    held to the connections ``cp_size`` nodes can open.
    Written to the spatium-control HelmChartConfig so it survives a k3s
    restart (#272).

    #2240 — a sizing change on a formed cluster (an appliance upgrading into
    the CPU limits or the larger worker cap) is one CloudNativePG rolling
    restart and one api / worker rollout, on the first heartbeat that writes
    it; the #1005 guard in ``_merge_owned_overrides`` keeps every later
    heartbeat quiet.

    #2156 — the Postgres limit grows with ``cp_size``, so a promote that
    raises it is also one CloudNativePG rolling restart (replicas first,
    then, with two or more instances, a switchover to an updated replica, so
    the primary moves to another node: the chart sets
    ``primaryUpdateMethod: switchover``, #2831; a single instance is still
    restarted in place), and a promote past four nodes is one api rollout
    for the smaller pool. #5582 — a demote keeps the limit it finds (see
    ``_postgres_across_shrink``): lowering it bought nothing and restarted
    the one instance a demote to one node leaves.

    #1313 — CNPG instances are ``cnpg_instances`` when given: the count
    ``patch_cnpg_instances`` left on the Cluster this tick
    (``CnpgScale.spec_after``), which differs from ``cp_size`` while a
    scale-down is deferred (#1059's hold during a dead-node replace). Helm
    re-applies the Cluster on every upgrade and may not force the field the
    supervisor's patch wrote, so rendering ``cp_size`` there failed the
    upgrade, and the helm-controller's recovery uninstalled the release.

    #1261 — ``cp_target`` is the size an accepted demote is taking the
    control plane to, while its leavers are still counted in ``cp_size``; the
    synchronous block is rendered for it, matching what
    ``lower_cnpg_synchronous`` already wrote to the Cluster.

    #1261 — ``postgres_synchronous`` (the operator's opt-in, see
    ``postgres_synchronous_values``) renders ``postgresql.cnpg.synchronous``,
    clamped to the CNPG instance count; ``None`` (an older control plane that
    does not send it) renders the chart defaults, i.e. asynchronous. #7107 —
    ``cnpg_ready`` is the Cluster's count of Ready instances (``CnpgScale.ready``)
    and ``cnpg_streaming`` the control plane's count of the copies that stream;
    both hold ``required`` back until its copies are there.

    #6129 — ``trusted_proxy_cidrs`` is the reverse proxy the frontend nginx
    trusts (see ``_trusted_proxy_override``). A change to it changes the
    frontend's env, so the Deployment rolls; an unchanged one writes nothing.

    #285 Phase 6 — ``web_ui_allowed_cidrs`` (empty = open) also lands on the
    frontend as ``loadBalancerSourceRanges``, so the MetalLB VIP path is
    source-scoped by the same setting that scopes the per-node hostPort door
    via nftables. Belt (VIP) + braces (hostPort) from one operator control.

    #787 — the slot-image mirror is enabled from the same number, because
    it is a function of exactly one thing: whether more than one api replica
    can serve an upgrade-image download. It latches on rather than tracking
    the size in both directions; see ``_slot_image_mirror_enabled``."""
    if cp_size < 1:
        return False, "cp_size < 1"
    vip = (control_plane_vip or "").strip()
    # Empty list = open (the field is omitted by the chart template). These
    # arrive as plain strings the control plane has already validated; going
    # through the YAML dumper below is what keeps a malformed entry from
    # breaking the document, so no hand-quoting is needed here.
    cidrs = [c.strip() for c in (web_ui_allowed_cidrs or []) if c and c.strip()]
    # #590 — pin api/frontend/worker to one replica per control-plane node,
    # and evict them from a dead node in seconds rather than the k8s default
    # 300 s. ``replicas`` here IS the node count, so hard
    # (requiredDuringScheduling) anti-affinity is exactly right, and the
    # chart no-ops it below 2 replicas, except the frontend's on the host
    # network, which it renders at one replica too (#2450). The first promote
    # then changes the frontend's replicas and nothing in its pod template, so
    # the seed's frontend pod is scaled beside, never rolled off ports 80 and
    # 443 (test_frontend_promotion_overrides.py pins this side of it).
    #
    # Written on every promote/demote rather than relying on the
    # firstboot-rendered HelmChart values, because firstboot only runs on a
    # FRESH install — an appliance that A/B-upgrades into this fix would
    # otherwise keep the old un-spread values forever. Without it a promote
    # could stack every api pod on the seed (they schedule while the new
    # members may not yet be labelled), so losing the seed left no ready api
    # anywhere and every node answered 502.
    #
    # The tolerations are NOT a chart default: pinning both taint keys
    # suppresses the DefaultTolerationSeconds admission plugin, which a
    # BYO-Kubernetes install still wants. They belong to the appliance,
    # where the control-plane node count is fixed.
    scaled = {
        "replicas": cp_size,
        "podAntiAffinity": "hard",
        "tolerations": _CONTROL_PLANE_FAST_EVICT,
    }
    sized = control_plane_resources(mem_total_mib, cpu_count, cp_size)
    # #6129 — on every beat with a list set, not only when it is written: a
    # release already failing on a hand-set variable has its values in place.
    env_removed = False
    wanted = _trusted_proxy_override(trusted_proxy_cidrs, {}).get("trustedProxyCidrs")
    if wanted:
        env_removed, env_err = release_trusted_proxy_env(wanted)
        if env_err:
            log.warning("supervisor.trusted_proxy.env_check_failed", error=env_err)

    def owned(current_doc: dict) -> dict[str, Any]:
        # The slot-image mirror latch (#787) reads the live document, so
        # the owned keys are computed from the same read the merge uses.
        return {
            "api": dict(scaled)
            | sized.get("api", {})
            # #2156 — the pool per api pod shrinks as pods are added, so the
            # connections Postgres' limit is sized for are all it can be sent.
            | {"databasePool": api_db_pool(cp_size)}
            | {"service": {"trafficDistribution": _NODE_LOCAL_API, "nodeLocal": True}}
            # #4430 — the TLS sidecar the supervisors' heartbeats use; written
            # with ``service`` and rendered by firstboot too (#1005).
            | {"tlsListener": {"enabled": True}},
            "frontend": dict(scaled)
            | {
                "controlPlaneVIP": vip,
                "loadBalancerSourceRanges": cidrs,
            }
            | _trusted_proxy_override(trusted_proxy_cidrs, current_doc)
            | (_trusted_proxy_reapply(current_doc) if env_removed else {}),
            "worker": dict(scaled) | sized.get("worker", {}),
            "slotImageMirror": {
                "enabled": _slot_image_mirror_enabled(cp_size, current_doc)
            },
            # #1115 — the CNPG instance memory limit and shared_buffers ride along
            # with the instance count (both live under ``postgresql``; the merge
            # keeps ``cnpg.instances`` beside ``cnpg.parameters``). #1313 — the
            # count is the Cluster's own, as the supervisor's patch left it.
            # #3021 — and the instance pods reach the API server on their own
            # node (every control-plane node is a k3s server): through the
            # kubernetes Service, the loss of the node whose API server held
            # the primary's connection restarted the primary.
            "postgresql": _deep_merge(
                {
                    "cnpg": {
                        "instances": cnpg_instances if cnpg_instances else cp_size,
                        "nodeLocalApiServer": {"enabled": True},
                    }
                    | _synchronous_override(
                        postgres_synchronous,
                        # The size the cluster is MOVING TO, not the count a
                        # refused shrink left behind (#1261): the smaller of
                        # the two, so the block is lowered or off in the
                        # values whichever of patch and render runs first.
                        min(
                            cp_size,
                            cnpg_instances or cp_size,
                            cp_target or cp_size,
                        ),
                        current_doc,
                        cnpg_ready,
                        cnpg_streaming,
                    )
                },
                # #5582 — a render for fewer nodes does not lower the limit.
                _postgres_across_shrink(
                    sized.get("postgresql", {}), mem_total_mib, cp_size, current_doc
                ),
            ),
            # ``kind`` is stated, not assumed: ``sentinel.replicas`` is only
            # read by the chart under ``kind: sentinel``, and firstboot is the
            # only place that ever set it. An appliance whose HelmChart values
            # came from an older firstboot (or an operator's own override)
            # would scale a key the chart ignores and keep a standalone redis
            # on a three-node control plane.
            "redis": {"kind": "sentinel", "sentinel": {"replicas": cp_size}},
        }

    # MERGE onto what is already there rather than replacing the document.
    #
    # This used to be a hand-concatenated string assigned wholesale to
    # ``spec.valuesContent``, which silently deleted every key the
    # supervisor does not own. One of those keys is load-bearing:
    # ``chart_bump._patch_image_tag`` stamps ``image.tag`` onto this very
    # CR to roll the control plane to a new version, and it re-dumps the
    # document with ``yaml.safe_dump(sort_keys=True)``. That output could
    # never equal the supervisor's hand-rolled rendering, so the next
    # heartbeat — at most 30 s later, i.e. mid-upgrade — always saw a
    # difference, PATCHed its own string back, and took ``image.tag`` with
    # it. helm-controller then re-applied the chart at its default tag.
    #
    # Merging fixes the deletion; dumping through the SAME normalisation
    # chart_bump uses fixes the churn, because two agents writing the same
    # logical document now produce byte-identical strings.
    #
    # #1005 — and the write is skipped when it would not change the
    # EFFECTIVE values ``deep_merge(chart, config)``; the full rationale
    # (including why that guard is not create-only) lives in
    # ``_merge_owned_overrides``, now the one write path for every
    # supervisor-owned HelmChartConfig (#2024).
    #
    # #2826: a Config this write CREATES runs the release under 'retry', not
    # the CRD's 'reinstall' (``_FAILURE_POLICY``).
    return _merge_owned_overrides("spatium-control", owned)


def apply_metallb_overrides(
    *,
    metallb_enabled: bool,
    pool_addresses: list[str],
    bgp_enabled: bool = False,
    bgp_peers: list[dict] | None = None,
    bgp_advertisements: list[dict] | None = None,
    hold_frrk8s_external: bool = False,
) -> tuple[bool, str | None]:
    """Durably set the MetalLB overrides (L2 pool + BGP mode) on the
    spatium-metallb HelmChartConfig (#272 / #566).

    MetalLB moved out of the spatium-bootstrap chart into its own
    spatium-metallb chart (deployed in the metallb-system namespace), so
    the override targets that chart's HelmChartConfig now. The value
    paths are unchanged (``metallb.enabled`` + ``metallb.ipPool
    .addresses``) — the wrapper chart reads the same keys.

    ``bgp_peers`` / ``bgp_advertisements`` are plain dicts in the
    snake_case shape the PlatformSettings JSONB columns store
    (``my_asn`` / ``peer_asn`` / ``peer_address`` / ``peer_port`` /
    ``hold_time`` and ``ip_address_pools`` / ``communities`` /
    ``aggregation_length``) — translated here to the chart's camelCase
    BGPPeer/BGPAdvertisement CR field names (myASN/peerASN/peerAddress/
    peerPort/holdTime, ipAddressPools/communities/aggregationLength).
    ``frrk8s.external`` is driven by the SAME ``bgp_enabled`` flag as
    ``bgp.enabled`` — it points the speaker at the chart's own ``frr-k8s``
    dependency (and is that dependency's ``condition``, #2245), and BGP
    peers/advertisements are inert without it. ``frrk8s.enabled`` (the
    frr-k8s 0.0.21 vendored inside metallb) is written ``false`` in every
    state: it cannot run the pinned frr-k8s and the chart refuses it.
    ``speaker.frr.enabled`` is NEVER written here — it stays the chart's
    baked ``false`` (mutually exclusive with frrk8s.external; the metallb
    chart's own template hard-``fail``s if both are true).

    ``hold_frrk8s_external`` (#5702): a switch to a release older than the
    ``external`` key was accepted and the node has not rebooted yet. That
    release's supervisor only writes ``frrk8s.enabled`` and cannot delete a
    key, and its MetalLB chart refuses ``external: true`` in every
    combination, so ``external`` is written ``false`` whatever ``bgp_enabled``
    says. The VIP stops being announced from here until the reboot (the older
    release's own supervisor turns BGP back on); the alternative is a
    MetalLB that never installs on the old slot.

    Every key is written explicitly in both states (``enabled: false``,
    empty lists) because the write MERGES into the live document (#2024)
    and a merge cannot express removal by omission. Keys the supervisor
    does not own — an operator's own MetalLB tuning — survive."""
    pool = [a.strip() for a in pool_addresses if a and a.strip()]

    def _peer(p: dict) -> dict:
        out: dict = {
            "myASN": p["my_asn"],
            "peerASN": p["peer_asn"],
            "peerAddress": p["peer_address"],
        }
        if p.get("peer_port"):
            out["peerPort"] = p["peer_port"]
        if p.get("hold_time"):
            out["holdTime"] = p["hold_time"]
        return out

    def _adv(a: dict) -> dict:
        out: dict = {
            "ipAddressPools": a.get("ip_address_pools") or ["spatium-control-plane"]
        }
        if a.get("communities"):
            out["communities"] = a["communities"]
        if a.get("aggregation_length"):
            out["aggregationLength"] = a["aggregation_length"]
        return out

    owned = {
        "metallb": {
            "enabled": bool(metallb_enabled),
            "ipPool": {"addresses": pool},
            "frrk8s": {
                "enabled": False,
                "external": bool(bgp_enabled) and not hold_frrk8s_external,
            },
            "bgp": {
                "enabled": bool(bgp_enabled),
                "peers": [_peer(p) for p in (bgp_peers or [])],
                "advertisements": [_adv(a) for a in (bgp_advertisements or [])],
            },
        }
    }
    return _merge_owned_overrides("spatium-metallb", owned)


def apply_dataplane_vip_overrides(
    *, dns_vip: str, dhcp_relay_vip: str
) -> tuple[bool, str | None]:
    """Durably set the data-plane resolver VIPs (#272 Phase 10) on the
    spatiumddi-appliance HelmChartConfig.

    ``dns_vip`` (non-empty) flips the bind9 / powerdns DaemonSets OFF
    hostNetwork and behind a single L2 LoadBalancer Service at the VIP
    (``dns.useMetalLBVIP`` + ``dns.vip``); empty keeps hostNetwork :53.
    ``dhcp_relay_vip`` adds the relay→server LoadBalancer Service on :67
    (``dhcpKea.relayVIP``) without touching Kea's hostNetwork broadcast
    path; empty renders no relay Service.

    Written to the HelmChartConfig (not the HelmChart CR) so it survives
    a k3s restart's manifest re-apply, exactly like the cp-size + VIP
    overrides. helm-controller merges it on top of the role-assignment
    values the supervisor PATCHes onto the same-named HelmChart, so it
    does not touch the per-role ``enabled`` flags.

    #2024 — this Config is ALSO where APPLIANCE.md sends an operator to
    raise ``dnsBind9.resources``, so the supervisor owns its three keys
    and nothing else: they are merged into the live document and every
    other key survives the heartbeat. The VIP keys are written explicitly
    when off (``useMetalLBVIP: false``, ``vip: ""``, ``relayVIP: ""``)
    because a merge cannot remove a key by leaving it out. Writes only
    when the merge changes something."""
    dns_vip = (dns_vip or "").strip()
    relay_vip = (dhcp_relay_vip or "").strip()
    owned = {
        "dns": {"useMetalLBVIP": bool(dns_vip), "vip": dns_vip},
        "dhcpKea": {"relayVIP": relay_vip},
    }
    return _merge_owned_overrides("spatiumddi-appliance", owned)


#: #6514: the annotation :func:`publish_cluster_peers` writes. Must stay
#: byte-identical to PEERS_ANNOTATION in the appliance's spatium-etcd-evict.
CLUSTER_PEERS_ANNOTATION = "spatium.io/cluster-peers"


def patch_node_labels(
    node_name: str,
    set_labels: dict[str, str | None],
) -> tuple[bool, str | None]:
    """Add or remove labels on a node via a JSON-merge-patch.

    ``set_labels`` keys map to label names; values map to label
    values (string) or ``None`` to remove the label. Single round
    trip — kubeapi applies the diff atomically.

    Idempotent: setting a label to its current value or removing a
    label that doesn't exist is a no-op server-side.

    Phase 10 (#183) entry point for the supervisor's role-apply
    path. The chart templates' per-role nodeSelector
    (``spatium.io/role-dns-bind9: "true"`` etc.) gates pod
    scheduling on the matching label being on the node. The
    supervisor calls this when a role joins/leaves the desired
    set.
    """
    if not set_labels:
        return True, None
    return _patch_node_metadata(node_name, "labels", set_labels)


def publish_cluster_peers(node_name: str, cidrs: list[str]) -> tuple[bool, str | None]:
    """#6514: write on this node's Node object which control-plane members the
    control plane wants beside it (its ``cluster_peer_cidrs``).

    A node that Replace removed reads it there before it joins again
    (``spatium-etcd-evict --member-removed``), so an empty list is written too:
    no annotation means a seed that does not say. A patch that changes nothing
    is not stored, so the caller sends it on every heartbeat, and a Node object
    that came back from a snapshot is put right as well."""
    return _patch_node_metadata(
        node_name, "annotations", {CLUSTER_PEERS_ANNOTATION: ",".join(cidrs)}
    )


def _patch_node_metadata(
    node_name: str, field: str, values: dict[str, Any]
) -> tuple[bool, str | None]:
    # JSON merge-patch on a Node resource: ``{"metadata":
    # {"labels": {"key": "value"}}}`` sets a label;
    # ``{"key": null}`` removes it. Annotations the same.
    payload = json.dumps({"metadata": {field: values}}).encode("utf-8")
    path = f"/api/v1/nodes/{quote(node_name)}"
    try:
        status, resp = _request(
            "PATCH",
            path,
            body=payload,
            content_type="application/merge-patch+json",
        )
    except RuntimeError as exc:
        return False, str(exc)
    if status in (200, 201):
        return True, None
    return False, f"kubeapi status {status}: {resp[:200]!r}"


def daemonset_template_env(
    name: str,
    *,
    env_name: str,
    namespace: str = "spatium",
    timeout: float = 5.0,
) -> tuple[bool | None, str | None, str | None]:
    """``(exists, value, error)``: the literal ``env_name`` of a DaemonSet's pod
    TEMPLATE, i.e. what a pod scheduled onto a node right now would start with.

    #2190 — the role apply reads this before it labels a node for a role, so a
    label flip cannot start a pod from the previous chart revision's values.
    ``exists`` is ``False`` on a 404 (nothing to schedule from) and ``None``
    when the read failed (``error`` says why). ``value`` is the first literal
    ``value`` any container sets for ``env_name``, ``None`` when none does."""
    path = f"/apis/apps/v1/namespaces/{quote(namespace)}/daemonsets/{quote(name)}"
    try:
        status, body = _request("GET", path, timeout=timeout)
    except (RuntimeError, OSError) as exc:
        return None, None, str(exc)
    if status == 404:
        return False, None, None
    if status != 200:
        return None, None, f"kubeapi status {status}: {body[:200]!r}"
    try:
        doc = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return None, None, "unparseable daemonset"
    if not isinstance(doc, dict):
        return None, None, "unparseable daemonset"
    pod_spec = ((doc.get("spec") or {}).get("template") or {}).get("spec") or {}
    for container in pod_spec.get("containers") or []:
        for env in (container or {}).get("env") or []:
            if (env or {}).get("name") == env_name and "value" in env:
                return True, str(env.get("value") or ""), None
    return True, None, None


_AGENT_KEY_ENV_SUFFIX = "_AGENT_KEY"


def _literal_agent_key_envs(pod_spec: dict) -> list[str]:
    """Names of the ``*_AGENT_KEY`` env entries of ``pod_spec`` that carry a
    literal ``value`` (no ``valueFrom``). Names only: the value is never read
    out, logged or stored."""
    found: list[str] = []
    for group in ("containers", "initContainers"):
        for container in pod_spec.get(group) or []:
            for env in (container or {}).get("env") or []:
                if not isinstance(env, dict):
                    continue
                name = str(env.get("name") or "")
                if (
                    name.endswith(_AGENT_KEY_ENV_SUFFIX)
                    and env.get("value")
                    and "valueFrom" not in env
                ):
                    found.append(name)
    return sorted(set(found))


def _list_items(path: str) -> tuple[list[dict] | None, str | None]:
    try:
        status, body = _request("GET", path)
    except (RuntimeError, OSError) as exc:
        return None, str(exc)
    if status != 200:
        return None, f"kubeapi status {status} on {path}"
    try:
        doc = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return None, f"unparseable list from {path}"
    items = doc.get("items") if isinstance(doc, dict) else None
    return [i for i in (items or []) if isinstance(i, dict)], None


def _owner(meta: dict, kind: str) -> str:
    for ref in meta.get("ownerReferences") or []:
        if (ref or {}).get("kind") == kind:
            return str(ref.get("name") or "")
    return ""


def prune_literal_agent_key_history(
    namespace: str = "spatium",
) -> tuple[list[tuple[str, str, list[str]]], str | None]:
    """Delete the rollout history that still carries an agent key as a literal.

    Before the agent keys moved into Secrets, the api Deployment and the agent
    DaemonSets set ``*_AGENT_KEY`` as a plain env ``value``. After the upgrade
    the live template reads a ``secretKeyRef``, but the superseded ReplicaSets
    (scaled to 0, kept as rollout history) and the DaemonSets' older
    ControllerRevisions keep the old template, for ``revisionHistoryLimit``
    upgrades. This removes those, in ``namespace`` only.

    Never the object a workload is using: a ReplicaSet with replicas, or the
    Deployment's current revision; a DaemonSet's highest-revision
    ControllerRevision, or a StatefulSet's current / update revision. If the
    current one still carries a literal the rollout has not finished, so it is
    skipped and the next call tries again.

    Returns ``([(kind, name, env_names)] deleted, error)``. One list per kind,
    filtered here, deleted by name; nothing deleted on a fresh install."""
    ns = quote(namespace)
    rss, err = _list_items(f"/apis/apps/v1/namespaces/{ns}/replicasets")
    if rss is None:
        return [], err
    deployments, err = _list_items(f"/apis/apps/v1/namespaces/{ns}/deployments")
    if deployments is None:
        return [], err
    revisions, err = _list_items(f"/apis/apps/v1/namespaces/{ns}/controllerrevisions")
    if revisions is None:
        return [], err

    dep_rev = {
        (d.get("metadata") or {}).get("name"): ((d.get("metadata") or {}).get("annotations") or {})
        .get("deployment.kubernetes.io/revision")
        for d in deployments
    }
    victims: list[tuple[str, str, list[str]]] = []
    for rs in rss:
        meta = rs.get("metadata") or {}
        envs = _literal_agent_key_envs(
            ((rs.get("spec") or {}).get("template") or {}).get("spec") or {}
        )
        if not envs:
            continue
        in_use = (
            int((rs.get("spec") or {}).get("replicas") or 0) > 0
            or int((rs.get("status") or {}).get("replicas") or 0) > 0
        )
        owner = _owner(meta, "Deployment")
        current = dep_rev.get(owner)
        rev = (meta.get("annotations") or {}).get("deployment.kubernetes.io/revision")
        if in_use or (current is not None and current == rev):
            continue
        victims.append(("replicaset", str(meta.get("name") or ""), envs))

    ds_top: dict[str, int] = {}
    for cr in revisions:
        owner = _owner(cr.get("metadata") or {}, "DaemonSet")
        if owner:
            ds_top[owner] = max(ds_top.get(owner, 0), int(cr.get("revision") or 0))
    sts_current: dict[str, set[str]] = {}
    sts, err = _list_items(f"/apis/apps/v1/namespaces/{ns}/statefulsets")
    if sts is None:
        return [], err
    for s in sts:
        st = s.get("status") or {}
        sts_current[str((s.get("metadata") or {}).get("name") or "")] = {
            str(st.get("updateRevision") or ""),
            str(st.get("currentRevision") or ""),
        }
    for cr in revisions:
        meta = cr.get("metadata") or {}
        pod_spec = ((((cr.get("data") or {}).get("spec") or {}).get("template") or {}).get("spec")) or {}
        envs = _literal_agent_key_envs(pod_spec)
        if not envs:
            continue
        name = str(meta.get("name") or "")
        ds = _owner(meta, "DaemonSet")
        st_owner = _owner(meta, "StatefulSet")
        if ds and int(cr.get("revision") or 0) >= ds_top.get(ds, 0):
            continue
        if st_owner and name in sts_current.get(st_owner, set()):
            continue
        if not ds and not st_owner:
            continue
        victims.append(("controllerrevision", name, envs))

    deleted: list[tuple[str, str, list[str]]] = []
    for kind, name, envs in victims:
        path = f"/apis/apps/v1/namespaces/{ns}/{kind}s/{quote(name)}"
        try:
            status, resp = _request("DELETE", path)
        except (RuntimeError, OSError) as exc:
            return deleted, str(exc)
        if status in (200, 202, 404):
            deleted.append((kind, name, envs))
        else:
            return deleted, f"kubeapi status {status} deleting {kind} {name}"
    return deleted, None


def count_nodes(timeout: float = 5.0) -> tuple[int, int, str | None]:
    """``(registered, ready_and_schedulable, error)`` over ``/api/v1/nodes``.

    Two counts because they answer two different questions.

    ``registered`` counts every Node object regardless of condition — it is
    how many ``kubernetes.io/hostname`` domains a required anti-affinity can
    ever spread over. A Node object survives NotReady; it only disappears on
    an explicit :func:`delete_node` (the #272 eviction path) or a cluster
    reset. Sizing the replica target off it is what stops a node *outage*
    from scaling cluster DNS down at the exact moment #590 needs it up, and
    it does not flap the way a Ready count does across a kubelet restart.

    ``ready_and_schedulable`` (Ready=True, not cordoned) is the stricter
    count, used only to decide whether a pod-template rollout can land right
    now. It may defer a change; it never shrinks one.
    """
    try:
        status, body = _request("GET", "/api/v1/nodes", timeout=timeout)
    except (RuntimeError, OSError) as exc:
        # OSError is NOT redundant: _request builds its HTTPSConnection (and
        # reads the CA via _ssl_context) OUTSIDE the try that converts
        # transport errors to RuntimeError, so a missing/unreadable ca.crt
        # raises straight through. Same catch as its sibling readers in
        # firewall_peer_audit.
        return 0, 0, str(exc)
    if status != 200:
        return 0, 0, f"kubeapi status {status}: {body[:200]!r}"
    try:
        data = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return 0, 0, "unparseable node list"
    if not isinstance(data, dict):
        return 0, 0, "unparseable node list"
    items = data.get("items") or []
    schedulable = 0
    for node in items:
        if (node.get("spec") or {}).get("unschedulable"):
            continue
        for cond in (node.get("status") or {}).get("conditions") or []:
            if cond.get("type") == "Ready" and cond.get("status") == "True":
                schedulable += 1
                break
    return len(items), schedulable, None


_ROLE_LABEL_PREFIX = "spatium.io/role-"


def role_labels_of(nodes_doc: Any, exclude: str = "") -> set[str]:
    """PURE — #1439: the roles (``spatium.io/role-<role>=true``) that every node
    of a ``/api/v1/nodes`` list carries, except the node named ``exclude``.

    The labels are what schedules the agents (each agent DaemonSet selects on
    its role's label), so they are the cluster's own answer to "which roles does
    another node serve right now". ``exclude`` empty counts every node."""
    roles: set[str] = set()
    items = nodes_doc.get("items") if isinstance(nodes_doc, dict) else None
    for node in items or []:
        meta = (node or {}).get("metadata") or {}
        if exclude and meta.get("name") == exclude:
            continue
        for key, value in (meta.get("labels") or {}).items():
            if key.startswith(_ROLE_LABEL_PREFIX) and value == "true":
                roles.add(key[len(_ROLE_LABEL_PREFIX) :])
    return roles


def node_role_labels(exclude: str = "", timeout: float = 5.0) -> tuple[set[str] | None, str | None]:
    """``(roles, error)``: :func:`role_labels_of` over ``GET /api/v1/nodes``.

    ``None`` means unknown (a transport error, a status other than 200, an
    unparseable list), never "no other node serves anything": the role apply
    acts on the answer, and an unknown read taken as an empty one would turn off
    the agents other nodes serve, which is the very thing it guards."""
    try:
        status, body = _request("GET", "/api/v1/nodes", timeout=timeout)
    except (RuntimeError, OSError) as exc:
        return None, str(exc)
    if status != 200:
        return None, f"kubeapi status {status}: {body[:200]!r}"
    try:
        doc = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return None, "unparseable node list"
    if not isinstance(doc, dict) or not isinstance(doc.get("items"), list):
        return None, "unparseable node list"
    return role_labels_of(doc, exclude), None


def node_names_of(nodes_doc: Any) -> list[str]:
    """PURE — #1750: the name of every node in a ``/api/v1/nodes`` list."""
    items = nodes_doc.get("items") if isinstance(nodes_doc, dict) else None
    names: list[str] = []
    for node in items or []:
        name = ((node or {}).get("metadata") or {}).get("name")
        if isinstance(name, str) and name:
            names.append(name)
    return names


def cluster_node_names(timeout: float = 5.0) -> tuple[list[str] | None, str | None]:
    """``(names, error)``: :func:`node_names_of` over ``GET /api/v1/nodes``.

    ``None`` means unknown, never "this node is alone": the role apply decides
    from it whether the chart it would write is another node's too (#1750), and
    an unknown read taken as "alone" would let a leaving member write its
    non-member values over the cluster's shared chart."""
    try:
        status, body = _request("GET", "/api/v1/nodes", timeout=timeout)
    except (RuntimeError, OSError) as exc:
        return None, str(exc)
    if status != 200:
        return None, f"kubeapi status {status}: {body[:200]!r}"
    try:
        doc = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return None, "unparseable node list"
    if not isinstance(doc, dict) or not isinstance(doc.get("items"), list):
        return None, "unparseable node list"
    return node_names_of(doc), None


_COREDNS_PATH = "/apis/apps/v1/namespaces/kube-system/deployments/coredns"
_KUBE_DNS_PATH = "/api/v1/namespaces/kube-system/services/kube-dns"
#: #1718 — the kube-dns Service's ``trafficDistribution`` on a real cluster:
#: a node's lookups go to the CoreDNS pod on that node while it is ready.
_NODE_LOCAL_DNS = "PreferSameNode"
#: The fast-evict tolerations earlier builds added (20 s on both keys). The
#: reconciler now removes them wherever it finds them (#1753, below).
_FAST_EVICT_KEYS = ("node.kubernetes.io/unreachable", "node.kubernetes.io/not-ready")
_COREDNS_SPREAD = {
    "podAntiAffinity": {
        "requiredDuringSchedulingIgnoredDuringExecution": [
            {
                "topologyKey": "kubernetes.io/hostname",
                "labelSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
            }
        ],
    },
}


def _merge_patch(target: Any, patch: Any) -> Any:
    """Apply an RFC 7386 JSON merge-patch and return the result.

    Only used to predict what a PATCH would produce, so the reconciler can tell
    a real pod-template rewrite (which starts a rollout, and on one node is how
    #750 happens) from a no-op patch. Objects merge key by key and a ``null``
    member DELETES its key — the two behaviours the coredns affinity patch
    depends on.
    """
    if not isinstance(patch, dict):
        return patch
    merged = dict(target) if isinstance(target, dict) else {}
    for key, value in patch.items():
        if value is None:
            merged.pop(key, None)
        else:
            merged[key] = _merge_patch(merged.get(key), value)
    return merged


def _coredns_rollout_settled(dep: dict) -> bool:
    """PURE (#5582): whether every CoreDNS pod runs the Deployment's current
    template, and one of them answers when more than one is wanted.

    The other half of #750's question. A rollout that cannot finish on one node
    always has a pod of an OLDER template (the one that holds the node), so
    ``updatedReplicas`` is below ``replicas``. With one replica wanted and
    none of an older template there is nothing to heal, ready or not: the pod
    is starting, after a reboot say. A status that is missing, unreadable or
    older than the spec settles nothing."""
    status = dep.get("status")
    if not isinstance(status, dict):
        return False
    try:
        generation = int((dep.get("metadata") or {}).get("generation") or 0)
        observed = int(status.get("observedGeneration") or 0)
        pods = int(status.get("replicas") or 0)
        updated = int(status.get("updatedReplicas") or 0)
        ready = int(status.get("readyReplicas") or 0)
        wanted = int((dep.get("spec") or {}).get("replicas") or 0)
    except (TypeError, ValueError):
        return False
    if generation < 1 or observed < generation or updated != pods:
        return False
    return wanted <= 1 or ready >= 1


def ensure_coredns_ha() -> tuple[bool, str | None]:
    """Match the k3s-bundled CoreDNS to the cluster's NODE COUNT — returns
    (changed, error); ``(False, None)`` means converged or deferred.

    #590 — k3s ships CoreDNS as a SINGLE replica with the default 300 s
    unreachable toleration, and on an appliance it deterministically lands on
    the seed. Hard-kill the seed and cluster DNS is gone for 5 minutes — and
    *everything* the api readiness gate touches resolves through it (the
    Postgres ``-rw`` Service, the Redis sentinel FQDNs), so every api pod
    goes NotReady cluster-wide until CoreDNS finally reschedules. Hence 2
    replicas + fast-evict tolerations + REQUIRED (not preferred)
    anti-affinity on a real cluster; #633 has the live evidence for why
    preferred was wrong — it parked BOTH replicas on the seed, and
    Kubernetes never rebalances running pods, so the "HA" DNS died with the
    seed anyway.

    #750 — but that shape is only correct once a SECOND NODE EXISTS.
    Applying it to a single-node box deadlocks the rollout permanently: the
    patch rewrites the pod template, so a NEW ReplicaSet is created whose
    pods can never schedule (required anti-affinity, one node, occupied),
    while the old ReplicaSet's pod can never drain (``maxUnavailable: 1`` at
    ``replicas: 2`` ⇒ minAvailable 1, and zero new pods are Ready). Three
    coredns pods forever, and every later coredns change queues behind a
    rollout that cannot finish. The previous docstring anticipated a single
    Pending *spare* and judged it harmless; that is true of the steady state
    but not of the transition, which is where the template rewrite bites.

    So the target is a function of the node count, with two states:

    * **1 registered node → STOCK.** replicas 1, fast-evict tolerations
      REMOVED, pod anti-affinity REMOVED. Both buy exactly nothing with one
      hostname domain — worse, a 20 s unreachable toleration means a kubelet
      blip evicts the only DNS pod with nowhere to put it.
    * **≥2 registered nodes → HA.** One replica per registered node +
      required spread, so every node runs its own CoreDNS.
      This used to be capped at 2, on the reasoning that two survive a node
      loss and a third buys no failure tolerance. #1718 showed what the
      third buys. Until a lost node reads NotReady (about 40 s), its CoreDNS
      pod stays a ready kube-dns endpoint, and kube-proxy keeps sending it
      about half of every other node's lookups. Each one stalls for the
      resolver's whole timeout. Redis Sentinel resolves its peers inside
      its event loop, so the stalls put every surviving sentinel in TILT,
      and the Redis failover took 77 s instead of seconds. With a replica
      on every node and the kube-dns Service set to ``PreferSameNode``
      (``ensure_kube_dns_node_local``), a pod's lookups stay on its own
      node. A lost node then takes only its own pods' DNS with it.

    #1753 — the HA shape no longer carries the fast-evict tolerations (20 s
    on ``unreachable``/``not-ready``) that #590 added. ``tolerations`` is the
    one pod-template field both this reconciler and k3s's bundled manifest
    set. k3s force re-applies that manifest at every server start, which put
    the list back to its own two entries: rollout one. The next seed
    heartbeat patched the fast-evict pair back in: rollout two. So every
    node's return replaced every CoreDNS pod twice, and lookups in flight to
    the replaced pods stalled and put Redis Sentinel into TILT again. With one
    replica per node, the eviction those tolerations hasten has nowhere to
    go: the required spread leaves no node free for the evicted pod's
    replacement. So the template now keeps k3s's own tolerations, and its
    re-apply is a no-op. Any fast-evict entry found is removed, in both
    shapes.

    The count is *registered* Node objects, deliberately, and deliberately
    NOT the ``control_plane_size`` that sizes every other appliance workload
    (the ``# spatium:cp-size`` markers in ``spatiumddi-firstboot``). That
    number is the COMMITTED member count and can lead reality — a member
    committed but not yet joined would give a target of 2 against one real
    node, which is precisely this bug. Node objects are ground truth for how
    many hostname domains exist, and they survive NotReady, so a node
    *outage* cannot scale cluster DNS down at the moment #590 needs it up.

    #5582 — a demote to one node keeps the template it finds. Putting the
    stock one back is a rollout, and it replaced the only CoreDNS pod the last
    node has: for the seconds until its successor was up nothing on the node
    resolved a name, in the same minute in which the api and Postgres were
    being sized down. The required spread costs a lone pod nothing (there is
    no second pod for it to repel), and at one replica a later rollout cannot
    deadlock on it, because ``maxUnavailable: 1`` then lets the old pod go
    first. So once every pod runs the HA template and one answers
    (``_coredns_rollout_settled``), only ``replicas`` changes, and promoting
    again only scales. #750's stuck rollout has a pod of an older template by
    definition and still goes back to stock, as does any template this build
    does not send.

    Consequences worth knowing:

    * A fresh single-node install is now a total no-op. Stock already *is*
      the target, so there is no patch, no second ReplicaSet and no pod
      churn — which is also why the deadlock cannot be re-created.
    * An appliance already stuck in the deadlock heals in one patch, usually
      with no DNS gap: the pod still Running is normally the one from the
      stock-template ReplicaSet, so reverting the template makes that
      ReplicaSet current again and the unschedulable one is scaled to zero
      underneath it. Worst case the hash does not match — a reboot let an
      HA-ReplicaSet pod win the single node and the stock ReplicaSet was
      garbage-collected — and it degrades to an ordinary ``replicas: 1``
      rollout, where ``maxUnavailable: 1`` leaves minAvailable 0 so the old
      pod drains immediately. A few seconds of gap, still converged.
    * The replica check moved from ``>=`` (a ratchet that could only ever
      raise the count, which is why nothing could undo the deadlock) to
      equality. The supervisor now owns this field in both directions: a
      manual ``kubectl scale deploy/coredns`` is reverted on the next
      heartbeat.

    Still reconciled from every seed heartbeat rather than once, because k3s
    re-applies its bundled manifest on restart and would silently revert an
    HA cluster to a single replica.
    """
    registered, schedulable, node_err = count_nodes()
    if node_err is not None:
        return False, f"node count unavailable: {node_err}"
    if registered <= 0:
        # A cluster we are running inside always has at least one Node. A
        # zero here means an authorization or field-selector surprise, not a
        # nodeless cluster — patching to the single-node target off a
        # reading we do not trust is how you turn a bad read into an outage.
        return False, "kubeapi reported no nodes"

    want_ha = registered >= 2
    desired = registered if want_ha else 1

    try:
        status, resp = _request("GET", _COREDNS_PATH)
    except (RuntimeError, OSError) as exc:
        return False, str(exc)
    if status != 200:
        return False, f"kubeapi status {status}: {resp[:200]!r}"
    try:
        dep = json.loads(resp)
    except ValueError:
        return False, "unparseable coredns deployment"
    if not isinstance(dep, dict):
        return False, "unparseable coredns deployment"
    spec = dep.get("spec") or {}
    tmpl_spec = (spec.get("template") or {}).get("spec") or {}
    tolerations = tmpl_spec.get("tolerations") or []
    affinity = tmpl_spec.get("affinity") or {}
    current_replicas = int(spec.get("replicas") or 0)

    # Convergence is decided by comparing the template we WOULD send against
    # the one that is live, rather than by a set of "close enough" predicates.
    # That makes the reconciler own this template outright: a half-applied
    # toleration pair, a leftover preferred anti-affinity from a pre-#633
    # build, and a fast-evict entry someone hand-edited to 25 s are all just
    # "not what we send", and all get repaired. Tolerations we do not manage
    # ride along in ``keep``, so this never fights another controller.
    keep = [t for t in tolerations if t.get("key") not in _FAST_EVICT_KEYS]
    # #5582 — the last node of a demote: its pod already runs the HA template,
    # so leave that alone and change the replica count only.
    keep_spread = (
        not want_ha
        and keep == tolerations
        and affinity.get("podAntiAffinity") == _COREDNS_SPREAD["podAntiAffinity"]
        and _coredns_rollout_settled(dep)
    )
    if want_ha or keep_spread:
        affinity_patch: Any = _COREDNS_SPREAD
    elif set(affinity) <= {"podAntiAffinity"}:
        # ``null`` DELETES the key under a JSON merge-patch, restoring the
        # stock pod template exactly — which is what lets the still-Running
        # stock-hash ReplicaSet become current again and heal without a DNS
        # gap. Only safe when podAntiAffinity is all there is.
        affinity_patch = None
    else:
        # A merge-patch recurses into objects, so nulling one key removes just
        # that key and leaves the siblings (a stock nodeAffinity, say) intact —
        # which is also the stock shape, so this heals as cleanly as the branch
        # above. Nulling the whole ``affinity`` here would take the operator's
        # other scheduling constraints with it.
        affinity_patch = {"podAntiAffinity": None}
    want_tolerations = keep

    # Whether the PATCH would actually rewrite the pod template, computed from
    # the body we are about to send rather than from ``template_ok``. The two
    # are not the same question: ``template_ok`` accepts any fast-evict
    # toleration at <=30 s, so a template sitting at 25 s satisfies it while
    # still differing from the canonical body — and that difference is a new
    # pod-template hash, i.e. a rollout. Deciding the gate on the loose
    # predicate would let exactly that rollout skip the guard it exists to be.
    want_affinity = (
        None if affinity_patch is None else _merge_patch(affinity, affinity_patch)
    )
    rewrites_template = want_tolerations != tolerations or want_affinity != (
        affinity or None
    )

    if current_replicas == desired and not rewrites_template:
        return False, None

    ready = int((dep.get("status") or {}).get("readyReplicas") or 0) if keep_spread else 0
    if ready > registered:
        # #5582 — more DNS pods read ready than there are nodes, so some of
        # them belong to a node that is gone: they keep their last status until
        # Kubernetes collects them, about a minute after the Node. Kubernetes
        # picks which ready pod a scale-down deletes, and it could pick the one
        # on this node and keep one of theirs. Wait for the next heartbeat.
        log.info(
            "supervisor.k8s_api.coredns_scale_deferred",
            registered_nodes=registered,
            ready_pods=ready,
            desired_replicas=desired,
        )
        return False, None

    if rewrites_template and schedulable < desired:
        # Defer while fewer nodes are Ready+uncordoned than the target: a
        # pod-template change there is how the #750 deadlock is authored in
        # the first place. A coarse proxy — it does not model taints or
        # coredns' own nodeSelector — but it catches the case that actually
        # occurs on an appliance, a peer that is registered and down. Not an
        # error: nothing is wrong, it retries next heartbeat, and reporting a
        # failure every 30 s across a node reboot would be noise.
        log.info(
            "supervisor.k8s_api.coredns_deferred",
            registered_nodes=registered,
            schedulable_nodes=schedulable,
            desired_replicas=desired,
        )
        return False, None

    payload = json.dumps(
        {
            "spec": {
                "replicas": desired,
                "template": {
                    "spec": {
                        "tolerations": want_tolerations,
                        "affinity": affinity_patch,
                    }
                },
            },
        }
    ).encode("utf-8")
    try:
        status, resp = _request(
            "PATCH",
            _COREDNS_PATH,
            body=payload,
            content_type="application/merge-patch+json",
        )
    except (RuntimeError, OSError) as exc:
        return False, str(exc)
    if status in (200, 201):
        log.info(
            "supervisor.k8s_api.coredns_reconciled",
            registered_nodes=registered,
            replicas=desired,
            shape="ha" if want_ha else "kept" if keep_spread else "stock",
        )
        return True, None
    return False, f"kubeapi status {status}: {resp[:200]!r}"


def ensure_kube_dns_node_local() -> tuple[bool, str | None]:
    """Keep each pod's cluster-DNS lookups on its own node once the cluster has
    a second node (#1718). Returns (changed, error), like ``ensure_coredns_ha``;
    ``(False, None)`` means converged.

    The kube-dns Service gets ``trafficDistribution: PreferSameNode``. With it,
    kube-proxy sends a node's lookups to the CoreDNS pod on that node while that
    pod is ready, and to every pod only while it is not. ``ensure_coredns_ha``
    runs one replica per node, so a lost node's CoreDNS pod answers nobody
    else's lookups. Without this, it stays a ready endpoint until the node reads
    NotReady, and about half of every other node's lookups stall on it for the
    resolver's whole timeout: Redis Sentinel's blocking peer lookups went into
    TILT for over a minute, and the supervisor's own lookups failed with
    EAI_AGAIN. On a single node the field is removed again: there every endpoint
    is local, and stock is the target there (#750).

    k3s's bundled ``coredns.yaml`` does not set the field, so k3s's re-apply at
    every server start leaves it in place. It is still reconciled on every seed
    heartbeat, like the Deployment.
    """
    registered, _schedulable, node_err = count_nodes()
    if node_err is not None:
        return False, f"node count unavailable: {node_err}"
    if registered <= 0:
        return False, "kubeapi reported no nodes"
    want = _NODE_LOCAL_DNS if registered >= 2 else None
    try:
        status, resp = _request("GET", _KUBE_DNS_PATH)
    except (RuntimeError, OSError) as exc:
        return False, str(exc)
    if status != 200:
        return False, f"kubeapi status {status}: {resp[:200]!r}"
    try:
        svc = json.loads(resp)
    except ValueError:
        return False, "unparseable kube-dns service"
    if not isinstance(svc, dict):
        return False, "unparseable kube-dns service"
    if (svc.get("spec") or {}).get("trafficDistribution") == want:
        return False, None
    # ``null`` deletes the key under a JSON merge-patch: stock again.
    payload = json.dumps({"spec": {"trafficDistribution": want}}).encode("utf-8")
    try:
        status, resp = _request(
            "PATCH",
            _KUBE_DNS_PATH,
            body=payload,
            content_type="application/merge-patch+json",
        )
    except (RuntimeError, OSError) as exc:
        return False, str(exc)
    if status in (200, 201):
        log.info(
            "supervisor.k8s_api.kube_dns_traffic_reconciled",
            registered_nodes=registered,
            traffic_distribution=want,
        )
        return True, None
    return False, f"kubeapi status {status}: {resp[:200]!r}"


#: #2240: the CNPG operator's Deployment as the spatium-bootstrap release
#: renders it (the cloudnative-pg subchart under its ``cloudnative-pg``
#: nameOverride, #277).
_CNPG_OPERATOR_PATH = (
    "/apis/apps/v1/namespaces/spatium/deployments/spatium-bootstrap-cloudnative-pg"
)
#: The term the chart's own PREFERRED rule carries (values.yaml ``cnpg.affinity``),
#: made REQUIRED once the cluster can honour it.
_CNPG_OPERATOR_SPREAD_TERM = {
    "topologyKey": "kubernetes.io/hostname",
    "labelSelector": {"matchLabels": {"app.kubernetes.io/name": "cloudnative-pg"}},
}
#: Two replicas plus the surge pod a pod-template rollout adds while the old
#: pods still hold their nodes.
_CNPG_OPERATOR_REQUIRED_MIN_NODES = 3
#: #5682: how many old operator pods a rollout may stop at once below three
#: nodes. The Deployment's default 25% rounds down to zero of two, and even
#: one is not enough when the only Ready pod is the one in the way.
_CNPG_OPERATOR_SMALL_MAX_UNAVAILABLE = "100%"


def ensure_cnpg_operator_spread() -> tuple[bool, str | None]:
    """Keep the CloudNativePG operator's two replicas on different nodes once
    the cluster has three. Returns (changed, error), like ``ensure_coredns_ha``;
    ``(False, None)`` means converged, deferred or no operator.

    #2240: the operator IS Postgres failover. While it is gone, nothing
    promotes a new primary. #590 gave it two replicas, 20 s fast-evict
    tolerations and a PREFERRED hostname anti-affinity (charts/
    spatiumddi-appliance values.yaml ``cnpg``). But firstboot installs it on
    the seed while the seed is the only node, so both replicas start there,
    and preferred anti-affinity is IgnoredDuringExecution: Kubernetes never
    rebalances running pods, so they stay on the seed as members join. A
    seven-node cluster lost both at once when its seed was killed, and the
    failover waited for their rescheduling. ``ensure_coredns_ha`` (#633)
    records the same lesson for CoreDNS.

    A REQUIRED rule cannot be the chart's default, for the reason the chart
    gives: on one node the second replica could never schedule. It also
    needs more than two nodes to be APPLIED. Changing the pod template starts
    a rollout, and with two replicas the rollout surges one new pod and keeps
    both old ones until it is Ready. The new pod must land on a node with no
    operator pod, while the old pods still hold up to two: on two nodes that
    is the #750 deadlock. So:

    * **3 or more registered nodes**: the required term is added. The
      rollout it starts moves the replicas apart, and the scheduler keeps
      them apart from then on: a lost node's replica is replaced on a node
      without one. While fewer than three nodes are Ready and uncordoned the
      change is deferred to a later heartbeat, as ``ensure_coredns_ha``
      defers its own.
    * **fewer**: the term is removed, which is the chart's own template,
      and in the same patch the Deployment may stop both old pods at once
      (``maxUnavailable: 100%``). Never deferred.

    #5682: removing the term starts a rollout too, and the pods it replaces
    still carry the required term. A required term also keeps every new
    operator pod off the node its pod runs on, so after a demote to one
    node the surge pod is refused there, while ``maxUnavailable`` 25%
    (zero of two) keeps the old pod until a new one is Ready: one pod
    Running, two Pending, for good. With 100% the Deployment stops the old
    pods first and the new ones start on whatever nodes remain: a few
    seconds without an operator on a cluster that has no standby to promote
    anyway. Below three nodes the reconciler keeps that value (it also frees
    a rollout an older supervisor left stuck, and it is not part of the pod
    template, so setting it restarts nothing). From three nodes it puts the
    Deployment's own default back in the patch that adds the term, so that
    rollout and every later one keep an operator running throughout: the
    deferral below guarantees the surge pod a free node. Only the value set
    here is taken back; a strategy of ``Recreate`` already stops the old
    pods first and is left alone.

    Registered Node objects, not ``control_plane_size``, for the reasons
    ``ensure_coredns_ha`` gives: they are the hostname domains that exist, and
    a node OUTAGE does not drop the count and undo the spread at the moment
    it matters.

    The patch is a JSON merge-patch that carries only
    ``requiredDuringSchedulingIgnoredDuringExecution`` and
    ``strategy.rollingUpdate.maxUnavailable``, each only when it differs.
    The chart's preferred
    term and every other field stay exactly as Helm rendered them, so a later
    helm upgrade of spatium-bootstrap (a slot upgrade) has nothing of its own
    to revert: a three-way merge leaves a field the chart has never set. If a
    reinstall drops the term anyway, the next heartbeat adds it again. A 404
    means this appliance's bootstrap chart runs no operator: nothing to do.
    """
    registered, schedulable, node_err = count_nodes()
    if node_err is not None:
        return False, f"node count unavailable: {node_err}"
    if registered <= 0:
        # Same guard as ensure_coredns_ha: zero is a bad read, never a
        # nodeless cluster, and acting on it would turn it into a rollout.
        return False, "kubeapi reported no nodes"
    want_required = registered >= _CNPG_OPERATOR_REQUIRED_MIN_NODES

    try:
        status, resp = _request("GET", _CNPG_OPERATOR_PATH)
    except (RuntimeError, OSError) as exc:
        return False, str(exc)
    if status == 404:
        return False, None
    if status != 200:
        return False, f"kubeapi status {status}: {resp[:200]!r}"
    try:
        dep = json.loads(resp)
    except ValueError:
        return False, "unparseable cnpg operator deployment"
    if not isinstance(dep, dict):
        return False, "unparseable cnpg operator deployment"
    dep_spec = dep.get("spec") or {}
    tmpl_spec = (dep_spec.get("template") or {}).get("spec") or {}
    anti = (tmpl_spec.get("affinity") or {}).get("podAntiAffinity") or {}
    current = anti.get("requiredDuringSchedulingIgnoredDuringExecution")
    strategy = dep_spec.get("strategy") or {}
    max_unavailable = (strategy.get("rollingUpdate") or {}).get("maxUnavailable")

    desired = [_CNPG_OPERATOR_SPREAD_TERM] if want_required else None
    term_ok = (current or None) == desired
    if strategy.get("type") == "Recreate":
        # Stops every old pod before it starts a new one already, and the
        # API refuses a rollingUpdate block next to it.
        strategy_ok = True
    elif want_required:
        strategy_ok = max_unavailable != _CNPG_OPERATOR_SMALL_MAX_UNAVAILABLE
    else:
        strategy_ok = max_unavailable == _CNPG_OPERATOR_SMALL_MAX_UNAVAILABLE
    if term_ok and strategy_ok:
        return False, None
    if (
        want_required
        and not term_ok
        and schedulable < _CNPG_OPERATOR_REQUIRED_MIN_NODES
    ):
        log.info(
            "supervisor.k8s_api.cnpg_operator_spread_deferred",
            registered_nodes=registered,
            schedulable_nodes=schedulable,
        )
        return False, None

    # ``null`` deletes the key under a JSON merge-patch, restoring the chart's
    # template (the term) or the Deployment's default (maxUnavailable 25%); a
    # list replaces the key whole.
    patch_spec: dict[str, Any] = {}
    if not strategy_ok:
        patch_spec["strategy"] = {
            "rollingUpdate": {
                "maxUnavailable": (
                    None if want_required else _CNPG_OPERATOR_SMALL_MAX_UNAVAILABLE
                )
            }
        }
    if not term_ok:
        patch_spec["template"] = {
            "spec": {
                "affinity": {
                    "podAntiAffinity": {
                        "requiredDuringSchedulingIgnoredDuringExecution": desired
                    }
                }
            }
        }
    payload = json.dumps({"spec": patch_spec}).encode("utf-8")
    try:
        status, resp = _request(
            "PATCH",
            _CNPG_OPERATOR_PATH,
            body=payload,
            content_type="application/merge-patch+json",
        )
    except (RuntimeError, OSError) as exc:
        return False, str(exc)
    if status in (200, 201):
        log.info(
            "supervisor.k8s_api.cnpg_operator_spread_reconciled",
            registered_nodes=registered,
            shape="required" if want_required else "chart",
            template_changed=not term_ok,
            max_unavailable=(
                (None if want_required else _CNPG_OPERATOR_SMALL_MAX_UNAVAILABLE)
                if not strategy_ok
                else max_unavailable
            ),
        )
        return True, None
    return False, f"kubeapi status {status}: {resp[:200]!r}"


_UNCHANGED: Any = object()


def _shrunk_synchronous(current_sync: Any, instances: int) -> Any:
    """PURE (#1261): the merge-patch value for ``spec.postgresql.synchronous``
    when the Cluster shrinks to ``instances``. ``None`` removes the block
    (below two instances), ``{"number": n}`` lowers it, ``_UNCHANGED`` leaves
    it (no block, or one the webhook already accepts)."""
    if not isinstance(current_sync, dict) or not current_sync:
        return _UNCHANGED
    if instances < 2:
        return None
    try:
        number = int(current_sync.get("number") or 1)
    except (TypeError, ValueError):
        number = 1
    if number >= instances:
        return {"number": instances - 1}
    return _UNCHANGED


def lower_cnpg_synchronous(
    target: int,
    *,
    cluster_name: str = _CNPG_DEFAULT_CLUSTER,
    namespace: str = "spatium",
) -> tuple[bool, str | None]:
    """Lower the Cluster's synchronous block for a control plane that is
    shrinking to ``target`` members, as its OWN merge-patch (#1261).

    ``patch_cnpg_instances`` lowers the block only in the patch that writes
    the smaller ``instances``, and that patch comes after the leaving members
    have gone: a demote's count drops when the leaver reports ``left``. In the
    minutes between, the leavers' standbys no longer stream but CloudNativePG
    still counts their pods ready, so the primary keeps ``synchronous_standby_names``
    naming them and every commit waits (sign-in hangs, the heartbeat 503s) —
    with ``preferred`` as well, whose fallback to asynchronous only follows
    CNPG's own view of the standbys. The heartbeat therefore calls this as
    soon as the backend names the target, before anything is drained or scaled.

    Only the block changes (``instances`` is left, so the webhook's
    ``number < instances`` always holds); no-op when there is no Cluster, no
    block, a target not below the Cluster's current count, or a block that
    already fits — so a repeat call writes nothing. Returns
    ``(changed, error)``."""
    if target < 1:
        return False, "target < 1"
    path = (
        f"/apis/postgresql.cnpg.io/v1/namespaces/{quote(namespace)}"
        f"/clusters/{quote(cluster_name)}"
    )
    try:
        status, resp = _request("GET", path)
    except (RuntimeError, OSError) as exc:
        return False, str(exc)
    if status == 404:
        return False, None
    if status != 200:
        return False, f"kubeapi GET status {status}: {resp[:200]!r}"
    try:
        spec = json.loads(resp).get("spec", {}) or {}
        current = spec.get("instances")
        current_sync = (spec.get("postgresql") or {}).get("synchronous")
    except (ValueError, TypeError, AttributeError):
        return False, None
    if not isinstance(current, int) or target >= current:
        return False, None
    sync_patch = _shrunk_synchronous(current_sync, target)
    if sync_patch is _UNCHANGED:
        return False, None
    payload = json.dumps({"spec": {"postgresql": {"synchronous": sync_patch}}}).encode("utf-8")
    try:
        status, resp = _request(
            "PATCH", path, body=payload, content_type="application/merge-patch+json"
        )
    except (RuntimeError, OSError) as exc:
        return False, str(exc)
    if status in (200, 201):
        log.info(
            "supervisor.k8s_api.cnpg_synchronous_lowered",
            target=target,
            number=None if sync_patch is None else sync_patch["number"],
        )
        return True, None
    return False, f"kubeapi PATCH status {status}: {resp[:200]!r}"


# #1261 — the lowering's retry within one heartbeat: the heartbeat that names
# the target is the one that has to land it (once commits block, the next ones
# 503 and the target never arrives again), so a transient failure (refused,
# TLS, 5xx, the CNPG webhook not answering) is tried again after a backoff.
_SYNC_LOWER_BACKOFF_S: tuple[float, ...] = (2.0, 4.0, 8.0)


def _is_permanent_error(err: str) -> bool:
    """A 4xx answer (a webhook refusal, RBAC, a bad request) is the same on
    every try; only connection-level errors, 5xx, 408 and 429 are worth one."""
    m = re.search(r"status (\d{3})", err)
    if not m:
        return False
    code = int(m.group(1))
    return 400 <= code < 500 and code not in (408, 429)


def lower_cnpg_synchronous_with_retry(
    target: int,
    *,
    sleep: Callable[[float], None] | None = None,
    **kwargs: Any,
) -> tuple[bool, str | None]:
    """``lower_cnpg_synchronous``, retried on an error: up to
    ``len(_SYNC_LOWER_BACKOFF_S) + 1`` tries over about 14 s plus the calls'
    own time, then it gives up until the next heartbeat. A 4xx answer is not retried. Each failure is
    logged once with its reason. ``(changed, error)`` of the last try."""
    sleep = sleep or time.sleep
    changed, err = lower_cnpg_synchronous(target, **kwargs)
    for attempt, delay in enumerate(_SYNC_LOWER_BACKOFF_S, start=1):
        if not err or _is_permanent_error(err):
            break
        log.warning(
            "supervisor.k8s_api.cnpg_synchronous_lower_retry",
            target=target,
            attempt=attempt,
            error=err,
            retry_in_s=delay,
        )
        sleep(delay)
        changed, err = lower_cnpg_synchronous(target, **kwargs)
    return changed, err


#: The label the read-write Service finds the primary's pod by, and its older
#: name. CloudNativePG's operator writes both.
_CNPG_INSTANCE_ROLE_LABELS = ("cnpg.io/instanceRole", "role")


def cnpg_primary_must_move(
    node_name: str,
    *,
    cluster_name: str = _CNPG_DEFAULT_CLUSTER,
    namespace: str = "spatium",
) -> str:
    """Why ``node_name``, a member told to leave, must not stop its k3s yet: the
    Postgres primary does not run on a node that stays (#5582). ``""`` when it
    does, and when nothing has to move (no Cluster, one instance, or one that
    never had a primary).

    A node stays when it is neither this one nor cordoned: a demote cordons the
    nodes it takes out before it tells any of them. The move is over when the
    Cluster names one primary (``currentPrimary`` is ``targetPrimary``) and that
    pod carries the primary's role label. The label is the operator's last step
    and the ``-rw`` Service follows it, so an operator lost or held up before it
    leaves a promoted primary that no client reaches. The other instances' health
    is not asked.

    Reads only (#1005). What cannot be read is a reason to wait too: the caller
    bounds the wait (``heartbeat._LeavePrimaryGate``)."""
    cluster_path = (
        f"/apis/postgresql.cnpg.io/v1/namespaces/{quote(namespace)}"
        f"/clusters/{quote(cluster_name)}"
    )
    pods = f"/api/v1/namespaces/{quote(namespace)}/pods"
    try:
        status, resp = _request("GET", cluster_path)
        if status == 404:
            return ""
        if status != 200:
            return f"the Cluster reads kubeapi status {status}"
        cluster = json.loads(resp)
        instances = (cluster.get("spec") or {}).get("instances")
        cr_status = cluster.get("status") or {}
        primary = str(cr_status.get("currentPrimary") or "")
        target = str(cr_status.get("targetPrimary") or "")
        if not isinstance(instances, int) or instances < 2 or not primary:
            return ""
        if primary != target:
            return f"the primary is moving from {primary} to {target or 'no one yet'}"

        status, resp = _request("GET", f"{pods}/{quote(primary)}")
        if status != 200:
            return f"the primary's pod {primary} reads kubeapi status {status}"
        pod = json.loads(resp)
        host = str((pod.get("spec") or {}).get("nodeName") or "")
        if not host:
            return f"the primary's pod {primary} has no node"
        if host == node_name:
            return f"the primary {primary} runs on this node"

        status, resp = _request("GET", f"/api/v1/nodes/{quote(host)}")
        if status != 200:
            return f"the primary's node {host} reads kubeapi status {status}"
        if (json.loads(resp).get("spec") or {}).get("unschedulable"):
            return f"the primary {primary} runs on {host}, which is cordoned"
    except (RuntimeError, OSError) as exc:
        return f"the kubeapi does not answer: {exc}"
    except (ValueError, AttributeError, TypeError):
        return "the kubeapi gave an answer that cannot be read"
    labels = (pod.get("metadata") or {}).get("labels") or {}
    if "primary" not in (labels.get(name) for name in _CNPG_INSTANCE_ROLE_LABELS):
        return f"{primary} does not carry the primary's role label yet"
    return ""


@dataclass
class CnpgScale:
    """What one ``patch_cnpg_instances`` call did. ``changed`` is any PATCH
    (size or affinity); ``scaled`` is a size change actually written;
    ``deferred`` says why a requested SCALE-DOWN was not written this tick
    (#1059) — the caller logs it and retries next tick. ``current`` is
    ``spec.instances`` as read, ``ready`` / ``reported`` the Cluster's
    ``status.readyInstances`` / ``status.instances``."""

    changed: bool = False
    error: str | None = None
    scaled: bool = False
    deferred: str = ""
    current: int | None = None
    ready: int | None = None
    reported: int | None = None

    def __iter__(self):
        # ``changed, err = patch_cnpg_instances(...)`` keeps working.
        yield self.changed
        yield self.error

    def spec_after(self, requested: int) -> int | None:
        """``spec.instances`` as this call leaves the Cluster — the count the
        chart must render (#1313, see ``apply_control_plane_overrides``).
        ``requested`` when it was written or was already there, and when there
        is no Cluster yet (a 404: the chart creates it with that count); the
        count read when the change was deferred or its write failed. None when
        the Cluster could not be read at all (a transport error or another
        status): the count it holds is unknown, so the caller must not
        re-render the chart this tick — ``requested`` could be the very
        scale-down a hold is deferring."""
        if self.scaled:
            return requested
        if self.current is not None:
            return self.current
        return None if self.error else requested


def _one_node_runs_the_primary(primary: str, namespace: str) -> bool:
    """#6269 — True when this cluster is a single node and ``primary`` is Ready
    on it. With one instance per node, no other instance can then run at all.
    False whenever that cannot be read."""
    try:
        nodes = _get_items("/api/v1/nodes")
        if len(nodes) != 1:
            return False
        status, resp = _request(
            "GET", f"/api/v1/namespaces/{quote(namespace)}/pods/{quote(primary)}"
        )
        if status != 200:
            return False
        pod = json.loads(resp)
        return (
            _is_ready_instance(pod)
            and (pod.get("spec") or {}).get("nodeName") == nodes[0]["metadata"]["name"]
        )
    except (RuntimeError, OSError, ValueError, KeyError, AttributeError):
        return False


def patch_cnpg_instances(
    instances: int,
    *,
    pod_anti_affinity_type: str = "required",
    cluster_name: str = _CNPG_DEFAULT_CLUSTER,
    namespace: str = "spatium",
    scale_down: bool = True,
    hold_reason: str = "",
    shrink_past_unready: bool = False,
) -> CnpgScale:
    """Directly reconcile the CNPG ``Cluster`` CR's ``spec.instances`` and
    its instance-spreading policy.

    #272 — the CNPG Cluster carries ``helm.sh/resource-policy: keep`` so
    a failed-release recovery (uninstall+reinstall) can't delete it and
    wipe the database. The supervisor sizes the Cluster here, directly,
    rather than leaving it to the chart (observed live early on: a 1->3
    promote left Postgres single-node while everything else scaled), and
    the CNPG operator reconciles the new replica set normally.

    #1313 — ``keep`` does NOT stop Helm patching the Cluster on upgrade.
    The helm-controller re-applies it on every upgrade, as a server-side
    apply that may not force a conflict (``helm upgrade --server-side=auto
    --force-conflicts=false``; the Cluster's managedFields list ``helm``,
    operation Apply, beside this merge-patch on ``.spec.instances``). So
    once this patch has written the field, an upgrade that renders a
    different ``cnpg.instances`` fails on the conflict, and the
    helm-controller's recovery uninstalls the whole release — api, worker,
    beat, frontend — and reinstalls it into the same conflict, over and
    over. The chart therefore renders the count this patch leaves on the
    Cluster (``CnpgScale.spec_after``), never one it has not written.

    #590 — ``spec.affinity.podAntiAffinityType`` rides the same patch: the
    chart sets it on a FRESH install, and the patch brings an appliance that
    A/B-upgrades into the fix to ``required`` too. Observed live
    on a 1→3 promote: instances 1 and 2 both landed on the seed, so one node
    loss would have taken the primary and a replica together.

    #1059 — a SCALE-DOWN is never written blind. The dead-node replace
    endpoint drops the replaced row from the committed count at once, so
    the seed's next tick asked for ``instances 2`` on the very tick that
    deleted the dead Node. CloudNativePG (1.30.0, ``reconcilePods``) acts on
    a smaller spec only while every instance pod still reads Ready — the
    dead node's does, for the node-monitor grace — and then removes the
    highest-serial ready non-primary instance, PVCs included: the dead one
    by luck, or a healthy replica on a live node. Otherwise it refuses, and
    the smaller spec only stops it re-creating the dead instance until the
    promote restores the count (observed live 2026-09-15, nightly-2026.09.13:
    Postgres two of three for 860 s inside a green replace). So a scale-down
    is deferred — nothing written, ``deferred`` says why — when the caller
    holds it (``scale_down=False``: a dead-node replace is in flight, see
    ``heartbeat._ReplaceHold``) or when the Cluster reports fewer ready
    instances than it has — CNPG's own gate (``reconcilePods``: no scale-down
    while ``InstancesReportingStatus() < Status.Instances``, and
    ``Status.Instances`` counts PVC groups, a pending join included), so it
    would refuse the write anyway and act on it later, when the cluster is
    whole and nobody means it any more. The
    caller retries every tick; a demote, whose departed instances never make
    the cluster whole again, lifts this deferral (#1541, below). Scale-UP and
    the affinity patch are never deferred.

    #1541 — ``shrink_past_unready`` lifts the readiness deferral for a
    demote whose nodes are gone (``heartbeat._DemoteShrink``). There the
    unready instances are the departed nodes' and never come back, so the
    Cluster is never whole again and the deferral above would hold the old
    size for good. It is lifted only when the new size is at least the
    number of ready instances: a spec no smaller than what is healthy can
    never make CloudNativePG remove a healthy instance. CNPG's own gate
    still keeps it from acting until the stranded instances' claims are
    reclaimed (#1058; it does not remove instances while one is not
    reporting), and then the smaller spec is what stops it re-creating them
    on the nodes that are left.

    #6269 — the same is lifted, with nobody saying so, for a scale-down to ONE
    instance on a cluster that is ONE node with the primary Ready on it. That
    needs no memory of who left: a restore of a larger control plane's backup,
    or a Replace on an earlier release, leaves a Cluster asking for copies that
    have no node, and no eviction is left to announce them. A node that only
    reboots or is cut off is still a node, so this never applies then.

    Note the affinity patch can strand an instance whose PVC is already
    bound to a node that now hosts another instance — it goes Pending until
    the operator deletes that REPLICA's PVC (never the primary's) and lets
    CNPG re-clone it. Postgres stays available throughout. See
    charts/spatiumddi/README.md.

    Idempotent: GETs the current spec first and only PATCHes on a real
    change, so steady-state heartbeats stay quiet. Returns a
    :class:`CnpgScale`, which still unpacks as ``(changed, error)``.
    """
    if instances < 1:
        return CnpgScale(error="instances < 1")
    if pod_anti_affinity_type not in ("preferred", "required"):
        return CnpgScale(error=f"bad pod_anti_affinity_type {pod_anti_affinity_type!r}")
    base = (
        f"/apis/postgresql.cnpg.io/v1/namespaces/{quote(namespace)}"
        f"/clusters/{quote(cluster_name)}"
    )
    # Read current spec — skip the PATCH (and the heartbeat "applied" log)
    # when it already matches. A 404 means the Cluster isn't up yet (early
    # boot / not a cnpg deployment); treat as a quiet no-op, not an error.
    try:
        status, resp = _request("GET", base)
    except RuntimeError as exc:
        return CnpgScale(error=str(exc))
    if status == 404:
        return CnpgScale()
    if status != 200:
        return CnpgScale(error=f"kubeapi GET status {status}: {resp[:200]!r}")
    ready = reported = None
    primary = target_primary = ""
    try:
        doc = json.loads(resp)
        spec = doc.get("spec", {}) or {}
        current = spec.get("instances")
        current_affinity = spec.get("affinity", {}) or {}
        current_aa = current_affinity.get("podAntiAffinityType")
        current_enabled = current_affinity.get("enablePodAntiAffinity")
        current_sync = (spec.get("postgresql") or {}).get("synchronous")
        cr_status = doc.get("status") or {}
        ready_raw = cr_status.get("readyInstances")
        reported_raw = cr_status.get("instances")
        ready = int(ready_raw) if ready_raw is not None else None
        reported = int(reported_raw) if reported_raw is not None else None
        primary = str(cr_status.get("currentPrimary") or "")
        target_primary = str(cr_status.get("targetPrimary") or "")
    except (ValueError, TypeError, AttributeError):
        current = current_aa = current_enabled = current_sync = None
    size_change = current != instances
    affinity_change = not (current_aa == pod_anti_affinity_type and current_enabled is True)
    deferred = ""
    if size_change and isinstance(current, int) and instances < current:
        if not scale_down:
            deferred = hold_reason or "scale-down held by the caller"
        elif ready is None or reported is None:
            deferred = "the Cluster reports no readiness yet"
        elif ready < reported and not (
            (shrink_past_unready and instances >= ready)
            or (
                instances == ready == 1
                and primary
                and primary == target_primary
                and _one_node_runs_the_primary(primary, namespace)
            )
        ):
            deferred = f"readyInstances {ready} < instances {reported}"
    result = CnpgScale(current=current if isinstance(current, int) else None,
                       ready=ready, reported=reported, deferred=deferred)
    if not affinity_change and (not size_change or deferred):
        return result
    spec_patch: dict = {
        # merge-patch: this merges INTO spec.affinity, leaving the
        # chart's nodeSelector + tolerations under it untouched.
        "affinity": {
            "enablePodAntiAffinity": True,
            "podAntiAffinityType": pod_anti_affinity_type,
            "topologyKey": "kubernetes.io/hostname",
        }
    }
    if not deferred:
        spec_patch["instances"] = instances
        if size_change and isinstance(current, int) and instances < current:
            # #1261 — CloudNativePG's webhook refuses a Cluster whose
            # ``synchronous.number`` is not below ``instances``, so a shrink
            # that leaves the block as it was is refused for good (and with
            # ``required`` every commit then waits on a standby that is gone).
            # Lower it in the SAME patch: removed at one instance, held to
            # ``instances - 1`` otherwise. The chart renders the same
            # clamp (``postgres_synchronous_values``) afterwards.
            sync_patch = _shrunk_synchronous(current_sync, instances)
            if sync_patch is not _UNCHANGED:
                spec_patch["postgresql"] = {"synchronous": sync_patch}
    payload = json.dumps({"spec": spec_patch}).encode("utf-8")
    try:
        status, resp = _request(
            "PATCH",
            base,
            body=payload,
            content_type="application/merge-patch+json",
        )
    except RuntimeError as exc:
        result.error = str(exc)
        return result
    if status in (200, 201):
        result.changed = True
        result.scaled = size_change and not deferred
        return result
    result.error = f"kubeapi PATCH status {status}: {resp[:200]!r}"
    return result


__all__ = [
    "CnpgScale",
    "KubeConfig",
    "PodStatus",
    "apply_metallb_overrides",
    "apply_control_plane_overrides",
    "apply_helmchart",
    "cluster_node_names",
    "check_kubeapi_ready",
    "delete_helmchart",
    "delete_node",
    "get_config",
    "current_token",
    "lower_cnpg_synchronous",
    "lower_cnpg_synchronous_with_retry",
    "rotated_token_after_401",
    "patch_cnpg_instances",
    "patch_node_labels",
    "publish_cluster_peers",
    "list_pods",
]
