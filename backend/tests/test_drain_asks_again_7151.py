"""One failed question to the API server does not end a node's drain (#7151).

The drain asks for the pods on its node every 3 seconds, for up to 2 minutes.
One question that failed ended the step, and the run with it: a refused
connection, a timeout, the 503 of an API server that is not ready. The steps
beside it (#2449) and the reads of a plan (#2767, #7149) ask again. Two steps
earlier, the wait for the database's primary had the same hole in part: a 503
was another poll there, a refused connection a crash.

* The drain asks again, by the rule that the other reads have.
* The pods have their 2 minutes. Time in which the API server does not answer is
  not taken from them: without it nothing can leave the node, or be seen to have
  left it.
* That time has a limit of its own, 5 minutes in the whole step. After that the
  step says that the API server did not answer, and not that pods are stuck.

The API server's answers are scripted, on a clock that only waiting moves. The
helpers in ``k8s.py`` and everything above them run as they are.
"""

from __future__ import annotations

import asyncio
import json
import math
import socket
import ssl
import threading
from collections import Counter
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.services.appliance import k8s
from app.services.upgrades import alerts, kubeapi_retry, lb_exclusion, per_node

REFUSED = "[Errno 111] Connection refused"
TIMED_OUT = "The read operation timed out"  # said after the whole socket timeout
NOT_READY = 503
PASSING = [REFUSED, TIMED_OUT, 408, 409, 429, 500, NOT_READY, 403]

PODS_S = per_node.DEFAULT_DRAIN_TIMEOUT_S
SILENCE_S = per_node.KUBEAPI_RETRY_BUDGET_S
QUESTION_S = 10.0  # the longest that one question takes


class _ApiServer:
    """node-1 and its pods behind an API server with bad moments."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.pauses: list[float] = []
        # Each pod, and how long it takes to leave once it is told to go.
        self.pods: dict[str, float] = {"api-1": 0.0, "worker-1": 0.0}
        self.leaves_at: dict[str, float] = {}
        self.asked: Counter[str] = Counter()
        # What is wrong with a question ("list" or "evict") right now, if anything.
        self.fails: Callable[[str], int | str | None] = lambda _question: None

    def request(
        self, method: str, path: str, *, timeout: float = QUESTION_S, **_kwargs: Any
    ) -> tuple[int, bytes]:
        question = "list" if path.startswith("/api/v1/pods?") else "evict"
        self.asked[question] += 1
        failure = self.fails(question)
        if failure == TIMED_OUT:
            self.now += timeout
        if isinstance(failure, str):
            raise k8s.KubeapiUnavailableError(f"kubeapi {method} {path}: {failure}")
        if failure is not None:
            return failure, b"apiserver not ready"
        if question == "list":
            here = [p for p in self.pods if self.now < self.leaves_at.get(p, math.inf)]
            return 200, json.dumps({"items": [_pod(p) for p in here]}).encode()
        pod = path.split("/")[-2]
        self.leaves_at.setdefault(pod, self.now + self.pods[pod])
        return 201, b"{}"

    def away(self, start: float, end: float = math.inf, how: int | str = REFUSED) -> None:
        """Every question between these two moments of the drain fails."""
        began = self.now
        self.fails = lambda _q: how if start <= self.now - began < end else None

    def monotonic(self) -> float:
        return self.now

    async def sleep(self, delay_s: float) -> None:
        self.pauses.append(delay_s)
        self.now += delay_s


def _pod(name: str) -> dict[str, Any]:
    owner = [{"kind": "ReplicaSet", "controller": True}]
    return {
        "metadata": {"name": name, "namespace": "spatium", "ownerReferences": owner},
        "status": {"phase": "Running"},
    }


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> _ApiServer:
    server = _ApiServer()
    config = k8s._Config(host="k", port=443, token="t", ca_path="/ca", namespace="spatium")
    monkeypatch.setattr(k8s, "get_config", lambda: config)
    monkeypatch.setattr(k8s, "_request", server.request)
    monkeypatch.setattr(per_node, "time", server)
    monkeypatch.setattr(kubeapi_retry, "time", server)
    monkeypatch.setattr(asyncio, "sleep", server.sleep)
    return server


async def _drain(api: _ApiServer) -> tuple[per_node.StepResult, float]:
    """The eviction loop of a drain, and how long it took."""
    step = per_node.StepResult(name="drain", started_at="t")
    began = api.now
    return await per_node._evict_node_pods("node-1", step, timeout_s=PODS_S), api.now - began


# ── one failed question ──────────────────────────────────────────────


@pytest.mark.parametrize("nth", [1, 2])
@pytest.mark.parametrize("failure", PASSING)
async def test_a_drain_gets_past_one_failed_question(
    api: _ApiServer, failure: int | str, nth: int
) -> None:
    # The first one comes before any pod is told to go, the second after all were.
    api.fails = lambda q: failure if q == "list" and api.asked[q] == nth else None
    step, _took = await _drain(api)
    assert step.ok, step.error
    assert sorted(step.detail["evicted"]) == ["spatium/api-1", "spatium/worker-1"]
    assert api.asked["evict"] == 2  # nobody was told twice


async def test_an_api_server_that_comes_back_in_steps_is_asked_until_it_answers(
    api: _ApiServer,
) -> None:
    script: list[int | str | None] = [None, REFUSED, REFUSED, NOT_READY, 403, 403, None]
    api.fails = lambda q: script.pop(0) if q == "list" and script else None
    step, _took = await _drain(api)
    assert step.ok, step.error


# ── whose time it is ─────────────────────────────────────────────────


@pytest.mark.parametrize("start", [0.0, 5.0])
@pytest.mark.parametrize("how", [REFUSED, TIMED_OUT, NOT_READY])
async def test_the_pods_keep_their_time_while_the_api_server_is_away(
    api: _ApiServer, how: int | str, start: float
) -> None:
    # Away for 90 s, before the pods are told to go or after. The worker pod may
    # take 90 s to finish its jobs, so 30 s are not enough for it.
    api.pods["worker-1"] = 90.0
    api.away(start, start + 90.0, how)
    step, _took = await _drain(api)
    assert step.ok, step.error


async def test_evictions_that_nobody_answers_do_not_use_up_the_pods_time(
    api: _ApiServer,
) -> None:
    # The API server stands still right after it named the pods. Each eviction
    # then waits for its whole timeout: 120 s for twelve pods.
    api.pods = {f"pod-{n}": 90.0 for n in range(12)}
    api.fails = lambda q: TIMED_OUT if q == "evict" and api.asked[q] <= 12 else None
    step, _took = await _drain(api)
    assert step.ok, step.error
    assert step.detail["evicted_count"] == 12


async def test_pods_that_stay_are_still_told_after_two_minutes(api: _ApiServer) -> None:
    api.pods["worker-1"] = math.inf
    step, took = await _drain(api)
    assert step.ok is False
    assert PODS_S <= took < PODS_S + 5
    assert step.error is not None and step.error.startswith(
        "drain timed out after 120s — 1 pod(s) still present"
    )


async def test_pods_that_stay_are_what_is_told_when_the_api_server_was_away_too(
    api: _ApiServer,
) -> None:
    api.pods["worker-1"] = math.inf
    api.away(30.0, 90.0)
    step, took = await _drain(api)
    assert step.error is not None and "1 pod(s) still present" in step.error
    assert PODS_S + 60 <= took < PODS_S + 60 + 10
    assert 60 <= step.detail["kubeapi_waited_s"] < 70


# ── the limit, and what is said then ─────────────────────────────────


@pytest.mark.parametrize("how", [REFUSED, TIMED_OUT, NOT_READY])
async def test_an_api_server_that_stays_away_ends_the_step_and_is_named(
    api: _ApiServer, how: int | str
) -> None:
    api.pods["worker-1"] = 90.0
    api.away(5.0, how=how)
    step, took = await _drain(api)
    assert step.ok is False
    # 5 s of answers, then the time an API server has. A question that is under
    # way at its end is waited for.
    assert SILENCE_S - QUESTION_S < took <= 5 + SILENCE_S + QUESTION_S
    assert step.error is not None and step.error.startswith("the API server did not say which pods")
    assert str(how) in step.error  # its last words
    assert "still present" not in step.error and "kubelet" not in step.error
    # What was done until then, for whoever goes on by hand.
    assert sorted(step.detail["evicted"]) == ["spatium/api-1", "spatium/worker-1"]
    assert step.detail["remaining"] == ["spatium/worker-1"]


async def test_the_step_ends_however_often_the_api_server_comes_and_goes(
    api: _ApiServer,
) -> None:
    # 50 s away, then 10 s of answers, over and over, and a pod that never leaves.
    api.pods["worker-1"] = math.inf
    api.fails = lambda _q: REFUSED if (api.now - 1000.0) % 60 < 50 else None
    step, took = await _drain(api)
    assert step.ok is False
    assert took <= PODS_S + SILENCE_S + 5


async def test_evictions_that_are_never_answered_are_not_called_refused(
    api: _ApiServer,
) -> None:
    api.fails = lambda q: TIMED_OUT if q == "evict" else None
    step, took = await _drain(api)
    assert step.error is not None
    assert "2 pod(s) still present (2 eviction(s) not answered by the API server)" in step.error
    assert took <= PODS_S + SILENCE_S + 2 * QUESTION_S


async def test_a_403_that_stays_is_said_soon_and_in_its_own_words(api: _ApiServer) -> None:
    api.fails = lambda _q: 403
    step, took = await _drain(api)
    assert (step.ok, api.asked["list"], took) == (False, 1 + kubeapi_retry.FORBIDDEN_RETRIES, 6.0)
    assert step.error is not None and step.error.startswith("list pods failed: kubeapi status 403")


@pytest.mark.parametrize("status", [401, 404])
async def test_a_considered_no_is_final_at_once(api: _ApiServer, status: int) -> None:
    api.fails = lambda _q: status
    step, _took = await _drain(api)
    assert (step.ok, api.asked["list"], api.pauses) == (False, 1, [])
    assert step.error is not None and f"kubeapi status {status}" in step.error


async def test_a_missing_service_account_is_final_at_once(
    api: _ApiServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(k8s, "get_config", lambda: None)
    step, _took = await _drain(api)
    assert (step.ok, api.pauses) == (False, [])
    assert step.error is not None and "ServiceAccount not mounted" in step.error


def test_the_hint_for_a_stuck_drain_names_the_api_server_as_well() -> None:
    category = alerts.classify_per_node_failure(failed_at="drain", error="x")
    assert "API server" in alerts.operator_hint(category)


# ── what a longer drain must not break ───────────────────────────────


async def test_the_node_stays_out_of_the_vips_for_the_longest_drain(
    api: _ApiServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    # #5764: a beat takes the label off once it has expired. That may not happen
    # under a drain that waits.
    asked_for: list[float] = []

    async def _withdraw(_node: str, *, drain_timeout_s: float) -> dict[str, Any]:
        asked_for.append(drain_timeout_s)
        return {"excluded": False, "skipped": "not this test's"}

    monkeypatch.setattr(lb_exclusion, "withdraw", _withdraw)
    api.pods["worker-1"] = math.inf
    api.away(60.0, 60.0 + SILENCE_S - 10.0)
    began = api.now
    assert (await per_node._step_drain("node-1")).ok is False
    assert api.now - began > PODS_S + SILENCE_S - 20  # a long one, then
    assert api.now - began <= asked_for[0] + lb_exclusion.EXPIRY_MARGIN_S / 2


async def test_a_question_that_hangs_does_not_hold_up_the_renewal_of_the_lease(
    api: _ApiServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The run's Lease is renewed by a task beside the drive, on the same loop.
    renewed = threading.Event()

    def _hangs(_node: str) -> list[dict[str, Any]]:
        return [] if renewed.wait(5) else [_pod("the loop stood still")]

    async def _renew() -> None:
        renewed.set()

    monkeypatch.setattr(k8s, "list_pods_on_node", _hangs)
    (step, _took), _ = await asyncio.gather(_drain(api), _renew())
    assert step.ok and step.detail["evicted"] == []


async def test_a_drain_that_is_stopped_while_it_waits_gives_the_node_back(
    api: _ApiServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A worker that shuts down cancels its drive. The node's label comes off then
    # as it does at the end of a drain, and the next drive starts the step again.
    restored: list[str] = []

    async def _withdraw(_node: str, *, drain_timeout_s: float) -> dict[str, Any]:
        return {"excluded": True}

    async def _restore(node: str) -> dict[str, Any]:
        restored.append(node)
        return {"restored": True}

    async def _stopped(_delay_s: float) -> None:
        raise asyncio.CancelledError

    monkeypatch.setattr(lb_exclusion, "withdraw", _withdraw)
    monkeypatch.setattr(lb_exclusion, "restore", _restore)
    monkeypatch.setattr(asyncio, "sleep", _stopped)
    api.fails = lambda _q: REFUSED
    with pytest.raises(asyncio.CancelledError):
        await per_node._step_drain("node-1")
    assert restored == ["node-1"]


# ── the wait for the database's primary ──────────────────────────────

_CLUSTER = {"spec": {"instances": 3}, "status": {"currentPrimary": "pg-2"}}


def _primary(
    monkeypatch: pytest.MonkeyPatch, api: _ApiServer, fails: Callable[[str, int], int | str | None]
) -> list[str]:
    """The primary runs on node-2 already. ``fails(question, n)`` is what is wrong
    with the n-th question of its kind."""
    asked: list[str] = []

    def _request(method: str, path: str, **_kwargs: Any) -> tuple[int, bytes]:
        question = "cluster" if "/clusters/" in path else "pod"
        asked.append(question)
        failure = fails(question, asked.count(question))
        if isinstance(failure, str):
            raise k8s.KubeapiUnavailableError(f"kubeapi {method} {path}: {failure}")
        if failure is not None:
            return failure, b"apiserver not ready"
        body = _CLUSTER if question == "cluster" else {"spec": {"nodeName": "node-2"}}
        return 200, json.dumps(body).encode()

    monkeypatch.setattr(k8s, "_request", _request)
    return asked


@pytest.mark.parametrize("failure", [REFUSED, TIMED_OUT, NOT_READY, 403])
@pytest.mark.parametrize("question", ["cluster", "pod"])
async def test_the_wait_for_the_primary_gets_past_one_failed_question(
    api: _ApiServer, monkeypatch: pytest.MonkeyPatch, question: str, failure: int | str
) -> None:
    _primary(monkeypatch, api, lambda q, n: failure if (q, n) == (question, 1) else None)
    step = await per_node._step_verify_primary_moved("pg", "node-1", "spatium")
    assert step.ok, step.error
    assert step.detail["primary_node"] == "node-2"
    assert api.pauses == [3.0]


@pytest.mark.parametrize("failure", [REFUSED, NOT_READY])
async def test_the_wait_for_the_primary_still_ends_and_says_what_failed(
    api: _ApiServer, monkeypatch: pytest.MonkeyPatch, failure: int | str
) -> None:
    _primary(monkeypatch, api, lambda _q, _n: failure)
    began = api.now
    step = await per_node._step_verify_primary_moved("pg", "node-1", "spatium")
    assert step.ok is False
    assert api.now - began <= per_node.DEFAULT_SWITCHOVER_TIMEOUT_S + 3
    assert step.error is not None and str(failure) in step.error


# ── an answer that breaks off ────────────────────────────────────────


@pytest.fixture
def broken_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Callable[[bytes], None]]:
    """An API server that ends in the middle of its answer: TLS on 127.0.0.1, asked
    through the product's own ``_request``."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kubernetes")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    (tmp_path / "ca.crt").write_bytes(cert.public_bytes(pem))
    (tmp_path / "key").write_bytes(
        key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "ca.crt", tmp_path / "key")
    listener = socket.create_server(("127.0.0.1", 0))
    config = k8s._Config(
        host="127.0.0.1",
        port=listener.getsockname()[1],
        token="t",
        ca_path=str(tmp_path / "ca.crt"),
        namespace="spatium",
    )
    monkeypatch.setattr(k8s, "get_config", lambda: config)

    def _answer(data: bytes) -> None:
        def _serve() -> None:
            connection, _ = listener.accept()
            with context.wrap_socket(connection, server_side=True) as peer:
                peer.recv(65536)
                peer.sendall(data)

        threading.Thread(target=_serve, daemon=True).start()

    yield _answer
    listener.close()


@pytest.mark.parametrize(
    "said",
    [
        b'HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n{"items": [',
        b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n400\r\n{"items": [',
        b'HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{"items": [',
        b"HTTP/1.1 2",
    ],
    ids=["length", "chunked", "until-close", "status-line"],
)
def test_an_answer_that_breaks_off_is_an_api_server_that_does_not_answer(
    broken_off: Callable[[bytes], None], said: bytes
) -> None:
    # An API server that ends while it answers. This left the helpers as an
    # exception that no caller of theirs expects, and crashed the step.
    broken_off(said)
    with pytest.raises(k8s.KubeapiUnavailableError) as told:
        k8s.list_pods_on_node("node-1")
    assert kubeapi_retry._kubeapi_transient(str(told.value))
