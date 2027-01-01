"""A revoked appliance's registration is refused, and it still gets back (#6738).

The control plane answers the registration of a revoked key as it answers the
heartbeat: 403 ``X-Spatium-Revocation: revoked``. That says nothing about the
pairing code, and it must not cost the node its identity: a Re-authorize is
accepted on the next heartbeat, and after a permanent delete the node presents
the code it holds. Neither needs a restart.

The loop tests drive the real ``main()`` against the stub control plane of the
#2696 tests.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from spatium_supervisor import __main__ as main_mod
from spatium_supervisor import approval_state
from spatium_supervisor import register as register_mod
from spatium_supervisor.cert_auth import load_cert
from spatium_supervisor.identity import (
    load_appliance_id,
    load_or_generate,
    load_session_token,
)
from spatium_supervisor.register import (
    RegisterFatal,
    RegisterResult,
    RegisterRevoked,
    register,
)

from .test_revoked_reregister_2696 import (
    _API,
    FRESH,
    STALE,
    _ControlPlane,
    _events,
    _registered_before,
    _run_main,
)

_CODE = "55556666"
_ENV = {"CONTROL_PLANE_URL": _API, "BOOTSTRAP_PAIRING_CODE": _CODE}


class _DataPlane(_ControlPlane):
    """The control plane as a data-plane appliance sees it, with one unspent
    code in the node's hand."""

    def __init__(self, *, refusal: type[Exception] = RegisterRevoked) -> None:
        super().__init__(new_ids=[FRESH])
        self.minted.append(_CODE)
        self.refusal = refusal

    def register(self, **kwargs: Any) -> RegisterResult:
        if "revoked" in self.rows.values():
            self.presented.append(kwargs["pairing_code"])
            raise self.refusal("refused")
        return super().register(**kwargs)

    def heartbeat(self, *, cfg: Any, appliance_id: uuid.UUID, **_kw: Any) -> bool:
        state = self.rows.get(appliance_id)
        self.statuses.append(200 if state == "approved" else 403)
        if state == "approved":
            approval_state.record_success(cfg.state_dir)
        else:
            approval_state.record_revocation_signal(
                cfg.state_dir, "unknown" if state is None else state
            )
        return False


def _revoked_node(state_dir: Path, cp: _ControlPlane) -> None:
    _registered_before(state_dir, cp)
    cp.rows[STALE] = "revoked"
    for _ in range(approval_state.REVOCATION_STRIKE_LIMIT):
        approval_state.record_revocation_signal(state_dir, "revoked")


@pytest.mark.parametrize(
    "refusal", [RegisterRevoked, RegisterFatal], ids=["new-api", "old-api-500"]
)
def test_refused_fresh_code_keeps_the_identity_and_reauthorize_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, refusal: type[Exception]
) -> None:
    """``spatium-pair`` on a revoked appliance restarts it with a new code."""
    cp = _DataPlane(refusal=refusal)
    _revoked_node(tmp_path, cp)

    def look(_c: _ControlPlane) -> None:
        assert load_appliance_id(tmp_path) == STALE
        assert load_session_token(tmp_path) == "token-stale"
        assert load_cert(tmp_path) == "STALE CERT"
        assert approval_state.read_state(tmp_path) == "revoked"

    def reauthorize(c: _ControlPlane) -> None:
        c.rows[STALE] = "approved"

    _run_main(
        monkeypatch,
        tmp_path,
        cp,
        variant="appliance",
        ticks=9,
        events={4: look, 6: reauthorize},
        env=_ENV,
    )

    assert cp.presented == [_CODE]  # asked once, not on every tick
    assert load_appliance_id(tmp_path) == STALE
    assert approval_state.read_state(tmp_path) == "approved"


def test_permanent_delete_after_a_refusal_pairs_with_the_held_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cp = _DataPlane()
    _revoked_node(tmp_path, cp)

    def delete(c: _ControlPlane) -> None:
        del c.rows[STALE]

    # The start-up attempt's wait is over by the time the row is gone.
    now = [0.0]

    def clock() -> float:
        now[0] += 45.0
        return now[0]

    monkeypatch.setattr(main_mod, "_monotonic", clock)

    _run_main(
        monkeypatch,
        tmp_path,
        cp,
        variant="appliance",
        ticks=10,
        events={2: delete},
        env=_ENV,
    )

    assert load_appliance_id(tmp_path) == FRESH
    assert load_session_token(tmp_path) == f"token-{FRESH.hex[:8]}"
    assert load_cert(tmp_path) is None
    assert approval_state.read_state(tmp_path) == "approved"
    assert approval_state.read_reason(tmp_path) is None


@pytest.mark.parametrize("first", ["accepted", "refused-then-accepted"])
def test_an_accepted_code_is_not_presented_again_when_the_row_goes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, first: str
) -> None:
    """With a persistent code, a rejected or deleted appliance would otherwise
    be back in the waiting list each time, without a restart."""
    cp = _DataPlane()
    cp._new_ids = iter([STALE, FRESH])
    if first == "refused-then-accepted":
        cp.rows[FRESH] = "revoked"  # refused until this row is gone

    now = [0.0]

    def clock() -> float:
        now[0] += 45.0
        return now[0]

    monkeypatch.setattr(main_mod, "_monotonic", clock)

    def lift(c: _ControlPlane) -> None:
        c.rows.pop(FRESH, None)

    def delete(c: _ControlPlane) -> None:
        del c.rows[STALE]

    _run_main(
        monkeypatch,
        tmp_path,
        cp,
        variant="appliance",
        ticks=16,
        events={1: lift, 9: delete},
        env=_ENV,
    )

    accepted = [_CODE] if first == "accepted" else [_CODE, _CODE]
    assert cp.presented == accepted
    assert load_appliance_id(tmp_path) == STALE
    assert approval_state.read_state(tmp_path) == "revoked"
    assert approval_state.read_reason(tmp_path) == "unknown"


@pytest.mark.parametrize("failure", ["connection-error", "http-500"])
def test_a_failed_start_up_attempt_is_tried_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    """The row is already gone when ``spatium-pair`` restarts the supervisor and
    that one attempt does not get through: the loop tries again."""

    def answer(request: httpx.Request) -> httpx.Response:
        if failure == "connection-error":
            raise httpx.ConnectError("refused", request=request)
        return httpx.Response(500, text="Internal Server Error")

    class _Flaky(_DataPlane):
        def register(self, **kwargs: Any) -> RegisterResult:
            if self.presented:
                return super().register(**kwargs)
            self.presented.append(kwargs["pairing_code"])
            with httpx.Client(transport=httpx.MockTransport(answer)) as client:
                return register(**{**kwargs, "client": client})

    cp = _Flaky()
    _registered_before(tmp_path, cp)
    del cp.rows[STALE]
    for _ in range(approval_state.REVOCATION_STRIKE_LIMIT):
        approval_state.record_revocation_signal(tmp_path, "unknown")

    now = [0.0]

    def clock() -> float:
        now[0] += 45.0
        return now[0]

    monkeypatch.setattr(main_mod, "_monotonic", clock)
    monkeypatch.setattr(register_mod, "time", SimpleNamespace(sleep=lambda _s: None))

    _run_main(
        monkeypatch,
        tmp_path,
        cp,
        variant="appliance",
        ticks=8,
        events={},
        env=_ENV,
    )

    assert cp.presented == [_CODE, _CODE]
    assert load_appliance_id(tmp_path) == FRESH


def test_refusal_without_an_identity_is_paced_and_said_in_plain_words(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What an older supervisor left behind: no cached id, only the code."""
    cp = _DataPlane(refusal=RegisterRevoked)
    cp.rows[STALE] = "revoked"

    logs = _run_main(
        monkeypatch,
        tmp_path,
        cp,
        variant="appliance",
        ticks=8,
        events={},
        env=_ENV,
    )

    assert cp.presented == [_CODE]
    assert len(_events(logs, "supervisor.register.revoked")) == 1
    assert approval_state.read_state(tmp_path) == "revoked"


@pytest.mark.parametrize("header", ["revoked", "Revoked "])
def test_register_reads_the_revoked_403_as_revoked_not_as_a_dead_code(
    tmp_path: Path, header: str
) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            403,
            json={"detail": "Appliance has been revoked."},
            headers={"X-Spatium-Revocation": header},
        )

    identity, _ = load_or_generate(tmp_path)
    with (
        httpx.Client(transport=httpx.MockTransport(handler)) as client,
        pytest.raises(RegisterRevoked) as refused,
    ):
        register(
            control_plane_url="http://cp.invalid",
            pairing_code=_CODE,
            identity=identity,
            hostname="node",
            supervisor_version="1.1.2",
            client=client,
        )

    assert len(requests) == 1
    assert "Re-authorize it on the Fleet page" in str(refused.value)
    assert str(refused.value) == register_mod.REVOKED_HINT
