"""Stand-in Windows DHCP and FortiGate servers that keep what they are told
(#7574, #7576). Tests ask them what they hold and who serves."""

from __future__ import annotations

import copy
import importlib.util
from typing import Any

import httpx

from app.drivers.dhcp import get_driver as real_get_driver
from app.drivers.dhcp.base import ReservationResult
from app.drivers.dhcp.fortigate import FortiGateDHCPDriver

#: The Windows server a cutover moves away from.
SOURCE = "win-dhcp"


class Windows:
    """Every Windows server of a test, by name: ``{scope_id: scope}`` each."""

    def __init__(self) -> None:
        self.servers: dict[str, dict[str, dict[str, Any]]] = {}
        #: ``(server, op)`` that raise; ``"set_on"`` / ``"set_off"`` for the state.
        self.fail: set[tuple[str, str]] = set()
        #: Like ``fail``, but the change is made before the error.
        self.lost: set[tuple[str, str]] = set()
        self.refuse_ips: set[str] = set()
        self.calls: list[tuple[str, str]] = []
        self.leases: list[dict[str, Any]] = []

    def scopes(self, name: str) -> dict[str, dict[str, Any]]:
        return self.servers.setdefault(name, {})

    def add(self, name: str, scope_id: str, *, active: bool, **kw: Any) -> None:
        self.scopes(name)[scope_id] = {
            "active": active,
            "reservations": {},
            "exclusions": [],
            "options": {},
            **kw,
        }

    def _op(self, server: Any, op: str) -> None:
        self.calls.append((server.name, op))
        if (server.name, op) in self.fail:
            raise RuntimeError(f"{op} failed on {server.name}")

    def _after(self, server: Any, op: str) -> None:
        if (server.name, op) in self.lost:
            raise RuntimeError(f"the answer of {op} was lost")

    # ── what the cutover asks of its source ──
    async def get_scopes(self, server: Any) -> list[dict[str, Any]]:
        from tests.test_cutover import _windows_scope

        self._op(server, "get_scopes")
        return [
            _windows_scope(scope_id=sid, is_active=sc["active"])
            for sid, sc in self.scopes(server.name).items()
        ]

    async def get_scope_leases(self, server: Any, scope_id: str) -> list[dict[str, Any]]:
        return list(self.leases)

    async def get_scope_holders(self, server: Any, scope_id: str) -> list[dict[str, Any]]:
        return list(self.leases)

    # ── the writes ──
    async def set_scope_state(self, server: Any, scope_id: str, *, active: bool) -> None:
        op = "set_on" if active else "set_off"
        self._op(server, op)
        self.scopes(server.name)[scope_id]["active"] = active
        self._after(server, op)

    async def apply_scope(self, server: Any, *, scope_id: str, **kw: Any) -> bool:
        self._op(server, "apply_scope")
        scopes = self.scopes(server.name)
        if scope_id not in scopes:
            if not kw.get("create_if_missing", True):
                return False
            self.add(server.name, scope_id, active=False)
        sc = scopes[scope_id]
        sc["active"] = kw["is_active"]
        sc["options"] = dict(kw["options"])
        ex = kw.get("exclusions") or {}
        if ex.get("exact"):
            sc["exclusions"] = list(ex["want"])
        self._after(server, "apply_scope")
        return True

    async def apply_reservations(self, server: Any, *, items: Any) -> list[ReservationResult]:
        self._op(server, "apply_reservations")
        held = self.scopes(server.name)[items[0].scope_id]["reservations"]
        out = []
        for it in items:
            mac = it.mac_address.lower()
            taken = any(ip == it.ip_address and m != mac for m, ip in held.items())
            if it.ip_address in self.refuse_ips or taken:
                out.append(ReservationResult(ok=False, item=it, error="Windows says no"))
                continue
            held[mac] = it.ip_address
            out.append(ReservationResult(ok=True, item=it))
        return out

    async def remove_reservations(self, server: Any, *, items: Any) -> list[ReservationResult]:
        self._op(server, "remove_reservations")
        for it in items:
            sc = self.scopes(server.name).get(it.scope_id)
            if sc:
                sc["reservations"].pop(it.mac_address.lower(), None)
        return [ReservationResult(ok=True, item=it) for it in items]

    async def apply_reservation(
        self, server: Any, *, scope_id: str, ip_address: str, mac_address: str, **kw: Any
    ) -> bool:
        self._op(server, "apply_reservation")
        if scope_id not in self.scopes(server.name):
            return False
        self.scopes(server.name)[scope_id]["reservations"][mac_address.lower()] = ip_address
        return True

    async def read_reservations(self, server: Any, **kw: Any) -> Any:
        return None

    async def restore_reservations(self, server: Any, **kw: Any) -> None:
        return None

    async def remove_reservation(self, server: Any, *, scope_id: str, mac_address: str) -> None:
        self._op(server, "remove_reservation")
        self.scopes(server.name)[scope_id]["reservations"].pop(mac_address.lower(), None)

    async def read_scope_state(self, server: Any, scope_id: str) -> dict[str, Any]:
        self._op(server, "read")
        sc = self.scopes(server.name).get(scope_id)
        if sc is None:
            return {"present": False}
        return {
            "present": True,
            "lease": 86400,
            "state": "Active" if sc["active"] else "InActive",
            "exclusions": list(sc["exclusions"]),
            "kept": copy.deepcopy({k: v for k, v in sc.items() if k != "reservations"}),
        }

    async def restore_scope_state(self, server: Any, *, scope_id: str, state: Any) -> None:
        self._op(server, "restore")
        scopes = self.scopes(server.name)
        if not state["present"]:
            scopes.pop(scope_id, None)
            return
        scopes[scope_id].update(state["kept"])


class _Answer:
    def __init__(self, results: Any = None, **kw: Any) -> None:
        self.status_code = 200
        self._body = {"status": "success", "results": results, **kw}

    def json(self) -> dict[str, Any]:
        return self._body


class Forti:
    """A FortiGate with one interface in ``cidr``, behind the real driver."""

    def __init__(self, address: str = "10.20.0.1", mask: str = "255.255.255.0") -> None:
        self.interfaces = [{"name": "port2", "ip": [address, mask]}]
        self.dhcp: dict[int, dict[str, Any]] = {}
        #: HTTP verbs that fail.
        self.fail: set[str] = set()

    def enabled(self) -> bool:
        return any(s.get("status") != "disable" for s in self.dhcp.values())

    def reservations(self) -> dict[str, str]:
        return {
            r["mac"].lower(): r["ip"]
            for s in self.dhcp.values()
            for r in s.get("reserved-address") or []
        }

    async def __aenter__(self) -> Forti:
        return self

    async def __aexit__(self, *exc: Any) -> bool:
        return False

    def _op(self, verb: str) -> None:
        if verb in self.fail:
            raise httpx.ConnectError(f"{verb} failed on the FortiGate")

    async def get(self, path: str, params: Any = None) -> _Answer:
        self._op("get")
        if path.endswith("/interface"):
            return _Answer(copy.deepcopy(self.interfaces))
        return _Answer(copy.deepcopy(list(self.dhcp.values())))

    async def post(self, path: str, json: Any = None) -> _Answer:
        self._op("post")
        mkey = len(self.dhcp) + 1
        self.dhcp[mkey] = {**copy.deepcopy(json), "id": mkey}
        return _Answer(mkey=mkey)

    async def put(self, path: str, json: Any = None) -> _Answer:
        self._op("put")
        mkey = int(path.rsplit("/", 1)[1])
        self.dhcp[mkey] = {**copy.deepcopy(json), "id": mkey}
        return _Answer(mkey=mkey)

    async def delete(self, path: str, params: Any = None) -> _Answer:
        self._op("delete")
        return _Answer()


def install(monkeypatch: Any, windows: Windows, forti: Forti) -> None:
    from app.services.cutover import leases, readiness, switch
    from app.services.dhcp import windows_writethrough as wt

    def _driver(name: str) -> Any:
        return windows if name == "windows_dhcp" else real_get_driver(name)

    monkeypatch.setattr(wt, "get_driver", _driver)
    if importlib.util.find_spec("app.services.dhcp.server_write"):
        monkeypatch.setattr("app.services.dhcp.server_write.get_driver", _driver)
    monkeypatch.setattr(switch, "WindowsDHCPReadOnlyDriver", lambda: windows)
    monkeypatch.setattr(leases, "WindowsDHCPReadOnlyDriver", lambda: windows)
    monkeypatch.setattr(readiness, "get_dhcp_driver", lambda _d: windows)
    monkeypatch.setattr(FortiGateDHCPDriver, "_client", lambda self, server, creds: forti)
