---
layout: default
title: DHCP Drivers
---

# DHCP Driver Specification

DHCP drivers are the backend-specific layer that turns SpatiumDDI's internal DHCP model into operations on real DHCP servers. The service layer only ever speaks to [`DHCPDriver`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dhcp/base.py) (CLAUDE.md non-negotiable #10) — no Kea / PowerShell specifics leak above this line.

The driver registry ([`registry.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dhcp/registry.py)) classifies drivers along two axes:

| Axis | Values | What it means |
|---|---|---|
| `AGENTLESS_DRIVERS` | `windows_dhcp`, `fortigate` | Driver runs from the control plane. No co-located agent, no `ConfigBundle` long-poll. |
| `READ_ONLY_DRIVERS` | `windows_dhcp` | No bundle push: config push / reload / restart raise `NotImplementedError`. Lease and scope reads plus per-object writes (scope, reservation, exclusion) go over WinRM through the write-through path. |
| `CLOUD_DHCP_DRIVERS` | `fortigate` | Agentless **and** write-capable: pushes whole-scope config to a provider REST API. `is_cloud()` gates the write-through + port defaults. |

All other drivers (currently just `kea`) are agented: the control plane renders a `ConfigBundle`, hash-keyed by SHA-256 ETag, and the co-located `spatium-dhcp-agent` long-polls `/config` to pick up changes.

---

## 1. Driver shapes

Today's drivers split into three shapes (Kea agented; Windows agentless with per-object WinRM write-through; FortiGate agentless with whole-scope REST push):

<p align="center">
  <img src="../assets/diagrams/dhcp-driver-shapes.svg" alt="DHCP driver shapes — agented vs agentless, and how writes reach each" width="900"/>
</p>

The abstract base (`DHCPDriver`) has methods for both halves. Windows DHCP implements the read methods plus per-object writes (`apply_scope`, `apply_reservation(s)`, `apply_exclusion(s)`, driven by `services/dhcp/windows_writethrough.py`), and stubs the bundle-push methods `apply_config` / `reload` / `restart` / `validate_config` to raise; the API layer consults `READ_ONLY_DRIVERS` before offering bundle-push / config-sync endpoints. Cloud agentless drivers (FortiGate) are write-capable but push the **whole scope object** synchronously over a REST API instead of rendering a daemon config bundle — see §5.

---

## 2. Abstract base class

Key methods on [`DHCPDriver`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dhcp/base.py):

```python
class DHCPDriver(ABC):
    name: str = "abstract"

    # Rendering (agented drivers).
    @abstractmethod
    def render_config(self, bundle: ConfigBundle) -> str: ...

    # Applying on the server host (agent-side).
    @abstractmethod
    async def apply_config(self, server: Any, bundle: ConfigBundle) -> None: ...
    @abstractmethod
    async def reload(self, server: Any) -> None: ...
    @abstractmethod
    async def restart(self, server: Any) -> None: ...
    @abstractmethod
    def validate_config(self, bundle: ConfigBundle) -> tuple[bool, list[str]]: ...

    # Reads.
    @abstractmethod
    async def get_leases(self, server: Any) -> list[dict[str, Any]]: ...
    @abstractmethod
    async def health_check(self, server: Any) -> tuple[bool, str]: ...
    @abstractmethod
    def capabilities(self) -> dict[str, Any]: ...

    # Optional per-object write APIs (Windows DHCP today). The default
    # batch impls below loop over the singular methods, which only the
    # Windows driver overrides; non-Windows drivers raise NotImplementedError.
    async def apply_reservations(self, server: Any, *,
                                 items: Sequence[ReservationItem]
                                 ) -> list[ReservationResult]: ...
    async def remove_reservations(self, server: Any, *,
                                  items: Sequence[RemoveReservationItem]
                                  ) -> list[ReservationResult]: ...
    async def apply_exclusions(self, server: Any, *,
                               items: Sequence[ExclusionItem]
                               ) -> list[ExclusionResult]: ...
```

Neutral data classes (`ScopeDef`, `PoolDef`, `StaticAssignmentDef`, `ClientClassDef`, `ConfigBundle`) are frozen dataclasses — hashing them gives the ETag that drives long-poll.

---

## 3. Kea driver (agented + write)

Located at [`app/drivers/dhcp/kea.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dhcp/kea.py). Agent image: [`agent/dhcp/`](https://github.com/spatiumnorth/spatiumddi/tree/main/agent/dhcp).

### Update strategy

| Operation | Mechanism | Notes |
|---|---|---|
| Full scope/pool/reservation push | `ConfigBundle` → agent fetches via long-poll → agent renders + writes `/etc/kea/kea-dhcp4.conf` → `kea-dhcp4 -T` on that file → `config-reload` over the Kea **unix control socket** | Incremental config — no daemon restart. |
| Validate | `kea-dhcp4 -T <file>` / `kea-dhcp6 -T <file>` in a separate process (30 s timeout) | Preflight, hook libraries loaded (`-t` skips them, #7209) — a config Kea rejects is never reloaded, and neither is one the check could not run on. It opens no socket, so it cannot tell that an address is not this host's. Not the `config-test` command: on Kea 3.0.3 it stops the HA listener from binding (#1447). |
| Read leases | Agent tails the **memfile lease CSV** (`/var/lib/kea/kea-leases4.csv`) | Not the `lease_cmds` HTTP API. The hook is still loaded (HA depends on it), but leases reach the control plane by CSV tail → `POST /dhcp/agents/lease-events`. |
| HA state | `status-get` on the DHCPv4 unix socket, every ~15 s | Drives the live HA pill in the UI. DHCPv4 only — HA is not rendered into `Dhcp6`. |
| Metrics | `statistic-get-all` on the unix socket, every ~60 s | Deltas of the `pkt4-*` counters. |

**There is no HTTP Control Agent.** `kea-ctrl-agent` was removed in #637: Kea 3.0 deprecates it, and SpatiumDDI never spoke to it. Everything above rides the **unix control sockets** (`/run/kea/kea4-ctrl-socket`, `/run/kea/kea6-ctrl-socket`) via `agent/dhcp/spatium_dhcp_agent/kea_ctrl.py`. `:8000` is the HA hook's peer-to-peer listener and is now the only TCP port the image exposes.

Note also that the backend's `KeaDriver.apply_config()` / `reload()` / `get_leases()` are **no-ops** — the backend renders config only for the ETag / audit / shape-validation path. The renderer that actually feeds the daemon is the agent's `render_kea.py`. Two renderers exist; the agent one is the load-bearing one.

The agent drives Kea by:

1. Rendering the config bundle into Kea JSON (`Dhcp4` for IPv4, `Dhcp6` for IPv6 — address-family split on `DHCPScope.address_family`).
2. Running `kea-dhcp4 -T` / `kea-dhcp6 -T` on the written file to catch validation errors *before* touching the live config. Exit 1 is a rejection; a check that cannot run (missing binary, timeout, crash) fails the apply in the `validate` phase rather than passing it.
3. Calling `config-reload`, which re-reads the file without dropping in-flight leases.

### Option 82 client-class match (#54)

`DHCPDriver.compile_relay_match(RelayMatchSpec)` turns the neutral spec
(`drivers/dhcp/base.py`: `RelayMatchCondition` carries bytes, never text) into
the backend's class test; `relay_match_support` says whether the backend can
carry it. Kea compiles each condition to one parenthesised term, joined by
` and ` / ` or ` in the operator's order (`N` the sub-option, `0xH` the
uppercase hex of the value, `L` its byte length):

| op | Kea term |
|---|---|
| exists | `relay4[N].exists` |
| not_exists | `not relay4[N].exists` |
| equals | `relay4[N].hex == 0xH` |
| not_equals | `(relay4[N].exists and not (relay4[N].hex == 0xH))` |
| starts_with | `substring(relay4[N].hex, 0, L) == 0xH` |
| ends_with | `substring(relay4[N].hex, -L, all) == 0xH` |
| slice | `substring(relay4[N].hex, OFFSET, L) == 0xH` |

No operator character reaches the expression: the output is built from
`[a-z0-9A-F[]().,= -]`. Measured on kea-dhcp4 3.0.3: `relay4[N]` takes a number
only (`relay4[circuit-id]` is a parse error) in 0-255; `0x` with no digits fails
the whole config; a `'` in a quoted string cannot be escaped; a missing
sub-option reads as an empty string. `ends_with` and `slice` were run against a
live Kea (relayed DORA, pools restricted to the classes): a matching value
selects the pool, and a different value, a sub-option shorter than the value
(or than offset plus length) and a request with no option 82 do not match,
without error. `backend/tests/fixtures/relay_match_golden.json` holds the
compiled tests; `agent/dhcp/tests/test_relay_match_kea_live.py` runs each
through `kea-dhcp4 -t` where Kea is installed.

Windows DHCP: `capabilities()["relay_agent_match"]` is `False` and the API
refuses the spec for a group with no Kea server. `relay_match_support`
documents the seam for a later write-through: sub-options 1 / 2 / 6 map to
`Add-DhcpServerv4Policy -CircuitId` / `-RemoteId` / `-SubscriberId`, equals /
not_equals to `EQ` / `NE`, starts_with / ends_with to a trailing / leading `*`,
and `combine` to `-Condition AND|OR`. `exists`, `slice` and other
sub-options have no cmdlet form.

### Kea version (#5054)

The Alpine `dhcp-kea` image runs **Kea 3.2.1**, pinned to exactly `3.2.1-r1` from the Alpine v3.25/main package branch (alpine 3.24 only ships 3.0.3). 3.2 is the first release whose raw (LPF) socket drops frames that arrive 802.1Q-tagged (ISC ChangeLog 2448), so a NIC no longer answers requests meant for its VLANs. The rendered configuration, the hook libraries, the control sockets, the memfile CSV and every command the agent sends (`config-reload`, `status-get`, `statistic-get-all`, `lease4-get-page`, `config-get`) were re-checked against 3.2.1 with no change needed; `kea-ctrl-agent`, which 3.2 removes, was already not installed. The UBI image builds the same Kea 3.2.1 from ISC's source tarball (sha256 and OpenPGP signature checked).

### Socket event handler (#6224)

The image's entrypoint starts `kea-dhcp4` and `kea-dhcp6` with `KEA_EVENT_HANDLER_TYPE=poll`. With Kea's default, `select`, taking down or deleting an interface Kea holds a raw socket on makes `kea-dhcp4` use a whole CPU core, also after the link is back, until a request arrives on that interface or Kea reloads. With `poll`, Kea logs one `DHCP_IFACE_SOCKET_ERROR ... Network is down` line for the interface and stays idle. A value already set on the container wins, so `KEA_EVENT_HANDLER_TYPE=select` restores Kea's default. The variable is not in Kea's documentation: the image build fails if Kea stops reading it, and `make kea-link-down-check` measures the image. Reported upstream as [ISC work item 5000](https://gitlab.isc.org/isc-projects/kea/-/work_items/5000); the variable can go once a Kea release carries the fix.

### Kea 3.0 path restrictions

Kea 3.0 (CVE-2025-32801/2/3) refuses to start if hook libraries, unix control sockets, lease files or log files sit outside its **compiled-in default directories**. Enforcement is a literal string compare of the config path's parent — there is no `realpath()`, so even `/var/run/kea` vs `/run/kea` fails. Alpine builds Kea with `-Dprefix=/usr -Dlocalstatedir=/var -Drunstatedir=/run`, so the enforced defaults are `/usr/lib/kea/hooks`, `/run/kea`, `/var/lib/kea`, `/var/log/kea` — **exactly** SpatiumDDI's existing layout, which is why the 2.6 → 3.0 jump needed no config changes. Do not relocate any of them. Verify with `kea-dhcp4 -W` ("Hooks directory") and `kea-dhcp4 -T <conf>`.

The IPv6 path renders a `Dhcp6` tree in parallel to `Dhcp4`. Dhcp6 option-name translation lands via `_KEA_OPTION_NAMES_V6` in both `backend/app/drivers/dhcp/kea.py` and the agent's `render_kea._options_from_mapping_v6`; v4-only options (`routers`, `broadcast-address`, `mtu`, `time-offset`, tftp-*) are dropped from v6 scopes with a warning.

**Direct DHCPv6 clients (#5063).** Kea selects an unrelayed DHCPv6 client's subnet by the interface the message arrived on (the client sends from a link-local address, so there is no prefix to match, unlike DHCPv4). `render_kea._scope_to_subnet6` therefore writes `"interface": "<name>"` on a `subnet6` when exactly one host interface holds a global address (ULA included) inside the subnet's prefix, read from the same live `/proc/net/if_inet6` list as the #1140 unicast sockets. It writes none when no interface or more than one matches, when Kea's `interfaces-config` is an explicit list that omits the interface, or when the group is in relay socket mode (`dhcp_socket_type: udp`). A scope with relay addresses is bound too: Kea consults `interface` only for a message that carries no relay link-address, so relayed selection is unchanged. `interfaces-config` entries of the form `iface/addr` count as listening on `iface`. The address list is host state, so a change re-renders through `sync._recheck_v6_unicast`, not through the bundle ETag.

**Sockets that do not open at once (#6330).** kea-dhcp6 binds each interface's link-local address, and the kernel refuses that bind while duplicate address detection is still running, about 1-2 s after the link comes up with default settings. Kea tries once unless told otherwise, so `render_kea` adds `service-sockets-max-retries: 5` and `service-sockets-retry-wait-time: 2000` to `Dhcp6.interfaces-config` whenever there is a v6 scope. Kea retries on a timer, opens only what is still missing, and serves and answers its control socket meanwhile; `status-get` reports `sockets.status` as `retrying`, then `ready` or `failed`. `service-sockets-require-all` stays off, so after the last try kea-dhcp6 logs `DHCP6_OPEN_SOCKETS_FAILED` and runs on with the sockets it has. An interface that stays down, or whose link-local address fails duplicate address detection, therefore draws 6 `DHCPSRV_OPEN_SOCKET_FAIL` warnings per configuration load. Two cases draw no retry, because Kea sees no error: an interface with no link-local address at all, and an interface added after the load (it is opened at the next reload, or by a retry series that is still running). DHCPv4 needs none of this: an IPv4 address can be bound as soon as it is there.

### Subnet ids and leases (#6867)

Kea files every lease and host reservation under a numeric subnet id, and a subnet with a new id is a new subnet to it: no lease it gave out counts, renewals are NAKed, and the old leases block their addresses until they end.

- The id is stored on the scope (`dhcp_scope.kea_subnet_id`) and sent in the bundle as each scope's `kea_subnet_id`. It stays when the subnet's CIDR changes: resize, merge (the surviving scope's id) and split (the child that takes the scope). Clients keep their address and take the new netmask at their next renewal.
- A new scope gets the number the agent would make from its CIDR (the first four bytes of its SHA-256), or the next free one among the group's scopes of that address family. A scope created where one in the Trash stood takes that one's number. A scope deleted permanently leaves no number behind, so one created in its place on a resized subnet gets a new one. Every member of a group is sent the same number, which an HA pair needs.
- The upgrade filled the column with the number the agent already made, so no id changed in Kea. A row with no number (written by an older release during a rolling upgrade, or loaded from an older backup by a selective restore) is sent none and gets it stored before its CIDR changes. Where another scope of the group already holds that number, it is sent, and later keeps, the next free one.
- An agent sent no `kea_subnet_id` (an older control plane, or a bundle cached from one) makes the number from the CIDR. An agent older than the field ignores it and does the same, so **upgrade the agents before you resize a subnet**: a resize under an older agent makes Kea forget that subnet's leases, upgrading the agent afterwards changes the id back and forgets the leases given since, and an HA pair with one member on each release would file one subnet under two ids.

### Wire shape from control plane → renderer

The HTTP envelope returned by `GET /api/v1/dhcp/agents/config` is:

```json
{
  "server_id": "<uuid>",
  "etag": "sha256:…",
  "bundle": {
    "server_name": "…",
    "driver": "kea",
    "roles": [...],
    "server": { "interfaces": ["*"], "dhcp_socket_type": "raw",
                "kea_thread_pool_size": 1, "kea_packet_logging": true,
                "relay_info_retention": true },
    "scopes": [
      {
        "subnet_cidr": "10.0.0.0/24",
        "lease_time": 3600,
        "options": {…},
        "pools": [{"start_ip": "...", "end_ip": "...", "pool_type": "dynamic"}, …],
        "statics": [{"ip_address": "...", "mac_address": "...", "hostname": "..."}, …],
        "ddns_enabled": false
      }, …
    ],
    "client_classes": [{"name": "...", "match_expression": "...", "options": {…}}, …],
    "failover": { ... } | null
  },
  "pending_ops": [...]
}
```

Shipped 2026.04.21-2: `render_kea.py:_scope_to_subnet` maps each wire scope to a Kea `subnet4` entry — `subnet_cidr` → `subnet`, `pools[start_ip,end_ip,pool_type]` → `{"pool": "start - end"}` (only `dynamic` pools are emitted; `excluded` / `reserved` are IPAM bookkeeping and must **not** become Kea lease pools), `statics[ip_address,mac_address,hostname]` → `reservations[ip-address,hw-address,hostname]`. Client-class `match_expression` → Kea `test`. Subnet `id` is derived deterministically from the CIDR via truncated SHA-256, so a config reload never orphans active leases by renumbering subnets.

**Socket type (issue #365).** The `server.dhcp_socket_type` field drives `Dhcp4.interfaces-config.dhcp-socket-type`. It is derived from the server group's `dhcp_socket_mode` in `services/dhcp/config_bundle.py` (`direct` → `raw`, `relay` → `udp`) and is part of `ConfigBundle.compute_etag()`, so flipping the mode shifts the ETag and the agent re-renders on its next long-poll. The default is `raw` (AF_PACKET) so Kea hears broadcast `DHCPDISCOVER`s from directly-attached clients; the agent's `render_kea.py` also falls back to `raw` when an older control plane omits the `server` block. `raw` needs `CAP_NET_RAW` (appliance DaemonSet + shipped compose Kea services grant it). DHCPv6 has no socket-type concept — the field applies to `Dhcp4` only.

**Packet path (issue #980).** Two more `server` fields, both rendered
explicitly rather than left to Kea's defaults, both folded into the ETag.

`kea_thread_pool_size` → `Dhcp4`/`Dhcp6` `multi-threading.thread-pool-size`.
Kea's own default is `0`, meaning one worker per CPU `hardware_concurrency()`
reports — the *machine's* count, with no regard for the container's cgroup
share. Verified against kea-dhcp4 3.0.3: a container limited to 0.20 CPU
starts ten workers, which then compete inside that cgroup with the single
thread draining the receive socket, and packets are lost in the kernel before
Kea reads them. The default is `1`; `0` restores Kea's auto-sizing. Note that
`enable-multi-threading` stays **true** — this is a resize, not a mode change,
because MT-off makes one thread both receive and process (measured 15,170
socket drops where a pool of one had none) and also flips host-reservation
lookup order.

Kea's HA hook does **not** keep independent HTTP pools by default:
`http-listener-threads` / `http-client-threads` default to `0`, which Kea
reads as *"same as `thread-pool-size`"*, not as an independent auto-size.
Measured by counting OS threads with the hook loaded — pool=1 gave 8 threads
and pool=8 gave 29, a delta of 21 for a pool delta of 7, i.e. three pools of
N. Left alone, the packet-path fix would have taken HA's peer HTTP
concurrency to 1 as a side effect, so `_ha_hook` now renders an explicit
`multi-threading` block pinning both to 4 (a decoupling constant, not a
tuned one — the HA threads do short LAN POSTs and never contend for the
receive thread). With it, the same measurement gives 14 threads at pool=1 and
21 at pool=8: a delta of exactly the core pool.

`kea_packet_logging` → when false, appends a `kea-dhcpN.packets` logger at
`WARN`, silencing `DHCP4_PACKET_RECEIVED` / `DHCP4_PACKET_SEND`. Default
true (today's behaviour); off is worth ~1.30x more packets served. The child
declares **no `output_options`** and inherits the parent's — verified against
kea-dhcp4 3.0.3: at DEBUG with no outputs of its own every packet line still
reached both stdout and the shipped file, and at WARN none did while the
parent's INFO lines kept flowing. Copying the parent's appenders also works
but puts a second `RollingFileAppender` on one path with its own rotation
state, so at 50 MB one renames the file while the other holds the old
descriptor. `kea-dhcpN.dhcpN` is deliberately never silenced: at INFO it
carries `DHCP4_OPEN_SOCKETS_FAILED`, `DHCP4_CONFIG_COMPLETE`,
`DHCP4_STARTED` and `DHCP4_MULTI_THREADING_INFO`, the last being the line
that confirms the pool size took effect.

Both also appear in the control-plane-side `KeaDriver.render_config`, which
backs the **Rendered config** tab. That render is a *preview*, not a copy of
the file the agent writes — it omits the control socket, hooks, timers,
expired-lease processing and the full logger block, and does not parse as a
Kea config on its own. What it does carry is the group tunables an operator
just set, which is the same rule `dhcp_socket_type` (#365) and
`cache-threshold` (#637) already follow: `thread-pool-size` renders in full,
and `kea_packet_logging` renders as the `kea-dhcpN.packets` severity
override alone (nothing when it is on). Full measurements:
[`DHCP.md` §4c](../features/DHCP.md).

**Relay agent information retention (#54).** When any Dhcp4 client class of
the group tests the relay agent information option (option 82), the bundle
sets `ConfigBundle.relay_info_retention`, the wire carries
`server.relay_info_retention: true`, and `render_kea.py` emits
`"stash-agent-options": true` and `"store-extended-info": true` at the
`Dhcp4` top level. Never in `Dhcp6`: `stash-agent-options` is a DHCPv4 key.

A class "tests option 82" when its `match_expression`, with Kea string
literals blanked, contains `relay4`, `option[82]` or
`option[dhcp-agent-options]` (`option_validation.relay_info_retention`).
Hand-written classes count, so a group that already restricted a pool to a
`relay4` test gets the keys on its first bundle after upgrade: one config
reload, after which its renewals stop being NAKed. A class built from a
structured match counts too, because it is stored compiled to
`match_expression`. `'relay4'` inside a string literal does not count, and
neither does an IPv6-only class.

Why both keys. A unicast renewal goes straight from the client to the
server, so the relay never sees it and it carries no option 82. The client
then no longer matches a `relay4[...]` class, and Kea NAKs a lease from a pool
restricted to that class. `stash-agent-options` makes Kea act as if the relay
information from the client's last relayed request were in the renewal, and
Kea only has that information if `store-extended-info` saved it on the lease.
Measured on kea-dhcp4 3.0.3, a relayed DORA with circuit-id `eth0/1:100` into
a pool restricted to `relay4[1].hex == 0x657468302F313A313030`, then a
unicast DHCPREQUEST without option 82:

| `stash-agent-options` | `store-extended-info` | Unicast renewal |
|---|---|---|
| off | off | DHCPNAK |
| on | off | DHCPNAK |
| off | on | DHCPNAK |
| on | on | DHCPACK |

With `store-extended-info` the memfile row's `user_context` column holds
`{ "ISC": { "relay-agent-info": { "sub-options": "0x010A…" } } }`, and Kea
keeps the values from the last request that carried option 82.

HA. The hot-standby partner gets that `user_context` with each lease update,
so it renews a lease the primary issued. Measured on a kea-dhcp4 3.0.3 pair
rendered by the agent: relayed DORA on the primary, primary stopped, standby
in `partner-down`, then a unicast renewal to the standby. The result was
DHCPACK with both keys and DHCPNAK without them.

ETag and upgrades. `relay_info_retention` is hashed into the ETag, and sent
on the wire, **only when true**, so a group with no option-82 class keeps its
ETag and its exact wire bundle across the upgrade. An agent older than #54
ignores the key: classes still match, and unicast renewals from a restricted
pool are NAKed as before. The Windows DHCP driver ignores it.

**Golden config check.** `agent/dhcp/tests/fixtures/kea_golden_dhcp4.json`
is what `render_kea` produces for `kea_golden_bundle.json`: relay4 classes,
pools restricted to them, both retention keys and the HA hook. The agent test
`test_render_kea_relay_retention.py` fails when the two disagree (regenerate
with `SPATIUM_UPDATE_GOLDEN=1`). `scripts/kea-config-check.sh` loads it with
`kea-dhcp4 -t` in a Kea image. `build-dhcp-images.yml` runs that against the
image each PR builds, and `make kea-config-check` builds the image from the
working tree and does the same (`KEA_IMAGE=<ref>` checks an existing image).
`build-ubi-images.yml` runs it against the UBI Kea image too (Kea 3.0.5
built from source), on image changes and on its weekly schedule. The golden
covers the agent's render only; the backend preview render
(`KeaDriver.render_config`) is checked by the backend tests, not by Kea.

### HA coordination

Kea's built-in `libdhcp_ha.so` hook handles pool coordination between paired servers. Under the group-centric data model (shipped 2026.04.21-2), SpatiumDDI treats a `DHCPServerGroup` with two or more Kea members as an implicit HA pair (a third or later member renders as a `backup` peer, #332) — HA tuning lives on the group, per-peer URLs live on each `DHCPServer.ha_peer_url`. There is no separate "failover channel" object any more.

**DHCPv4 only (#1238).** `render_kea` appends the HA hook to `Dhcp4["hooks-libraries"]` alone — the `Dhcp6` block loads only `libdhcp_lease_cmds.so` — and `HAStatusPoller` sends `status-get` to the DHCPv4 control socket alone. So the `failover` block coordinates DHCPv4 and nothing else: a DHCPv6 scope on the same group is served by each member independently, and `DHCPServer.ha_state` is the DHCPv4 daemon's state. The UI labels it `HA v4` and flags a v6 scope on a multi-Kea group. DHCPv6 HA is [#1258](https://github.com/spatiumnorth/spatiumddi/issues/1258).

- `_resolve_failover` in `backend/app/services/dhcp/config_bundle.py` walks the server's group. If the group has ≥ 2 Kea members and each has a non-empty `ha_peer_url`, it emits a `FailoverConfig` carrying the group's mode / heartbeat / max-response / max-ack / max-unacked tuning and both peers' URLs. Members are sorted by `id` so both peers render an identical `peers` array.
- The agent's `render_kea.py:_ha_hook()` injects `libdhcp_ha.so` alongside the always-loaded `libdhcp_lease_cmds.so` (the HA hook depends on it).
- **Peer URL hostname resolution** — Kea's HA hook parses peer URLs with Boost asio directly and only accepts IP literals, and it refuses the whole configuration for a name (`bad url ...: Failed to convert string to address`). `ha_peers.resolve_peer_urls` resolves hostnames agent-side (via the container's resolver — Docker DNS on compose, k8s DNS on Kubernetes) and never lets one through (#7209): a partner whose name does not resolve gets the last address it had (`<state_dir>/ha-peers.json`), else `192.0.2.1`, also when the last one is this server's own by now; this server's own URL takes its interface address (DNS only picks among its own addresses, never a loopback one). IPv4/v6 literals pass through unchanged. A restarted container keeps Kea's file and may come back with another address, so the entrypoint rewrites this server's own URL in it before the first Kea start (`ha_peers.mend_own_address`, only when the file's address is no longer one of the host's and the configured URL holds a name).
- **Peer IP drift self-healing** — `PeerResolveWatcher` (`agent/dhcp/spatium_dhcp_agent/peer_resolve.py`) runs as a 30 s background thread, resolves the peers of the last-applied bundle again and, when the result differs from the addresses in Kea's file, triggers the renderer + reload via the agent's existing apply pipeline. A change also ends the backoff of a refused configuration. A name that stops resolving keeps its last address, so a brief DNS outage doesn't thrash reloads. The chart's and `k8s/dhcp`'s headless Services set `publishNotReadyAddresses`, so a pod that is starting finds itself and its partner.
- **Port topology** — Kea 3.0's HA hook spins up its own `CmdHttpListener` bound to the `this-server` peer URL to receive peer-to-peer traffic. The Kea image runs no `kea-ctrl-agent`, so `:8000` is the only TCP port it uses:
  - `:8000` — HA hook peer-to-peer HTTP (the URL advertised to the partner); HTTPS with client certificates once the group's peer credential is active (see *HA peer authentication* below).
- Each peer's `this-server-name` is derived from its `DHCPServer.name`; the `peers` array carries both entries with roles `primary` + (`standby` in hot-standby / `secondary` in load-balancing). The name Kea is given is the server's own wherever Kea can take it. Where it cannot, `ha_members.kea_peer_names` derives one (#6272): space, tab and newline are trimmed from the ends (Kea trims them from `this-server-name` but not from `peers`, so the two no longer match), characters above U+00FF (refused by Kea's config parser in the `\uXXXX` form the agent writes) are left out, as are inner newlines and, in a name already being derived, apostrophes (neither can be written inside `member('HA_<name>')`; an otherwise usable name keeps its apostrophe, because renaming a working pair interrupts it while only one member has the new name), and the first 8 characters of the server id are appended when a character was left out, nothing was left, or two members would share a name. It is resolved in the control plane, so both members get the same names whatever their agent versions.
- Agent-side `HAStatusPoller` (`agent/dhcp/spatium_dhcp_agent/ha_status.py`) calls `status-get` on the Kea unix socket every ~15 s and POSTs the state to the control plane — drives the live HA pill in the UI. Kea 2.6 moved HA state into the generic `status-get` response under `arguments.high-availability[]`; the poller also accepts pre-2.6 `ha-status-get` shapes for forward-compat.
- **Bootstrap reload** — on agent startup the entrypoint launches `kea-dhcp4` in the background with the Dockerfile-baked config, then the agent re-renders the cached bundle and issues `config-reload` with up to 15 s of retry so Kea picks up HA even on cold starts where the control socket isn't live yet.
- **Daemon supervision** — `kea-dhcp4` and `kea-dhcp6` (and `radvd` when `RADVD_MANAGED=1`) run under per-daemon supervise loops in the container entrypoint. Each loop scrubs stale `/run/kea/*.pid` files before every launch (Kea only removes its own PID on GRACEFUL shutdown, so SIGKILL / hard crash / mid-init SIGTERM leaves the file behind and `createPIDFile` refuses to start with `DHCP4_ALREADY_RUNNING`), restarts the daemon on transient crashes (e.g. the Docker bridge-attach race that intermittently fails HA-hook bind with "Address not available" right after a container restart), and trips a 5-in-30s crash-loop guard so a truly broken config surfaces instead of looping forever. SIGTERM handlers inside each loop forward to the live daemon AND flip a stopping flag so we don't restart during container shutdown.
- **Incremental subnet apply (#3790)** — a scope create / delete / restore or a pool or reservation edit no longer reloads Kea. The image carries the `subnet_cmds` and `host_cmds` hooks (`libdhcp_subnet_cmds.so`, `libdhcp_host_cmds.so`); `render_kea` loads them when the files exist and the agent then advertises the `kea-incremental-subnets` capability. `agent/dhcp/spatium_dhcp_agent/incremental.py` diffs the Dhcp4 document the daemon last confirmed against the new one. When ONLY `subnet4` entries differ, `SyncLoop._try_incremental` runs, in this order, `subnet4-del`, `reservation-del`, `subnet4-update`, `subnet4-add`, `reservation-add` (`operation-target: memory`; Kea refuses reservations inside a subnet body, so hosts always go through `reservation-*`), verifies `subnet4-list` against the expected ids, and has already written the same document to disk so a restart loads what the daemon runs. Anything else (global options, classes, HA block, hooks, TLS files) reloads in full, as does any command failure, a daemon that does not list the commands, or a daemon whose subnets are not the ones the agent last applied; the reload reads the whole document, so nothing stays half-applied. Only the control plane's own bundles go incremental: a revert or a host re-render always reloads. Load-balancing groups, groups of more than two members and DHCPv6 keep the full reload.
  - **Pair ordering.** A member only ever carries subnets its partner also has, or the partner rejects its lease updates and, after `max-rejected-lease-updates` (10), both members go to TERMINATED. Each agent reports `applied_subnet_ids` on its heartbeat (`DHCPServer.applied_subnet_ids`); the bundle's `incremental` block gives a hot-standby member its role and its partner's set, and the agent applies the rule to the rendered document (`incremental.apply_ordering`): the standby carries desired + what the primary has, the primary carries desired limited to what the standby has. An add reaches the standby first, a delete the primary first; the partner's report wakes the group, so each step follows the previous within a poll. The block is sent only when both members advertise the capability; otherwise the bundle has no block and both reload in full. A primary's list also holds the ids it reported itself, so it never gives up a subnet it serves, for instance when a server with an empty or old set is moved into its group (#7221). For a partner that has not heartbeated (`agent_last_seen`) for two minutes the list is `null`, so the member left takes every change, unless that member itself reported a live pair in the last two minutes (`ha_state` of `hot-standby`, `ready`, `syncing`, `partner-in-maintenance` or `in-maintenance`): then only the partner's agent is silent, its Kea still takes lease updates, and the list stays. An agent from before #7209 whose peer URLs hold names does not get that `null` either (it would render a name that is gone). A standby never waits to add a subnet, only a primary does; a primary's Kea goes to `partner-down` after `max-response-delay` without clients, a standby's can stay `hot-standby` until clients go unanswered. A partner that refused its new configuration and runs on with the old one can still lack a subnet the other has. `max-rejected-lease-updates` is left at Kea's default.
  - **Upgrade.** The first apply after an agent upgrade adds the two hooks to the document, which is a non-subnet change and reloads in full: one HA disturbance per member, so upgrade the standby, then the primary.
- The driver does **not** replicate leases itself — Kea's hook talks directly to the peer's HA listener. SpatiumDDI just renders the config.

**Load-balancing pool split (#6262).** `libdhcp_ha.so` adds the class `HA_<server name>` of the server responsible for a query, by the client's hash, in `buffer4_receive`, so before any other class is evaluated; it does not divide the pools. `render_kea._split_pools_for_load_balancing` cuts each dynamic `subnet4` pool into slices that go to the two servers in turn (`_ha_pool_slices`: width = the smallest power of two that needs at most 16 slices, borders on multiples of the width, totals within one address of each other), one rendered pool per run. Pools arrive with excluded ranges already cut out, so a part can be one address: the single addresses of one subnet and class restriction take turns within each aligned block of 16 (the block number's bit parity says who begins), larger odd-sized parts give their extra address by the bit parity of their start, and the topmost of the leading server's odd addresses change hands until the totals over all those pools differ by at most one (`_ha_odd_owners`, #6410). One address in all stays whole. Two halves are not enough: the iterative allocator fills a shared pool from the low end, so a running pair's leases sit in one half. An unrestricted pool's slices carry `client-classes: ["HA_<server>", "SPATIUM_HA_REQUEST"]` (a pool's classes are alternatives); `SPATIUM_HA_REQUEST` is `pkt4.msgtype == 3`. A restricted pool's slices carry one class per server testing `member('<class>') and (member('HA_<server>') or member('SPATIUM_HA_REQUEST'))`. The request class is what keeps existing leases: without it Kea NAKed 252 of 500 renewals after the split (measured on a kea-dhcp4 3.2.1 pair), because a lease lies in the other server's slices as often as not. The control-plane preview (`KeaDriver.render_config`) renders neither HA nor the split.

### HA peer authentication

The HA hook's dedicated listener (`:8000`) accepts HA commands — `lease4-update`, `lease4-del`, `dhcp-disable`, `ha-sync-complete-notify` and the rest — so only the group's own peers should be able to talk to it. Kea HA peers authenticate to each other with a generated per-group credential.

- **What it is.** Each `DHCPServerGroup` holds `ha_peer_credential_encrypted`: a Fernet-encrypted JSON object with a CA certificate, one peer certificate signed by it (EKU `serverAuth` + `clientAuth`, no expiry) and that certificate's private key. The CA's own private key is discarded once the peer certificate is signed, so no further certificate the group would accept can be minted. Generated on insert by a `before_insert` listener on the model (every path that creates a group — API, agent registration, importers — gets one), backfilled for existing groups by migration `c8e1f5a92d47`, and replaced by `POST /api/v1/dhcp/server-groups/{id}/ha-peer-credential/rotate` (superadmin, audited without the value). The API returns only `ha_peer_credential_set` and `ha_peer_auth_active`; the copilot's `list_dhcp_server_groups` returns only the first. Code: `backend/app/services/dhcp/ha_peer_auth.py`.
- **How Kea uses it.** The bundle carries it as `failover.tls` (`{ca_pem, cert_pem, key_pem}`), which is part of the ETag, so a rotation reaches every member. The agent (`agent/dhcp/spatium_dhcp_agent/ha_tls.py`) writes the three PEMs to `<state_dir>/ha-tls/` at mode 0600 before writing the Kea config, and `_ha_hook()` renders `trust-anchor` / `cert-file` / `key-file`, `require-client-certs: true` and `restrict-commands: true`, with both peer URLs switched to `https`. Kea builds a TLS **server** context for this server's own peer entry (requiring a client certificate when `require-client-certs` is true) and a TLS **client** context, which always verifies the server, for every other entry. It checks the chain against the trust anchor and does no hostname matching, so the one shared certificate authenticates either peer to the other. A client with no certificate gets a TLS `certificate required` alert; one with a certificate from another group gets `unknown ca`. Verified against kea-dhcp4 3.0.3.
- **Why not `basic-auth-user`.** The peer entries accept `basic-auth-user` / `basic-auth-password`, but in Kea 3.0 those only make the hook add an `Authorization` header to the requests it **sends**. The dedicated listener never checks one: the server-side auth config (`CmdResponseCreator::http_auth_config_`) is left unset by the HA hook, as the comment in `src/lib/config/cmd_response_creator.h` says. A password would be sent and ignored, so TLS client certificates are the only thing the listener enforces.
- **Listener address.** Kea binds the dedicated listener to the IP in this server's own peer URL (it does not accept `0.0.0.0` or a hostname there; `ha_peers` resolves names first). On a chart server with `hostNetwork: true` that is the node address the partner dials, so no separate bind setting is needed.
- **Rollout across agent versions.** Kea cannot run the listener with optional TLS: a TLS listener refuses a plaintext peer, and a plaintext listener refuses a TLS one. A pair where one member had switched and the other had not would stop syncing leases for the length of the upgrade. So the control plane renders the credential only when **every** Kea member of the group advertises the `ha_peer_tls` capability. Agents send `capabilities` on register and on every heartbeat, stored in `DHCPServer.agent_capabilities`; a heartbeat without the field (an older agent) records `[]`. While any member runs an older agent, every member's bundle keeps the previous plaintext HA config; when the last member reports the capability, both members' bundles change and the group's wake channel is published so the partner's long-poll returns at once. The two members re-render within seconds of each other; the HA connection drops for that window and recovers well inside `max-response-delay`. A node rolled back to an older agent closes the gate again on its next heartbeat. The alternative, a release whose listener accepted unauthenticated requests for one cycle, is not available: Kea has no listener mode that accepts both. The gate and the credential are read from the database on every long-poll pass, not from the ORM objects the long-poll's session already holds, which a wake does not refresh; otherwise the parked partner would keep its old bundle until its long-poll timed out. A new agent talking to a control plane that predates the field gets a 422 naming `capabilities`, drops the field and retries, as it does for `spool`, and offers it again every 10 minutes: an agent that started against an older api pod part-way through a rolling upgrade keeps its token and never re-registers, so a permanent drop would keep the gate shut until the agent restarted.
- **Scope mirroring** is automatic under the group-centric model: scopes / pools / statics / client classes live on the group, and every member of the group renders the same Kea config. Operators configure scopes once, both peers serve them.

### Agent bootstrap

Identical pattern to the DNS agent ([`DNS_AGENT.md`](../deployment/DNS_AGENT.md)):

1. Agent starts with `SPATIUM_AGENT_KEY` (PSK) in its environment; the control plane validates it against its own `DHCP_AGENT_KEY`.
2. Calls `POST /api/v1/dhcp/agents/register` with the PSK in the `X-DHCP-Agent-Key` header → receives a per-server rotating JWT (`agent_token`).
3. Long-polls `GET /api/v1/dhcp/agents/config` with the JWT and an `If-None-Match` ETag.
4. On 401 or 404, re-bootstraps from the PSK.
5. Caches the last-good bundle under `/var/lib/spatium-dhcp-agent/`.

---

## 4. Windows DHCP driver (agentless, WinRM)

Located at [`app/drivers/dhcp/windows.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dhcp/windows.py). Class: `WindowsDHCPReadOnlyDriver` (the name is historical: the driver writes to the server).

### Capabilities

| Operation | Status | How |
|---|---|---|
| `get_leases` | ✅ | `Get-DhcpServerv4Scope` → `Get-DhcpServerv4Lease` per scope via WinRM. |
| `get_scope_leases` | ✅ | `Get-DhcpServerv4Lease -ScopeId` for one scope, for the cutover's lease handover (#6193). |
| `get_scopes` | ✅ | `Get-DhcpServerv4Scope` + options + exclusions + reservations in one PowerShell call, JSON-serialised back. |
| `get_server_options` | ✅ | `Get-DhcpServerv4OptionValue` with neither `-ScopeId` nor `-ReservedIP`: the options of the whole server (#6987). Used by the import and the cutover parity check only; the sync stores scope options, so a server option is never written back as a scope option. `ok` false means the read failed, not "no options". |
| `apply_scope` / `remove_scope` | ✅ | `Add-DhcpServerv4Scope` / `Remove-DhcpServerv4Scope`. Called per-object from the API — not via a bundle push. |
| `apply_reservation` / `remove_reservation` | ✅ | `Add-DhcpServerv4Reservation` / `Remove-DhcpServerv4Reservation`. |
| `apply_exclusion` / `remove_exclusion` | ✅ | `Add-DhcpServerv4ExclusionRange` / `Remove-DhcpServerv4ExclusionRange`. |
| `get_failover_relationships` | ✅ | `Get-DhcpServerv4Failover` — read-only (#1110). `ok` false means the read failed, not "no relationships". |
| `probe_scopes` | ✅ | Live presence / state / range of given scopes + the server's relationships, in one round trip — what the write-through plans from (#1110). |
| Failover relationship management | ✅ | Create / change / delete relationships, add / remove their scopes and replicate (`Add-/Set-/Remove-DhcpServerv4Failover`, `Add-/Remove-DhcpServerv4FailoverScope`, `Invoke-DhcpServerv4FailoverReplication`; #1110 Phase 2, see Managing relationships below). |
| `render_config` | ❌ | Raises `NotImplementedError`. Windows DHCP is cmdlet-driven, not config-file-driven. |
| `apply_config` / `reload` / `restart` / `validate_config` | ❌ | Raise `NotImplementedError`. |

**Scope options Windows keeps for itself.** Option 51 is how Windows stores `-LeaseDuration`: it is written only through the scope's lease time, and is never imported, set or removed as an option (#6178; an `opt-51` row from an earlier import is ignored and dropped by the next save or sync). Option 81 holds the scope's DNS dynamic-update settings and is never removed by a save. A scope Windows reports with a lease time of 0, or with an unlimited lease (which the lease time field cannot hold), keeps its stored value on sync, with a warning; saving it writes the stored value to Windows. A scope imported in that state gets 86400 seconds, with a warning. Option values are written with `-Force`, so Windows does not query DNS server addresses before accepting them (#6173).

The `/sync` endpoint (bundle push) rejects this driver (it is listed in `READ_ONLY_DRIVERS`, which means "no config push"; the API reports it as `is_read_only`); the `/{server_id}/sync-leases` endpoint and per-object CRUD drive all writes instead.

### Credentials

Stored on `DHCPServer.credentials_encrypted` as a Fernet-encrypted JSON dict:

```json
{
  "username": "CORP\\spatium-dhcp",
  "password": "…",
  "winrm_port": 5985,
  "transport": "ntlm",
  "use_tls": false,
  "verify_tls": false
}
```

The service account needs to be in the Windows `DHCP Users` local group (reads only; Windows refuses its writes) or `DHCP Administrators` (for per-object writes). See [WINDOWS.md](../deployment/WINDOWS.md) for the account setup and WinRM configuration.

### PowerShell calls

The driver shells out to pre-built PowerShell strings with `$ErrorActionPreference = 'Stop'` and `ConvertTo-Json -Compress -Depth 3` for machine-readable output. An example — the lease pull:

```powershell
$scopes = Get-DhcpServerv4Scope | Where-Object { $_.State -eq 'Active' }
$all = @()
foreach ($s in $scopes) {
    $leases = Get-DhcpServerv4Lease -ScopeId $s.ScopeId -AllLeases
    foreach ($l in $leases) {
        $all += [PSCustomObject]@{
            ScopeId       = $s.ScopeId.ToString()
            IPAddress     = $l.IPAddress.ToString()
            ClientId      = $l.ClientId
            HostName      = $l.HostName
            AddressState  = $l.AddressState
            LeaseExpiryTime = if ($l.LeaseExpiryTime) { $l.LeaseExpiryTime.ToString('o') } else { $null }
        }
    }
}
$all | ConvertTo-Json -Compress -Depth 3
```

WinRM transport is `pywinrm` (`winrm.Session`), wrapped in `asyncio.to_thread` because `pywinrm` is synchronous. Transport, port, and TLS options come from the credential dict.

### Lease → IPAM mirror

Leases drive a scheduled Celery beat task ([`app.tasks.dhcp_pull_leases.auto_pull_dhcp_leases`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/tasks/dhcp_pull_leases.py)). Beat fires every 10 s; the task gates on `PlatformSettings.dhcp_pull_leases_enabled` / `dhcp_pull_leases_interval_seconds`, so the UI can change cadence without restarting beat. A pass claims the interval when it starts, and each server's pull holds a per-server advisory lock that the manual `sync-leases` shares, so two pulls of one server never run at once (#2262).

Per poll cycle:

1. Enumerate agentless DHCP servers.
2. For each, call `driver.get_leases(server)`.
3. Upsert into `DHCPLease` by `(server_id, ip_address)`.
4. If the lease's IP falls inside a known subnet, mirror it into `IPAddress` with `status="dhcp"` and `auto_from_lease=True`.
5. **Absence-delete** — any active `DHCPLease` row for this server whose IP didn't come back in the wire response is deleted along with its `auto_from_lease=True` IPAM mirror. The driver's `get_leases()` returns only currently-active leases, so absence means the server deleted it (admin purged / client released / etc.). `PullLeasesResult` gains `removed` + `ipam_revoked` counters; both flow into the scheduled-task audit row and the manual sync response. See [features/DHCP.md §15.3](../features/DHCP.md) for the rationale.
6. The time-based `dhcp_lease_cleanup` sweep still handles leases that drift past `expires_at` between polls. The two mechanisms overlap harmlessly.

### Scope reconcile (topology)

The same beat task runs a **topology** phase ahead of the lease phase, for any driver that implements `get_scopes` — which today means Windows DHCP alone. For each wire scope whose CIDR exactly matches an IPAM `Subnet.network` (no auto-create), the scope row is upserted and its pools + reservations are **diff-merged** against the wire. Reservations are keyed on MAC, pools on `(start, end)`; a MAC / range that is already tracked is updated in place, so **a reservation keeps its row id across polls**.

That id stability is load-bearing (#620). A reservation owns an `ip_address` mirror that back-links to it by id, so anything that re-creates the row (the pre-#620 reconciler Core-DELETEd and re-inserted every reservation, every poll) leaves the mirror pointing at a row Postgres has dropped — an address that is neither allocated nor free, and that deleting the reservation in the UI never frees, because the lookup keys on the *current* id. Merging also means an unchanged reservation is not written at all, which is what keeps the reconciler from re-publishing its DNS records on every tick.

Reservations found on the server are mirrored into IPAM exactly like UI-created ones (`status="static_dhcp"`), via the same `upsert_ipam_for_static` helper — a reservation is an allocation whoever made it, and an IPAM that doesn't show it is an IPAM that will hand the address out twice. The mirror upsert (and therefore the DNS re-sync it performs) fires only when the reservation's address or hostname actually moved, or when its mirror is missing or stale.

Three things the merge deliberately refuses to do:

* **Absence-delete against a wire it can't trust.** Absence normally means "deleted on the server" — the reservation is dropped, its mirror deleted and its DNS torn down. But `_PS_LIST_TOPOLOGY` enumerates options / exclusions / reservations inside per-list `try/catch` blocks, so a failure hands back an *empty array*, not an error. The driver therefore reports `pools_ok` / `statics_ok` alongside each list, and the reconciler also declines to delete when a wholly-empty list arrives while it tracks rows (the same call the lease path's zero-wire floor guard makes, #482). Both cases record a soft error on the sync result. The trade is deliberate: a stale reservation an operator can delete beats a reservation and its A record torn down on a blip.
* **Act on rows newer than its own information.** The wire is a snapshot taken before a multi-second WinRM round-trip. A reservation created or edited *after* that snapshot is judged against stale data, so it is skipped — otherwise a reservation created in the UI mid-poll is "absent from the wire" and gets deleted out from under the operator.
* **Write an address change row-by-row.** Renumbering reservations on the server (`A` takes `B`'s address) produces a wire whose end state is legal but whose intermediate states violate `uq_dhcp_static_scope_ip` — which would abort the poll, and keep aborting it, since the wire keeps reporting the same state. Movers are lifted out of that partial index (it is `WHERE deleted_at IS NULL`) inside the transaction, re-addressed, and put back.

`PullLeasesResult` reports `scopes_imported` / `scopes_refreshed` / `scopes_skipped_no_subnet` plus `pools_synced` / `statics_synced` (created **or changed**) and `pools_removed` / `statics_removed`. Because the merge is a diff, a steady-state poll reports zeros.

### Failover relationships and multi-member groups (#1110)

The group model — every member serves every scope — is what Kea HA makes true and what a pair of Windows servers makes true **only** where a failover relationship covers the scope. A relationship is a first-class named object with an explicit per-scope membership list; two servers being partners says nothing about whether a *given* scope is in their relationship, so it cannot be inferred from scope enumeration. Two Windows servers holding one scope without one hand out the same addresses, and nothing on either reports a problem.

**What is read.** The topology phase of the lease pull (`pull_leases._observe_topology`) runs `get_failover_relationships` alongside `get_scopes` and stores both, per server: `dhcp_failover_relationship` (one row per observing server and relationship name — both partners report it, each from its own side) and `dhcp_server_scope_state` (which scopes the server holds, keyed by CIDR, with range, exclusions and a configuration hash). Freshness is per server (`DHCPServer.scopes_observed_at` / `failover_observed_at`), so a poll that finds nothing changed writes one timestamp, not every row. A failed failover read keeps the last-known relationships and records `failover_error`; the read is skipped when `get_scopes` itself failed, since a third WinRM call to an unreachable server only adds another timeout.

**The classifier.** [`services/dhcp/windows_failover.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/services/dhcp/windows_failover.py) `classify_serving` is pure: given, per member, whether it holds the scope, its state and range, and the relationship covering the scope there, it returns a verdict — `single_server`, `failover`, `failover_one_sided` (partner outside the group), `split_scope` (disjoint effective ranges, no relationship), `uncoordinated` (overlapping ranges, no relationship: the outage), `unknown` (a holder's relationships could not be read) or `not_on_windows`. Two holders are a pair when both report a relationship of the same name covering the scope — the name is the evidence, so it needs no matching of `PartnerServer` against the host SpatiumDDI dials; a side whose partner positively names a *third* member rules the pairing out. The write-through feeds it a live probe; the poll, the REST views and the MCP tool feed it the stored rows.

**The write-through** ([`windows_writethrough.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/services/dhcp/windows_writethrough.py)), on a group with two or more Windows members:

- *Scope upsert* probes every member concurrently (a member that cannot be probed fails the write — its silence might mean it holds the scope), writes to the holders only with `apply_scope(create_if_missing=False)`, and refuses (422) activating a scope held by several members no relationship covers. The create guard is in the PowerShell, next to the write, so a plan made from a probe seconds old still cannot create what it did not intend.
- *A new scope* — one no member holds — goes to ONE member (`WindowsPlacement`, the scope-create body's `windows_placement`): created on one side of a failover relationship and then `add_failover_scopes`'d into it, so Windows copies it to the partner; or created on one named server alone. With no placement a group whose members share exactly one drivable relationship uses it; otherwise 422 listing the choices. A failed join removes the half-created scope before the 502 rolls the row back.
- *Scope delete* of a scope a failover pair in the group covers runs `remove_failover_scopes` on one side (deleting the partner's copy) and then `remove_scope` there — when that side can make the second hop. Otherwise, and whenever the partner is outside the group, 409 with the Windows step; other scopes are removed from their holders only.
- *Split scopes* — several holders, no relationship, disjoint effective ranges — are simulated before any write that could widen a holder's range (`_split_collapses`): a new range, or removing / moving an exclusion, is refused (422) when the holders' parts would then overlap. Adding an exclusion only narrows, so it needs no probe.
- *Reservations and exclusions* need no probe: `apply_reservation` / `apply_exclusion` check, in the same script, that the server holds the scope, and return `False` without writing when it does not. Only "no member holds it" is refused (409).
- **A covered scope is written to both partners**, because Windows failover syncs leases between partners but not configuration — option values, exclusions and reservations move only on `Invoke-DhcpServerv4FailoverReplication`. Writing one partner would leave the other stale at failover. Replication is an explicit operator action instead (below), for drift made in the DHCP console.
- **All or nothing (#6182).** Before a scope, reservation or exclusion write, every target is read (`read_scope_state` / `read_reservations` / `read_exclusions`); one that cannot answer stops the change before anything is written. When a write fails, each server written so far, the failed one included, is read again, put back where it differs and checked, and the 502 says what was undone and what could not be. This applies on a single-server group too. There is no audit row for a failed request: the answer and the `windows_dhcp_push_*` log lines are the record.

**Managing relationships (Phase 2).** [`windows_failover_manage.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/services/dhcp/windows_failover_manage.py) drives `create_` / `update_` / `delete_failover_relationship`, `add_` / `remove_failover_scopes` and `replicate_failover` on the driver — `Add-` / `Set-` / `Remove-DhcpServerv4Failover`, `Add-` / `Remove-DhcpServerv4FailoverScope`, `Invoke-DhcpServerv4FailoverReplication`. Imperative, not desired-state: each action runs one cmdlet, records what the server reports back into the observation rows and re-reads the partner best-effort; nothing reconciles Windows towards a stored copy.

- **The second hop.** Every one of these cmdlets acts on both partners from the one server it runs on, so the WinRM logon there must authenticate onward. Only `credssp` can (`SECOND_HOP_TRANSPORTS`); NTLM / Basic are network logons with nothing to delegate, and the image has no GSSAPI stack for Kerberos. `failover_management_blocker` decides from the stored credentials and the action is refused (422) before anything is sent. `requests-credssp` ships in the image for this — before #1110 the server form offered CredSSP while the library was missing, so choosing it failed every call.
- **Where it runs.** Create and add-scopes run on the member that HOLDS the scopes (Windows copies them to the partner, and refuses when the partner already has one — checked live first). Delete and remove-scope run on the member that KEEPS them (Windows deletes the partner's copy; the caller picks, default hot-standby Active else lowest-named). Replicate runs on the named source. An update carrying a load-balance share must name its side: Windows applies the share to the server the cmdlet runs on. The cmdlet has no `-ServerRole`, and Windows gives each side the role fixed when the relationship was created, whichever side runs a change into hot standby (a relationship created as load balance keeps the creating server Active). To choose other roles, delete the relationship and create it again (#6175). Create passes `-Force`, without which the cmdlet prompts and the WinRM call waits for an answer.
- **Size.** Each op is its own short script, with the relationships read back in a second call. A first cut that held every op plus the read in one script encoded to ~12,700 characters against the 7,800 command-line budget, so every call would have been refused before it was sent; a long scope list is sent in chunks of `_FAILOVER_SCOPE_CHUNK` (a create sends the first chunk and adds the rest). A test pins every op, with maximal inputs, under the budget.
- **The shared secret** travels in the base64 payload, is never interpolated, never stored or logged, and is not in the audit row (`shared_secret_set` only). Errors are re-thrown as their message alone, so an error record cannot carry the script.

**Kea + Windows in one group.** Refused at server create / move (422): Kea renders every active scope of its group and cannot coordinate with Windows failover. An existing mixed group lists `kea_members` in the report, and every active scope a Windows member also holds is reported `uncoordinated`.

Every existence check enumerates `Get-DhcpServerv4Scope` under `-ErrorAction Stop` rather than querying one id under `SilentlyContinue`, because the latter returns `$null` for a lookup that failed as well as for one that found nothing — and "failed" would then read as "not here, skip it".

**The reconcile owner.** Each member's topology pass used to merge its own view of the group's scopes, so two partners that disagreed (ordinary, since they do not sync configuration) undid each other on every poll — creating and absence-deleting reservations, their IPAM mirrors and DNS records. One member now imports each shared scope: the lowest-named holder whose view is fresher than `OBSERVATION_FRESH_FOR` (15 min), decided the same way from either side, so both passes agree without coordinating and an unreachable member drops out. The others are compared against it by configuration hash and a difference is reported as drift (`PullLeasesResult.warnings`), never merged.

**Lease teardown** (`lease_cleanup.peer_holds_active_lease`) — a failover pair reports each lease once per partner, but the IPAM mirror and its DDNS records are shared. `purge_lease`, the expiry sweep and the Kea release/expire path leave them in place while another server in the same group holds an active, unexpired lease on the address.

**Views.** `GET /dhcp/server-groups/{id}/failover`, `GET /dhcp/scopes/{id}/failover`, the `find_dhcp_failover_relationships` MCP tool and the default-on `dhcp_scope_uncoordinated` alert rule all build from the stored rows through one report builder ([`windows_failover_report.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/services/dhcp/windows_failover_report.py)) — never a live read — so a badge, a copilot answer and an alarm cannot disagree. There is deliberately no `propose_*` tool for the management routes: they create and delete scopes on the partner and carry the shared secret.

### The orphaned-mirror backstop

A reservation owns its `ip_address` mirror by id, and every path that destroys a reservation is responsible for releasing that mirror first. When one doesn't, the result is nasty out of proportion to the mistake: the address sits at `status="static_dhcp"` pointing at a row Postgres has dropped, so it is neither allocated nor free, nothing hands it out, and *no amount of clicking in the UI frees it* — every release path looks the mirror up by the reservation's current id and matches nothing. It took a one-shot repair migration (`d7b3f2a9c15e`) to clear the last batch.

So there is a recurring backstop: `app.tasks.dhcp_mirror_sweep.sweep_orphaned_mirrors`, hourly, which is that migration's step 1 made permanent. It frees any `static_dhcp` row whose **non-NULL** back-link resolves to no live reservation, deleting the row (a freed-but-persisted row still renders in the subnet table and still counts toward utilization) after tearing down its DNS. If the reservation is merely soft-deleted, the operator-authored columns are snapshotted onto it first so a Trash restore stays lossless.

The predicate is deliberately narrow: a `static_dhcp` row with a **NULL** back-link is left alone, because an operator can set that status by hand and a sweep that deletes hand-made rows is worse than the bug it fixes. On a healthy install it matches nothing and writes nothing — so a non-zero `mirrors_freed` (logged at WARNING, and audited) is itself the signal that some path is still skipping its mirror release.

### Batched WinRM writes

Per-object writes against Windows DHCP used to round-trip WinRM **per reservation / exclusion** — a bulk delete of 200 reservations took minutes. The driver now groups writes into a single PowerShell script per `(server, scope)` chunk.

**Driver surface.** New plural methods on the ABC:

```python
class DHCPDriver(ABC):
    async def apply_reservations(
        self, server: Any, *, items: Sequence[ReservationItem]
    ) -> list[ReservationResult]: ...

    async def remove_reservations(
        self, server: Any, *, items: Sequence[RemoveReservationItem]
    ) -> list[ReservationResult]: ...

    async def apply_exclusions(
        self, server: Any, *, items: Sequence[ExclusionItem]
    ) -> list[ExclusionResult]: ...
```

Default ABC impls call the singular method in a loop — Kea inherits the plural interface without changes.

**Windows batch size — 30 ops per chunk.** `pywinrm.run_ps` ships the script as a single CMD.EXE command line (8191-char cap, see [DNS_DRIVERS.md §3.7](DNS_DRIVERS.md#37-batched-winrm-dispatch) for the full math). DHCP payloads are leaner than DNS — each reservation / exclusion op is ~60 raw chars of JSON vs. DNS's ~160 — so the cmdline limit is farther away, but capped at 30 to stay comfortably inside it. Documented in `_WINRM_BATCH_SIZE` in [`drivers/dhcp/windows.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dhcp/windows.py).

**Dispatcher.** `push_statics_bulk_delete` groups by `(server, scope)` so the IPAM purge-orphans path went from N×M WinRM calls to one per server. Unlike the DNS side there is no state-aware commit here: the dispatcher returns nothing and the caller deletes the `DHCPStaticAssignment` rows regardless — the push is best-effort, and the next lease poll / config bundle reconciles the server.

---

## 5. FortiGate driver (agentless + cloud push)

[`fortigate.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dhcp/fortigate.py) is the first **cloud** agentless DHCP driver: the control plane drives a FortiGate's per-interface DHCP server directly over the FortiOS REST API with an API-admin **Bearer token**, VDOM-scoped, no co-located agent. It subclasses [`AgentlessDHCPDriverBase`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dhcp/_cloud_base.py) (the shared cloud base) rather than rendering a daemon config.

### Model mapping

One SpatiumDDI `DHCPServer(driver="fortigate")` = one FortiGate device + VDOM. A `DHCPScope` (one subnet) maps to the `system.dhcp.server` object on the **interface whose primary IP+netmask CIDR equals the scope CIDR** — SpatiumDDI never creates interfaces or changes interface IPs; no match / multiple matches raise a clear error. Dynamic pools → `ip-range`; excluded/reserved pools → `exclude-range` (clipped to the dynamic range — FortiGate rejects an exclude outside the ip-range); statics → `reserved-address`; scope options → first-class fields (`default-gateway` / `dns-server1..4` / `domain` / `ntp-server1..3` / `filename` / `lease-time`) or the generic `options` subtable. Numeric options (`mtu`, `time-offset`) are emitted as `type: "hex"` big-endian — a `string` MTU would reach the client as ASCII, not a 16-bit integer.

### Write unit

The whole DHCP-server object per scope: any scope / pool / static / option edit rebuilds the full desired object from the DB and PUTs it (create-if-absent). The cloud write-through ([`services/dhcp/cloud_writethrough.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/services/dhcp/cloud_writethrough.py)) runs **synchronously, before commit**, so a REST failure raises `CloudPushError` (502) and rolls the transaction back — keeping the DB and the FortiGate in sync. `push_cloud_scope_upsert` fans a scope out to every cloud member of its group; cascade / group / restore paths reach it through the shared `windows_writethrough` seam.

**Child-table id stability.** FortiOS applies a parent PUT to child tables (`reserved-address` / `ip-range` / `exclude-range` / `options`) **per entry id**, not as an atomic replace. Positionally renumbered ids therefore break deletion: removing a non-last reservation shifts every later entry onto a different id, the per-id update transiently duplicates a MAC still present at the next id, and FortiOS aborts mid-apply — the wrong entries end up deleted and the push errors out. Before an update PUT, `_reconcile_child_ids` pins each desired entry to the id its logical match (by MAC / range / option code) already holds on the device, assigns new entries ids above every id in play, and removes stale device entries via explicit child-endpoint `DELETE`s (excludes before the ranges they depend on; a 404 counts as already-gone). Fresh POSTs keep the positional ids — there is no device state to pin to.

### Ownership + adopt-guard (#630)

So a push never silently overwrites or deletes a DHCP server an operator hand-managed on the FortiGate, the control plane records the FortiOS `mkey` of the object *SpatiumDDI created* on the scope (`DHCPScope.provider_refs`, keyed per cloud server) and passes it back as `provider_ref`:

* recorded mkey present → PUT that object;
* no mkey + interface empty → POST, then record the new mkey;
* no mkey + an object already exists → raise `CloudDHCPAdoptionError` → **409**, unless the operator opts in with `adopt_existing` (query param on `POST /{id}/sync`).

`_remove_scope` only deletes an object whose mkey we recorded. The `GET /{id}/fortigate-interfaces` preflight surfaces any pre-existing DHCP server (ip-range / reservation / option counts + a `managed` flag) so the clobber risk is visible before an adopt-and-sync.

### Credentials + TLS

Fernet-encrypted on `DHCPServer.credentials_encrypted`: `{"api_token", "vdom", "verify_tls", "ca_bundle_pem"}`. `verify_tls` **defaults to `True`** (the admin Bearer token is sensitive) with an optional `ca_bundle_pem` to pin a private-CA FortiGate; disabling verification logs a WARNING. The API echoes the non-secret `vdom` + `verify_tls` on the server response so the edit modal seeds the checkbox from the stored value instead of silently re-disabling it. API-created cloud servers default to **port 443** when the caller omits `port`.

### Endpoints

`POST /dhcp/servers/test-fortigate-credentials` (dry-run probe), `GET /dhcp/servers/{id}/fortigate-interfaces` (preflight), `POST /dhcp/servers/{id}/sync?adopt_existing=` (synchronous full reconcile). All three call `assert_safe_target` (advisory SSRF guard) before dialing the host.

---

## 6. Error handling

All driver methods:

- Raise `DriverConnectionError` for network / auth failures.
- Raise `DriverOperationError` for a successful connection but failed operation (e.g. PowerShell cmdlet failed, Kea validation rejected the bundle).
- Never swallow errors. Log full details at `ERROR` before raising.
- Are safe to retry — service layer handles retry via Celery task retries, drivers are not responsible for retry.

For WinRM drivers, `pywinrm` errors get caught and re-raised as `DriverConnectionError` with the PowerShell `std_err` in the message — the API surfaces this verbatim in the 502 response so the UI "Test Connection" button shows the real Windows error.

---

## 7. Adding a new driver

1. Subclass `DHCPDriver`. Implement all abstract methods. If it takes no whole-config push, raise `NotImplementedError` from the config methods.
2. Register in `app/drivers/dhcp/registry.py`:
   ```python
   _DRIVERS["my_driver"] = MyDriverClass
   ```
3. If agentless, add to `AGENTLESS_DRIVERS`. If it takes no config push, add to `READ_ONLY_DRIVERS`.
4. Add the driver name to the enum in `DHCPServer.driver` (Alembic migration).
5. Update the UI's server create modal to render the right credential fields (see how `windows_dhcp` conditionally shows WinRM fields in `frontend/src/pages/dhcp/CreateServerModal.tsx`).
6. Add a "Test Connection" PowerShell / API probe (e.g. `POST /dhcp/servers/test-windows-credentials`) so operators can validate before saving.

---

## 8. Importing existing daemon configs (issue #129)

The **DHCP configuration importer** is separate from the driver
abstraction: drivers *render + push* config to managed servers; the
importer *reads* a foreign daemon's config one-shot and writes the
canonical SpatiumDDI rows. It never touches a live daemon's config
file. Code lives in `backend/app/services/dhcp_import/`.

**Canonical IR** (`canonical.py`) — every source parses into the same
neutral shapes: `ImportedScope` (CIDR, address family, lease times,
options, DDNS), `ImportedPool`, `ImportedReservation`,
`ImportedClientClass`, rolled into an `ImportPreview`. The shared
`commit.py` is the only module that touches the DB, so all three
sources share IPAM linkage, conflict handling, audit logging, and the
per-scope savepoint pattern.

**Parsers:**

- `kea_parser.py` — strips Kea's JSON-with-comments (`//`, `#`,
  `/* */`) string-aware, then walks `Dhcp4.subnet4` / `Dhcp6.subnet6`.
  Inverts the Kea driver's option-name map (`options.py` builds
  the inverse of `_KEA_OPTION_NAMES` / `_KEA_OPTION_NAMES_V6`). An
  option given by code gets its SpatiumDDI name, or stays `code:NN`
  where SpatiumDDI has none. Pools parse both `"a - b"` and CIDR forms;
  `pd-pools` become prefix pools. Class limits of the shared network,
  subnet and pool are resolved to the one `class_restriction` that
  admits nobody Kea refused, or the pool is left out. Global
  reservations go to the subnet that holds them; DHCPv6 reservations
  by DUID are kept. Top-level `client-classes` import verbatim — Kea
  `test` expressions are SpatiumDDI's native class shape.
  `hooks-libraries` / `control-socket` / `lease-database` / `loggers`
  are listed unsupported, and every other key not read is named. The
  full mapping is in
  [MIGRATION.md](../features/MIGRATION.md#what-a-kea-file-becomes).
- `windows_dhcp_pull.py` — reuses `WindowsDHCPReadOnlyDriver.get_scopes()`
  (the same read path the Logs surface uses), reshaping its
  neutral dicts. IPv4 only; option names already arrive canonical.
- `isc_dhcp_parser.py` — a self-contained tokeniser (comment- +
  string-aware) → recursive-descent statement tree → walker.
  `subnet` / `subnet6` → scopes; `range` / `range6` / `pool {}` →
  pools (with `allow members of "class"` → `class_restriction`);
  `host` → reservations (global hosts attach to the subnet containing
  their `fixed-address`); `option` → canonical options;
  `shared-network` / `group` are flattened. ISC's runtime-expression
  classifier DSL doesn't map to our model, so `class` declarations are
  emitted `supported=false` (manual review, never auto-created);
  `failover` / `key` / `zone` / `include` are listed unsupported.

**IPAM linkage** — `DHCPScope.subnet_id` is mandatory, so each commit
resolves a `Subnet`: link to an existing one whose CIDR matches, or
auto-create under the operator-chosen IP space + block (containment +
non-overlap validated). Link-only mode (no space/block) reports an
actionable per-scope error for unmatched CIDRs rather than failing the
whole batch.

**Provenance** — `import_source` (`kea` / `windows_dhcp` / `isc_dhcp`)
+ `imported_at` are stamped on every `dhcp_scope` / `dhcp_pool` /
`dhcp_static_assignment` / `dhcp_client_class` row the importer creates
(migration `c7f1a3e58b94`). Endpoints under
`/api/v1/dhcp/import/{kea,windows,isc}/…` are gated by the `dhcp.import`
feature module + superadmin RBAC.

See [Migration](../features/MIGRATION.md) for the operator-facing flow
and the DNS-importer sibling.

---

## Related docs

- [DHCP Features](../features/DHCP.md) — user-facing: scopes, pools, leases, HA modes.
- [Getting Started](../GETTING_STARTED.md) — where DHCP fits in the setup order.
- [Windows Setup](../deployment/WINDOWS.md) — WinRM prerequisites, service accounts.
- [DNS Drivers](DNS_DRIVERS.md) — the parallel structure on the DNS side.

---

## Kea 3.0 — HA has no rolling-upgrade path (#637)

Kea 3.0's HA hook is **wire-incompatible with peers older than 2.7.0**. 3.0
introduced the "released" lease state (value `3`) into the lease updates that HA
partners exchange, and an older peer rejects them outright.

**There is therefore no rolling 2.6 → 3.0 upgrade for an HA pair — both members
must cross in the same window.** This is upstream's guidance, not a SpatiumDDI
limitation, and there is nothing the orchestrator can do about it.

That collides directly with the #296 rolling-upgrade orchestrator, whose whole
primitive is *one node at a time*: cordon → drain → swap slot → reboot →
uncordon → next. Midway through such a run, one Kea is on 3.0 and its partner is
still on 2.6, and the pair falls out of sync until the second node lands.

Two things make this visible rather than a surprise:

1. **`dhcp_server.kea_version`** — the agent reads the running daemon's version
   off the control socket (`version-get`) and reports it on every heartbeat. This
   is the Kea *daemon* version, distinct from `agent_version` (the Python agent).
   `NULL` means "not reported yet" and must be treated as **unknown**, never as
   "old".
2. **The `kea_ha_version_skew` preflight check** — runs as part of the
   rolling-upgrade preflight and classifies the fleet:

   | Condition | Level | Why |
   |---|---|---|
   | Members of one HA group already on different Kea majors | `warn` | HA lease sync is broken *now* — and finishing the upgrade is what converges them. |
   | An HA group is on pre-3.0 Kea | `warn` | This run will cross the boundary node-at-a-time; HA degrades until it completes. |
   | A member has never reported a version | `warn` | Unknown, so we can't rule out the crossing. |
   | Every member already on Kea ≥ 3 | `ok` | Nothing to do — and the check self-clears, so it isn't a permanent nag. |

Two pieces of scoping keep the check honest, and getting either wrong turns it
into something that blocks unrelated work:

* **Appliance nodes only.** The orchestrator never touches docker / k8s DHCP
  agents (they upgrade through the manual copy-paste path), so counting them
  would let two unrelated containers veto an appliance-cluster upgrade.
  `deployment_kind` is matched strictly against `appliance`.
* **Real HA pairs only.** HA is *not* "≥ 2 Kea members" — `_resolve_failover`
  renders the HA hook only when there are ≥ 2 Kea members **and every one has a
  non-empty `ha_peer_url`**. Without a URL there is no HA relationship and
  nothing for an upgrade to disrupt. The check uses the same predicate, or it
  would invent pairs the renderer never built.

**The check never returns `fail`.** A `fail` sets `can_start=False`, and blocking
would be exactly backwards: an already-mixed pair has broken HA *right now*, and
completing the rolling upgrade is what gets both members onto one version.
Refusing to start would strand the operator in the broken state. DHCP also keeps
serving throughout (each Kea answers from its own lease store) — only the HA
replication *between* peers is disrupted.

### Reload scope and HA heartbeat (#3779)

`SyncLoop._apply_bundle` sends the `-T` preflight and `config-reload` only to a daemon whose rendered document, or the HA TLS credential files the dhcp4 document references, differs from what that daemon last confirmed. The baseline also records the daemon's own `config-hash-get`, checked before skipping, so a restarted or unreachable daemon is reloaded. A skipped daemon counts as applied OK, but it is not reloaded when a refused re-render's documents are restored, since it never loaded that render; any non-OK result drops its baseline. The HA `heartbeat-delay` default is 2000 ms (was 10000; migration `ede3bcd2aff4` moves groups still at 10000): the heartbeat paces the hook's WAITING to READY to HOT-STANDBY transitions after every reload. A full incremental `subnet_cmds` apply is deferred.
