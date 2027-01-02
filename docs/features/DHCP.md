# DHCP Feature Specification

> **Implementation status:** Kea driver, agent runtime, container image, backend API, and frontend UI shipped in the `2026.04.16-1` release. Pool overlap validation, existing-IP warning, resize, static ↔ IPAM sync (including DNS forward/reverse), lease → IPAM mirror (with auto-cleanup on expiry), DHCP Pool membership column in the IPAM subnet view, per-scope DHCP defaults prefilled from Settings. **Windows DHCP driver shipped** — agentless, WinRM + PowerShell: lease and scope reads plus per-object scope / pool / reservation writes. **DDNS pipeline shipped for both paths** — agentless lease pull (2026-04-19) and agent-side Kea lease events (2026-04-21). **Group-centric Kea HA shipped** (`2026.04.21-2`) — load-balanced or hot-standby pairs with self-healing peer-IP drift, supervised daemons, and live `status-get` reporting. **Scope authoring helpers (`2026.04.28-2`):** 95-entry RFC 2132 + IANA option-code library with autocomplete on the custom-options row, plus named group-scoped option templates (e.g. "VoIP phones", "PXE BIOS clients") with a one-click "Apply template…" picker on the scope create / edit modal. **PXE / iPXE provisioning profiles** (issue #51) and **passive DHCP fingerprinting** (Phase 2 device profiling) have since shipped — see §17 and §18. **Still deferred:** Option 82 (relay agent info) class matching, lease histogram by hour, reconciliation report, lease import. NTP (DHCP option 42) is a first-class option.

## Overview

SpatiumDDI manages DHCP servers as authoritative configuration sources. The IPAM database is the **source of truth** — DHCP server configs are pushed from IPAM, not read from the servers. DHCP servers are configured to report lease events back to SpatiumDDI for real-time IP status tracking and DDNS updates. A Windows DHCP server works both ways: SpatiumDDI writes the scope, pool and reservation edits you save to it, and each lease sync also reads the server's scopes and reservations back, so changes made on the server are copied into IPAM (§15).

Supported backends: **ISC Kea DHCP** (preferred) and **Windows Server DHCP** (agentless). ISC DHCP v4 is intentionally **not** supported — upstream declared end-of-life in 2022; Kea is the successor.

---

## 1. DHCP Server Model

```
DHCPServer
  id, name, description
  driver: enum(kea, windows_dhcp)
  host, port
  credentials (encrypted Fernet)
  roles: [enum(dhcp4, dhcp6)]     -- server can run both
  server_group_id (nullable)      -- logical grouping for HA pairs
  status: enum(online, offline, degraded, syncing)
  last_sync_at, last_health_check_at
  config_cache_path: str          -- local path where agent caches last-good config
```

### DHCP Server Groups

**DHCPServerGroup is the primary configuration container.** Scopes, pools, statics, and client classes all belong to a group — every member server renders the same Kea config. A group with one member is a standalone DHCP service; a `hot-standby` or `load-balancing` group with two Kea members is an HA pair, driving the `libdhcp_ha.so` hook. A `standalone` group never renders HA (#2969).

```
DHCPServerGroup
  id, name, description
  mode: enum(standalone, hot-standby, load-balancing)
  dhcp_socket_mode: enum(direct, relay)   -- Kea dhcp-socket-type selector
  heartbeat_delay_ms, max_response_delay_ms, max_ack_delay_ms, max_unacked_clients
  auto_failover: bool
  servers: [DHCPServer]          -- 2 Kea members = HA pair
  scopes: [DHCPScope]            -- rendered on every member
  client_classes: [DHCPClientClass]
```

**Client reachability (`dhcp_socket_mode`, issue #365).** Kea's
`dhcp-socket-type` is a *per-daemon* setting — it can't vary per subnet —
so it lives on the group and applies to every member Kea. Two values,
surfaced in the create/edit modal as **Client reachability**:

| Mode | Renders | Use when |
|---|---|---|
| `direct` *(default)* | `dhcp-socket-type: raw` | The server is on the same L2 as its clients. Raw (AF_PACKET) sockets receive broadcast `DHCPDISCOVER`s from clients that have no IP yet **and** relayed traffic — the superset, and Kea's own default. Needs `CAP_NET_RAW` (granted on the appliance DaemonSet + the shipped compose Kea services). |
| `relay` | `dhcp-socket-type: udp` | Kea sits exclusively behind a DHCP relay (`ip helper-address` / `dhcrelay`), or the runtime can't grant raw-socket capability. UDP datagram sockets cannot receive direct L2 broadcasts. |

**VLAN-tagged requests on a `direct` NIC (#5054).** A raw socket reads every
frame that reaches its NIC, including DHCP requests that arrive 802.1Q-tagged
for a VLAN carried on that NIC. Kea 3.0.x, which the `dhcp-kea` images
shipped before this release, handles such a frame as if it came from the
NIC's own segment: it offers from the NIC's subnet and replies untagged, so a
client on a VLAN the NIC also serves through a sub-interface gets two offers,
and a client on a VLAN it does not serve gets an offer from the wrong subnet.
The image now ships Kea 3.2.1 (pinned from the Alpine v3.25 package branch until the base image
moves to alpine:3.25), whose raw socket ignores frames that arrive tagged;
a request for a VLAN is answered only on that VLAN's own sub-interface, and a
VLAN with no sub-interface gets no answer. Measured with a tagged `DISCOVER`
on a veth pair whose server side held the NIC and a `.53` sub-interface, each
with its own scope. Releases before this one need the DHCP NIC on an **access port** rather than
a trunk when serving direct clients in `direct` mode.

The value flows to every deploy path (k8s / compose / appliance) through
the ConfigBundle long-poll and is folded into the bundle ETag, so a
change re-renders the running Kea within a heartbeat. It is distinct from
`network_mode` (host vs bridged), which controls the *container's* network
namespace on supervisor-managed appliances — a directly-attached server
typically wants `network_mode: host` **and** `dhcp_socket_mode: direct`.

**Behind the MetalLB DHCP relay VIP, a group must be `relay` (#2899).**
The relay VIP (`dhcp_relay_vip`, Appliance → Network & Host → MetalLB → Advanced) is a
LoadBalancer Service over every Kea pod in the appliance cluster, with
`externalTrafficPolicy: Cluster`. kube-proxy on the node announcing the VIP
keeps about one relay flow in N on that node's own Kea. In `direct` mode
Kea's raw socket sees that frame before netfilter, still addressed to the
VIP, and its filter (broadcast or the socket's own address only) drops it;
the DNATed copy reaches Kea's UDP socket, which raw mode drains and
discards. So those relays' clients get no address, and no counter shows it —
the #2889 arrival counter leaves VIP-addressed frames out on purpose. In
`relay` mode Kea reads that UDP socket, so every relay is answered. Kea
replies to the relay's `giaddr`, from the node's own address — the same way
the other nodes already answer the flows forwarded to them — so the reply
comes back from the VIP only when the relay sends from its `giaddr`.

"Behind the VIP" means a node of the control plane's own k3s cluster: the
seed, and every promoted member. An approved Additional node that was never
promoted runs its own single-node k3s with no MetalLB, so a branch appliance
serving its directly attached VLAN in `direct` mode is not affected and is
never refused or alerted on.

There is no way to serve both through the VIP: Kea cannot mix raw and UDP
sockets in one daemon, and SpatiumDDI does not switch a group's mode on its
own, because `relay` stops directly attached clients being served. Instead:

- `PUT …/control-plane/metallb` refuses (422) to **turn on** a relay VIP
  while any group it would front is `direct`, naming the groups;
- `PUT /dhcp/server-groups/{id}` refuses to change a group behind the VIP
  **to** `direct`; while a VIP is set, the Fleet / Copilot role assignment
  refuses to point a cluster node's DHCP role at a `direct` group (or to add
  the role to a node already pointed at one), `PUT /dhcp/servers/{id}`
  refuses to move a cluster node's Kea into a `direct` group, and a
  control-plane promote refuses a joiner that serves one;
- the default-on `dhcp_relay_vip_direct_socket` alert (critical, one event
  per group) and the MetalLB card report the state whenever it exists — an
  install that had it before these checks, or a path they do not cover.

A group that must also serve directly attached clients keeps `direct`, and its
relays forward to every DHCP node's own address (several `ip helper-address`
lines) rather than to the VIP.
See [TROUBLESHOOTING.md](../TROUBLESHOOTING.md#dhcp-server-kea-doesnt-respond-to-discover)
for the "no DHCPOFFER" diagnosis flow.

**Taking the only Kea server out of a group asks first ([#7379](https://github.com/spatiumnorth/spatiumddi/issues/7379)).** A server edit, a Fleet save or a Copilot role assignment that leaves a group with active scopes without a working Kea server is a `409` (`detail.code` `group_left_without_server`) unless the request carries `acknowledge_service_loss`; the dialogs ask.

---

## 2. DHCP Scopes and Pools

This is the most granular part of the DHCP model. Within a **subnet**, you can define:
- Multiple **pools** with different behaviors (dynamic, reserved, excluded)
- **Static assignments** (fixed IPs by MAC address)
- **Pool-level DHCP options** that override subnet defaults (set through the API as `options_override`; the console's New Pool dialog has no options field)

### Hierarchy

<p align="center">
  <img src="../assets/diagrams/dhcp-scope-containment.svg" alt="DHCP scope hierarchy" width="900"/>
</p>

### DHCPScope Model

```
DHCPScope
  id, group_id, subnet_id
  kea_subnet_id           # the id Kea files the leases under; stays when the CIDR changes
  is_active: bool
  lease_time: int (seconds, default 86400)
  max_lease_time: int
  options: JSONB {               -- scope-level options (override server defaults)
    "routers": ["10.1.2.1"],
    "dns-servers": ["10.0.0.53", "10.0.0.54"],
    "domain-name": "internal.example.com",
    "domain-search": ["internal.example.com", "example.com"],
    "tftp-server-name": "10.0.0.10",   -- for PXE
    "bootfile-name": "pxelinux.0",
    "code:176": "MCIPADD=10.0.0.20"   -- raw vendor option by code (see below)
  }
  ddns_enabled: bool                 -- INERT (#2270): DDNS is subnet-level; only false is accepted
  ddns_hostname_policy: str          -- INERT (#2270): only the default "client" is accepted
  dns_track_dynamic_leases: bool (default true)  -- see "Dynamic-lease DNS drift" below
  address_family: enum(ipv4, ipv6)   -- inferred from the bound subnet's CIDR
  v6_address_mode: enum(stateful, stateless, slaac)  -- v6 only (issue #52)
  ra_managed_flag: bool              -- intended RA M-flag (router-side intent)
  ra_other_flag: bool                -- intended RA O-flag (router-side intent)
  last_pushed_at: timestamp
```

#### Which options are accepted (#1228)

Every options map is checked when saved. That covers scope options, pool
and reservation `options_override`, option templates, client classes and
device policies. A write Kea could not load is a `422` naming the option.
The check exists because one bad value makes Kea reject the **whole**
config for the server group, not just that option. A name the renderer
does not know was silently dropped by the agent.

| Key | Value |
|---|---|
| `routers`, `dns-servers`, `ntp-servers`, `tftp-server-address` | IPv4 addresses, as a list or a comma-separated string |
| `broadcast-address` | one IPv4 address |
| `domain-name` / `domain-search` | an FQDN / a list of FQDNs |
| `tftp-server-name`, `bootfile-name` | a non-blank string with no control characters |
| `mtu` | an integer from 68 to 65535 |
| `time-offset` | a signed 32-bit integer |
| `code:NN` | a raw DHCPv4 code, for the codes SpatiumDDI ships an `option-def` for: 43, 123, 132, 150, 160, 161, 176 and 242. Binary codes (43, 123) take plain even-length hex, with no `0x` and no `:` separators. Kea rejects both forms. Not accepted on a Windows group |
| `opt-NN` | the Windows spelling, and the importer's for an option it does not canonicalise. Only the Windows driver reads it, so only the code range is checked. Accepted only on a group whose servers are all Windows |

Which raw spelling a scope accepts depends on its group's servers,
because each driver silently drops the other's: Kea and FortiGate read
`code:NN` and skip `opt-NN`; Windows reads `opt-NN` and skips `code:NN`.
So on scope options, and on option templates (which are applied to
scopes), `opt-NN` is refused on a group with no Windows server (including
a group with no servers yet) and `code:NN` on a Windows group, each naming
the spelling to use instead. A group that mixes Windows with Kea or
FortiGate takes neither, because one side would drop it: use a named
option or split the group. (Adding a server that would mix Kea and Windows
has been refused since #1110; a FortiGate + Windows group can still be
assembled.)

Pool and reservation overrides, client classes and device policies are
rendered by Kea and FortiGate only, never by Windows, so they always take
`code:NN`, whatever else is in the group.

An option stored before this check (an imported `opt-NN` on a Kea group,
say) stays editable as long as it is left unchanged.

The spelling is checked on the other ways in as well (#1347):

- **A server joining a group.** Creating a server in a group, or moving
  one into it, is refused (422) when the group's servers would then drop
  a raw option already stored on one of its scopes: a Windows server
  joining a group whose scopes hold `code:43`, say. The refusal names the
  scopes and keys. Note their values and remove them, add the server,
  then set them again in the spelling the group now takes.
- **The importer.** Options arrive in the source server's spelling (the
  Windows importer keeps an unmapped option as `opt-NN`). They are re-keyed
  to the target group's spelling on commit, and any no server in the group
  can serve (a code Kea has no definition for, or any raw code in a mixed
  group) are dropped, each named in the import's warnings.
- **The option editor.** A pick from the option-code catalogue is keyed in
  the group's spelling: `opt-43` on a Windows group, `code:43` elsewhere.

Each DHCP driver declares the spelling it reads
(`DHCPDriver.raw_option_spelling`), so a new driver states its own rather
than inheriting Kea's.

**A DHCPv6 scope cannot share a group with a Windows DHCP server (#1480).**
SpatiumDDI manages Windows DHCP over DHCPv4 only, so creating a v6 scope in
a group with a Windows member is refused, and so is creating or moving a
Windows server into a group that has v6 scopes. Keep DHCPv6 in a Kea group.

DHCPv6 scopes accept `dns-servers`, `ntp-servers` (IPv6 addresses),
`domain-search` and `bootfile-name`. They refuse options with no DHCPv6
equivalent and all raw codes, `opt-NN` on a Windows group included: the
Windows driver writes options with `Set-DhcpServerv4OptionValue` only. A
client class is checked against its own address family (§4); a `dual`
class accepts an option either family accepts.
Raw `option_data` is refused: it is for internal producers such as the
E911 location options (#972).

**Commas and backslashes (#6538).** Type a string option (`tftp-server-name`,
`bootfile-name`, `code:132` / `160` / `161` / `176` / `242`) as the client
should get it: `MCIPADD=192.0.2.10,MCPORT=1719` reaches the phone whole. Kea
splits option data at commas, so SpatiumDDI escapes them, and backslashes,
when it renders the value. A comma you escaped yourself (`\,`, which used to
be the only way to send one) still means a comma. In list options the comma
keeps separating items. The server's **Config** tab shows the escaped form,
which is what Kea is given. The Kea importer reads it back unescaped.

`domain-name-servers`, `interface-mtu` and `boot-file-name` are stored as
their canonical names. The custom-options editor sends a catalogue name
(`vendor-encapsulated-options`) with its code. It is stored as `code:43`,
the form that can be delivered, and read back under code 43.

**Existing rows are not re-checked** unless a write changes the option,
so a scope saved before this check stays editable. Applying an option
template checks the merged result against the scope's address family.
The value rules were measured against `kea-dhcp4 -t` (Kea 3.0.3).

**Who a phone profile reaches.** With a vendor-class match (option 60, matched
against the start of the string) the profile answers the matching clients of
every scope on the group's servers. Without a match it answers every client of
the scopes it is attached to, and no other (#6420). Where several sources give
the same option code to one client, the scope's own options win over both kinds
of profile, and a profile with a match, a client class with a test and a device
policy win over a profile without one. For a device policy beside a profile
with a match, see "Which value wins" under device policies. Kea never assigns
a class that has no test, so a profile without a match is rendered as two
classes: `voip-…`, testing `member('ALL')` and carrying no option (a pool can
be restricted to it), and `voip-…-options`, which only the attached scopes list
in `evaluate-additional-classes`. Both names are reserved for client classes.
"Every client" includes network-boot (PXE) clients of those scopes: an option
66 or 67 in such a profile is sent to them beside a PXE rule's next-server and
boot file, and boot firmware may follow the option. Give the profile a match
on a scope that also netboots.

**VoIP phone profiles (#1294)** follow the same rules, with one difference.
A phone option names its **code**, and the code decides what is delivered.
The name beside it is only a label. A code SpatiumDDI has a canonical name
for (66, 150) renders under that name. Any other code renders as `code:NN`.
Profiles used to render the catalogue name (`polycom-config-url`), which the
agent does not know and dropped, so option 160 never reached a phone. A
name that contradicts its code, or a code listed twice, is a `422`. That
covers both SpatiumDDI's own names and the VoIP catalogue's, so
`polycom-config-url` left on the editor's default code 66 is refused. A row
stored before this check whose name contradicts its code keeps the delivery
it had: under the name when the agent knew it, and not at all otherwise.

Enabling a profile checks every option, not only the changed ones. It also
refuses the starter pack's `CHANGE-ME` placeholders, which the pack seeds
into every option of the profiles it creates disabled. A changed option on
an enabled profile may not be a placeholder either. A profile stored
before these checks is rendered without any option Kea cannot load, with a
`dhcp_phone_option_dropped_invalid` warning in the api log. Before, one such
option would have rejected the group's whole config. `vendor_class_match` is
placed inside a Kea string literal, so a `'` or a control character in it
is refused, and a stored profile containing one is left out of the render. The match is measured in
bytes, so a non-ASCII vendor string can match.

#### Dynamic-lease DNS drift (`dns_track_dynamic_leases`)

When SpatiumDDI pulls active leases from an agentless DHCP server (Windows DHCP,
FortiGate) it mirrors each into IPAM as an `auto_from_lease` address row. A
pulled lease carries the client-supplied hostname, so the IPAM ↔ DNS drift
check (`services/dns/sync_check.compute_subnet_dns_drift`, surfaced as the "DNS"
column / "N out of sync" banner and the **Sync DNS** flow) would treat every
ephemeral lease with no forward/reverse record as **missing** — flagging the
whole dynamic pool as "out of sync" even though the operator has no intention of
publishing DNS for transient leases.

`dns_track_dynamic_leases` is the per-scope opt-out. When **false**, the drift
check ignores this scope's dynamic-pool lease mirrors (`auto_from_lease` IPs
whose address falls inside one of the scope's `dynamic` pools), and any leftover
auto-generated records for them are reported as `stale` so a Sync DNS run offers
to clean them up.

**Design decision (documented for the MR):** the flag defaults to **`true`** —
preserving the prior behaviour (dynamic-lease rows *are* drift-checked) so no
existing install silently changes. Operators opt out per scope when lease DNS is
noise. The gate is scope-level (not a global toggle) because dynamic pools —
and the decision to publish DNS for them — belong to a scope; and it keys on
`auto_from_lease` **and** dynamic-pool membership so a manually-allocated IP that
happens to sit in the pool is still tracked. Static reservations
(`status="static_dhcp"`) are never affected — only dynamic-lease mirrors.
Rejected alternatives: a global setting (too coarse — mixed scopes want
different policies) and suppressing the hostname on the mirror row (loses
operator-visible lease hostnames in IPAM).

#### DHCPv6 operating mode (issue #52)

For IPv6 scopes, `v6_address_mode` chooses how clients on the subnet get
their address, and drives what the Kea driver renders into the `subnet6`:

| Mode | Kea `subnet6` render | RA flags (set on the router) | Client behaviour |
|---|---|---|---|
| `stateful` | address `pools` + `option-data` + reservations | M=1, O=1 | DHCPv6 hands out the address (IA_NA) and options |
| `stateless` | **no pools**, `option-data` only + reservations | M=0, O=1 | Client SLAACs its address from the RA prefix, asks DHCPv6 (Information-Request) for DNS / domain-search |
| `slaac` | bare subnet — **no pools, no options, no reservations** | M=0, O=0 | The router's RA does everything; DHCPv6 is not involved |

The `ra_managed_flag` (M) / `ra_other_flag` (O) columns record the
intended Router-Advertisement flags, auto-suggested from the chosen mode
(and freely overridable). Historically these were pure "set this on your
router" intent — **as of issue #524 SpatiumDDI can also emit RAs itself**
by running radvd on the DHCP agent from control-plane-rendered config
(opt-in per scope via `ra_enabled`; see §19). The mode picker only appears on IPv6
scopes; v4 scopes ignore these columns and always serve addresses +
options. Changing the mode shifts the agent ConfigBundle ETag, so the
Kea agent re-pulls and re-renders.

#### DHCPv6 behind a relay, the firewall, and v6 leases (issues #1139–#1141)

**Unicast sockets (#1140).** `interfaces: ["*"]` makes kea-dhcp6 bind each
interface's link-local address and the `ff02::1:2` group, and nothing
else. A relay does not send there. It sends its Relay-Forward to the server
address it was configured with, which is a global unicast address, so a
relayed Solicit reached the NIC and found no socket. When a group has IPv6
scopes, the Kea agent now adds an `"<iface>/<address>"` entry for each
stable global IPv6 address it finds on the host (`/proc/net/if_inet6`;
temporary, deprecated, tentative and dad-failed addresses are skipped). The
render is `["*", "ens18/2001:db8:87::40"]`: the wildcard sockets stay and
the unicast one is added.

The addresses are detected, never configured. Measured on kea-dhcp6
3.0.3: an entry naming an address the interface does not hold makes Kea
refuse the whole config, which takes DHCPv6 down. So the agent reads them
immediately before each render, and re-renders when the set changes. The
bundle ETag cannot see host addresses, so nothing else would. To check a
node:

```bash
ss -ulpn6 | grep 547    # expect the global address, not only fe80::…%iface and ff02::1:2
```

**Firewall (#1139).** The appliance's `dhcp` role opens UDP **547** as well
as 67/68. Kea's v6 server has no raw-socket mode, so every DHCPv6 packet
goes through the `input` chain, and without the rule it hit the drop
policy. The port is always open, not gated on a v6 scope existing:
nothing in the role assignment carries scope families, and an idle
kea-dhcp6 answers nothing. The host's own DHCPv6-client return
(`udp sport 547 dport 546`) is in the base config's floor, next to the v4
one.

**Leases (#1141).** The agent tails `kea-leases6.csv` beside the v4 file
(with a `KEA_LEASE_FILE` of your own, `leases4` in its name becomes
`leases6`; a name without it gets `-v6`, `dhcp.csv` → `dhcp-v6.csv`)
and walks `lease6-get-page` on start and after an outage. A v6 lease is
identified by **DUID + IAID**, so `dhcp_lease.mac_address` is nullable,
`duid` / `iaid` are stored, and a CHECK requires one identity or the other.
Kea records a hardware address on a v6 lease only when it can derive one.
When it does, it rides along as enrichment. v6 leases mirror into IPAM,
drive DDNS (AAAA + ip6.arpa PTR, through the same path as v4) and satisfy
`dns_track_dynamic_leases`. Only **IA_NA** is ingested. IA_TA addresses are
short-lived privacy addresses. An IA_PD lease delegates a *prefix*, which
is not a host address the mirror can hold, so it is deferred. The agent
sends v6 events in batches of their own: a control plane older than
#1141 requires a MAC and 422s a batch containing a MAC-less event. Kept
apart, the v4 leases beside them still land.

**Domain search (#1141).** A stateful or stateless v6 scope that sets no
`domain-search` (option 24) now gets one by the same fallback the RA's
DNSSL uses (`radvd.resolve_dnssl`): the scope's `domain-name`, then the
subnet's `domain_name`. The two can no longer disagree. A scope's own
`domain-search` always wins.

**Domain name (option 15, #5895).** An IPv4 scope that sets no `domain-name`
is sent its subnet's `domain_name` as option 15 (the v4 counterpart of the
rule above; a value that fails the FQDN check is not sent). A scope's own
`domain-name` always wins. The field is set and shown as "Domain name" on the
DHCP tab of New Subnet and Edit Subnet, and a scope's dialog names it in the
empty "Domain Name (option 15)" field (#7218). This applies to Kea (the config bundle). The
agentless write-through (Windows DHCP, FortiGate) pushes only the scope's own
options, so on those members set `domain-name` on the scope itself.

### DHCPPool Model (Dynamic Ranges)

Each scope can have **multiple pools**, each with its own range and optional class restrictions.

```
DHCPPool
  id, scope_id
  name: str (optional label, e.g., "Workstations", "Printers", "VoIP")
  start_ip: inet
  end_ip: inet
  pool_type: enum(dynamic, excluded, reserved)
    -- dynamic:   IPs handed out to any eligible client
    -- excluded:  range exists in subnet but DHCP will NOT offer these IPs
    -- reserved:  range held for static assignments only (not auto-assigned)
  class_restriction: str (nullable)   -- Kea client class
  lease_time_override: int (nullable) -- NOT SUPPORTED (#1689): Kea has no per-pool lease time, so
                                         a value is refused with a 422; null only (kept so an old row can be cleared)
  options_override: JSONB (nullable)  -- additional options for this pool only
```

> Earlier revisions of this document listed `utilization_percent` and
> `current_lease_count` as computed model fields. Neither ever existed on the
> row — occupancy is derived at request time from mirrored lease and
> reservation state, and is served by the endpoints below (#913, corrected
> in #917).

**Ranges inside a dynamic pool (#6198).** A Windows DHCP import or topology pull stores a Windows scope as it is there: one `dynamic` range with its exclusions as `excluded` pools inside it. Kea has no exclusion ranges, so the control plane cuts every `excluded` and `reserved` range of the scope out of its dynamic pools before it sends them to an agent (an agent that has not been upgraded yet gets the same pools), and the Kea renderers do the same; each remaining part keeps the pool's class and options, and a pool that is covered completely is not rendered. Next-free-address allocation, the discovery sweep and pool occupancy count the same way. A reservation inside an excluded range is still served. A client that already holds a lease on an excluded address is not moved at once. Kea does not answer its renewals, because the address is in none of its pools any more, so the client keeps the address until the lease ends and then gets a free one; a client that restarts gets a free one within seconds. To move a client sooner, restart it. The pools API itself keeps refusing to create overlapping pools.

**Range validation (#2500).** `start_ip` / `end_ip` must be valid IPs of the subnet's address family, `start_ip <= end_ip`, and both must lie inside the scope's subnet, for every range type (`dynamic`, `reserved`, `excluded`); otherwise the API answers 422 naming the subnet. Kea rejects a pool outside its subnet's prefix and the whole group stops converging. On update the merged range (stored row under the patch) is checked, but only when `start_ip` / `end_ip` is edited, so pools stored by the importers or the Windows topology pull (which write rows directly, not through this endpoint) stay editable for other fields.

**Prefix delegation pools (#6542).** Kea refuses the whole configuration for two delegation pools that share any part of a prefix, for a delegation pool over a dynamic address range, and for an excluded prefix that is not inside the first delegated prefix and longer than it. The API refuses each at save (409 for an overlap, 422 for the excluded prefix). The excluded prefix is the part of the first delegated prefix kept for the link to the customer (RFC 6603); it does not keep a range back from the pool. A stored pool that breaks one of these is left out of what Kea gets, with a `dhcp_bundle_value_left_out` warning, and the rest of the scope works.

**The first pool of a new scope (#6758).** `POST …/dhcp-scopes` takes an optional `initial_pool` (`name`, `start_ip`, `end_ip`). The scope and the pool are stored in one transaction: a refused range stores neither. It needs `write` on `dhcp_pool` as well, and the answer lists the IPAM addresses already inside the range as `initial_pool_existing_ips`.

### Pool occupancy over REST (issue #913)

```
GET /api/v1/dhcp/pools/{pool_id}/occupancy
GET /api/v1/dhcp/scopes/{scope_id}/pools/occupancy    # every pool, one call
```

```json
{
  "pool_id": "…", "scope_id": "…", "pool_name": "Workstations",
  "start_ip": "10.1.2.101", "end_ip": "10.1.2.200",
  "pool_type": "dynamic",
  "total": 100, "assigned": 97, "free": 3, "percent": 97.0,
  "computed_at": "2026-08-23T12:00:00.000Z"
}
```

`total` is the number of addresses the pool serves: its range less the
scope's `excluded` / `reserved` ranges (#6198).

`assigned` is the count of distinct served addresses **unavailable to
a dynamic client**: active leases *unioned* with in-pool static
reservations. Both halves matter and neither is obvious from outside:

* A reservation withholds its address whether or not the reserved device
  is currently online, so counting leases alone under-reports exhaustion
  (#631) — and a wrong "the pool is fine" sends the technician looking
  in the wrong place.
* A reserved-**and**-currently-leased address is one address, not two,
  which is why this is a union rather than a sum.

"Is this pool exhausted?" is one of the first questions asked when a
client cannot get an address, and until #913 the API could not answer it:
the computation had existed since #339 but was reachable only from the
`find_dhcp_pool_occupancy` copilot tool and the `dhcp_pool_exhaustion`
alert evaluator. Every consumer had to fetch pools, leases and
reservations separately and redo the range arithmetic — three round
trips and an easy thing to get subtly wrong.

The **scope-level** shape is the one that matters operationally: a scope
with several pools is exactly where a call-per-pool is wasteful, and also
where "the scope looks fine" hides one exhausted class-restricted pool.
It runs a single batched lease + reservation query for all of them.

**Dynamic pools only.** The scope listing omits every other type and the
per-pool route returns 422 for one, because each would produce a
misleading number — and because the `dhcp_pool_exhaustion` alert
evaluator and the `find_dhcp_pool_occupancy` copilot tool already filter
the same way, so answering differently here is how a wrong "the pool is
fine" gets produced:

* `excluded` — a range DHCP will never offer, so "percentage full" is
  not a fact about it.
* `reserved` — held for static assignments, so a correctly configured
  one is *supposed* to approach 100% and would render as a red
  exhaustion bar for doing its job.
* `pd` (#368) — `start_ip` / `end_ip` are NOT NULL placeholders holding
  the delegated prefix's network address rather than a range, so the
  arithmetic reports a one-address pool at 0%.

`computed_at` is returned because occupancy is derived from the mirrored
lease rows, so its freshness follows the last lease pull rather than
being instantaneous.

### Suggest a range for a nearly-full pool (issue #4489)

```
GET /api/v1/dhcp/pools/{pool_id}/expansion-suggestions?limit=5&min_size=1
```

When `dhcp_pool_exhaustion` fires, this answers "which addresses can I
add?". It is **read-only** and needs only the permission to view the pool
(`read` on `dhcp_pool`); nothing is changed. Candidates come back in this
order: the free range directly above the pool (`extends_after`), the one
directly below it (`extends_before`), then the other free runs of the
subnet, largest first (`separate`). The extend kinds carry
`resulting_start` / `resulting_end`, the pool's range if merged.

A run is free only if none of its addresses is held by an IPAM row whose
status is anything but `available`, a static reservation, an active lease,
another pool of a scope on the subnet (any type), the gateway, or the
network / broadcast address (a /31 and /32 hold none back). Each candidate
lists the addresses in it that discovery has last seen answering
(`seen_answering`, first ten, plus `seen_answering_count`) — an `available`
address that answers is probably in use outside IPAM, so check it first.

* **IPv4 dynamic pools only.** Other pool types and DHCPv6 pools return 422
  with the reason: a v6 pool is a slice of a /64 whose free space cannot be
  enumerated meaningfully (SLAAC hosts never register).
* **Applying stays the ordinary pool create / update.** The pool list's
  lightbulb button opens the suggestions; picking one opens the existing
  pool dialog pre-filled (an extension edits the pool's range, a separate
  run is a new pool). Overlap checks, audit, the Windows write-through and
  the agent wake are exactly those of a manual edit, so a write the server
  refuses (for example a Windows DHCP scope that cannot take the change)
  fails there with its reason.
* Copilot: `find_dhcp_pool_expansion` (read, enabled by default).

### Fleet-wide lease lookup (issue #917)

```
GET /api/v1/dhcp/leases          # active leases across every server
GET /api/v1/dhcp/lease-history   # expired / released, across every server
```

The per-server routes (`/dhcp/servers/{id}/leases` and
`/dhcp/servers/{id}/lease-history`) answer "what is this server handing out",
which is the server-detail question. They cannot answer the one a technician
*starts* from — **"does this MAC have a lease anywhere?"** — without a call per
server plus a client-side merge, and that merge is order-sensitive: page 1 of
server A and page 1 of server B are not the newest rows overall.

Both fleet routes take the same filters as their per-server counterparts, with
the server restriction moved to optional `server_id` / `group_id` query
parameters, and return the same row shapes (including the OUI vendor and
Fingerbank device fields). `/leases` additionally accepts **exact** `mac` and
`ip` filters alongside the substring `search`, because a substring match on a
MAC also returns unrelated devices whose address happens to contain the same
bytes.

`mac` is normalised before matching, so `AA-BB-CC-DD-EE-FF`, `aabb.ccdd.eeff`
and `aa:bb:cc:dd:ee:ff` are the same query — a lookup that answers "no lease"
because the operator pasted a different separator is worse than one that
errors.

### Example: Multiple Pools in One Subnet (10.1.2.0/24)

| Pool Name | Range | Type | Notes |
|---|---|---|---|
| Infrastructure | 10.1.2.1–10.1.2.20 | excluded | Gateways, servers — never DHCP |
| Static Only | 10.1.2.21–10.1.2.50 | reserved | Printers with static assignments |
| VoIP Phones | 10.1.2.51–10.1.2.100 | dynamic | Class: VoIP, option 150 (by API) |
| Workstations | 10.1.2.101–10.1.2.200 | dynamic | Standard lease, all defaults |
| Guest WiFi | 10.1.2.201–10.1.2.240 | dynamic | Class: Guest, options by API (no internal DNS) |
| Management | 10.1.2.241–10.1.2.254 | excluded | Network equipment |

---

## 3. Static DHCP Assignments

Static assignments bind a MAC address (or client identifier) to a specific IP, hostname, and optional per-host options. On a DHCPv6 scope the reservation can be keyed on the client's **DUID** instead, with no MAC at all (#3900).

```
DHCPStaticAssignment
  id, scope_id                  -- NOT NULL / ON DELETE CASCADE; part of the reservation's identity
  ip_address: inet              -- must fall inside the scope's subnet (422 if not — issue #619)
  mac_address: macaddr (nullable) -- primary identifier; required on a v4 scope, optional on a v6 one that has a duid (#3900)
  duid: str (nullable)          -- DHCPv6 DUID, canonical colon-hex; v6 scopes only (#368, #3900)
  client_id: str (nullable)     -- DHCP client identifier, kept for reference; Kea matches on the MAC (#6199)
  hostname: str
  description: str
  options_override: JSONB (nullable)  -- host-specific options
  ip_address_id (FK → IPAddress)      -- linked IPAM record
  deleted_at, deleted_by_user_id, deletion_batch_id  -- soft-delete, as a cascade child of the scope (#617)
  created_by_user_id, created_at
```

`scope_id` cannot be re-pointed. Kea renders a reservation *nested inside* its
scope's `subnet4` stanza and Windows binds it to the scope's network address, so
there is no renderable form of a relocated reservation — a body `scope_id` on
create/update is rejected with a `422` (issue #619). To move one, delete it and
re-create it under the target scope.

**Identifier rules (#3900).** A CHECK requires a MAC or a DUID, and the API refines that per address family:

| Scope | Accepted identifiers | Kea renders |
|---|---|---|
| IPv4 | MAC (required). A `duid` is a 422: nothing would ever match it | `hw-address` only. Kea takes one identifier per reservation, so a stored `client_id` is not rendered |
| IPv6 | a `duid`, a MAC, or both | `duid` when set, otherwise `hw-address` (Kea matches it via `host-reservation-identifiers`) |

A DUID is hex octets (`:`, `-` or `.` separators allowed), 3 to 130 octets per RFC 8415 §11.1 (DUID-LLT, -EN, -LL and -UUID all fit), and is stored lowercase with colons, the form Kea reports on a lease. It must be unique within a scope (409). A MAC must be unique within the group **per address family**, so one dual-stack host can hold a v4 reservation and a v6 one under the same MAC; they are two reservations in two scopes, linked by the shared hostname (so the A and AAAA records share one FQDN). Windows DHCP and FortiGate render MAC-keyed reservations only, so a DUID-only reservation is skipped there.

**A taken name is confirmed first** ([#6229](https://github.com/spatiumnorth/spatiumddi/issues/6229)). Creating a reservation, or changing its hostname or address, answers 409 with `detail = {warnings, requires_confirmation: true}` when another address of the same family already has that name in the zone; send `force: true` to reserve it anyway. Automation that reserves one name for several addresses on purpose must send it. See [IPAM §15.11](IPAM.md#-1511-ip-assignment-collision-warnings).

On upgrade, migration `f3a7c1d94e52` rewrites a DUID stored before validation in the canonical form when it parses, clears a blank one, and, where two live reservations of one scope share a DUID, keeps it on the oldest and leaves the others keyed on their MAC. An IPAM address linked to a reservation that carries a DUID gets that DUID too.

### Static Assignment UI Workflow

Static assignments are **created from the IPAM side**, at IP-allocation time. A
static is a child of a DHCP **scope** (it carries `scope_id`), and Kea renders
reservations per scope — so **a scope for the subnet must exist first**, or there
is nothing for the reservation to attach to and Kea's `reservations` array stays
empty.

**Prerequisite — create a scope for the subnet.** A scope lives on a DHCP
**server group** that has at least one Kea member (DHCP is group-centric —
scopes / pools / statics / classes all belong to the group). Create it from
**IPAM → the subnet → DHCP tab → Create Scope**, or from
**DHCP → the server group → Scopes tab → "+ Serve leases on subnet…"** (pick the subnet). A dynamic pool is optional;
the scope alone is enough to emit the `subnet4` block that reservations hang off.

**Create the reservation — two equivalent paths:**

*From the DHCP page:* **DHCP → the server group → "Static Assignments" tab →
New static assignment**. Pick the scope (a picker appears when the group has
more than one), then enter the MAC + IP + hostname and save. Edit and Delete
live on the per-row right-click menu. Creating / editing / deleting a
reservation requires `write` / `delete` on `dhcp_static` (the built-in DHCP Editor role holds `admin` on it).

*From IPAM (at allocation time):*

1. **IPAM → select the subnet → "Allocate IP"** (the primary header button; also
   reachable from a free-range gap row or the subnet context menu).
2. In the **Allocate IP Address** modal set **Type / Status = `static_dhcp`**.
3. Enter the **MAC address** (required — see caveat below) and set the
   hostname. There is no scope picker: the server puts the reservation on
   the subnet's sole matching-family scope itself. If no scope exists for
   the subnet yet, the modal says so and offers a **Create a scope** button
   that opens the scope modal inline.
4. Click **Allocate**. IPAM creates the address row with
   `IPAddress.status = static_dhcp` and the server syncs a
   `DHCPStaticAssignment` behind it in the same request
   (`sync_static_for_ipam_row`, #1628) — no second call from the browser.

The same sync runs on **Edit**, on **bulk-edit**, and in the **address
importer**: flipping a row into `static_dhcp` creates its reservation,
changing its MAC / hostname updates the reservation in place, and flipping
it away (or clearing the reservation state) removes the reservation, with its
options, client ID and description; it does not go to the Trash. The console
says so before it saves (the status badge asks, Edit and Bulk edit show a
notice, the import preview marks the row), and the answer of the save names each
reservation that went (`dhcp_static_warning`, bulk edit's `warnings`, the
import's `dhcp_warnings`). A save
never overwrites a reservation's description with the IPAM row's empty one.

**A status change that gets no reservation says so (#6492).** Setting
`static_dhcp` from the address table or by Bulk edit shows why none was made (no
scope or several, a MAC clash, no `dhcp_static` grant, or no MAC): in
`dhcp_static_warning` on a single edit, in `warnings` on a bulk edit. The DHCP
Pool cell reads **No reservation** for such a row.

**A save says what it changed on the other side (#6120).** An address and its
reservation can be out of step: an edit the acting user had no `dhcp_static`
grant to carry over, a MAC clash, or a Restore from the Trash that kept an
edited address. The next save of either one settles that, even a save of only a
description, and may remove the reservation or put its values back on the
address. When it changes something the caller did not ask for, the answer says
what, in one sentence with the old and new values:

| Save | Where the sentence is |
|---|---|
| Address create / edit | `dhcp_static_warning`, with `dhcp_static_changed: true` |
| Address bulk edit | `warnings` |
| Address import | `dhcp_warnings` |
| Reservation create / edit (REST) | `warnings` |
| Copilot / request portal apply | `dhcp_static_warning` (address), `warnings` (reservation) |
| Restore from the Trash | `warnings` |

The console shows it before the dialog closes, and the audit log has a row for
the other object. Nothing is said when the other side did not change, or
changed only as asked (for example, moving a reserved address off
`static_dhcp` removes its reservation). Values are named only to a caller who
may read that object; anyone else is told which fields changed. The result of
an approved request names no values at all, because the requester reads it too.

Either way, the Kea agent picks up the new `ConfigBundle` (a group wake fires +
the ETag shifts) and renders the host reservation within seconds. The **Static
Assignments** tab lists every reservation across the group's scopes.

**Addresses a reservation asks about, or is refused (#6488, #6489).** The
network and broadcast address of an IPv4 subnet are refused (409), as Allocate IP
refuses them. Two cases need a confirmation: the subnet's **gateway**, and an
address IPAM holds for **another host** (allocated, reserved, deprecated,
discovered or leased, with another MAC, or with no MAC and another name; this
includes an address another server group reserves for a different device). The
REST create, and an update that moves the reservation, answer 409 with
`{"warnings": [...], "requires_confirmation": true}`; send `"force": true` to go
on. The console shows the lines and a **Save anyway** button. A request and a
Copilot proposal say the same sentence in their preview, and approving is the
confirmation. A reservation for the same device (its MAC or DUID, or its name on
a row that has neither) is taken without a question. Imports, the Windows pull
and a `static_dhcp` status set from IPAM do not ask.

**Deleting a reservation** gives back what was there before. A row it took over
(another host's, a hand allocation of the same device, or the gateway's) returns
to its earlier status, and for another host its earlier name, MAC and DNS
records. Where two server groups reserve the address, the last of the two to go
gives it back. The gateway, network and broadcast rows stay what they are. Any other
address is freed (#6134): the IPAM row goes back to
`available` and loses what the reservation put on it (name, MAC, DUID); the
description, tags, custom fields and owner stay. The A / AAAA and PTR records
are removed. Where a live lease already holds the address, the row becomes that
lease's row instead.

The address's **DNS aliases go to the Trash** (#6135). The delete confirmation
lists them, and so does `GET /api/v1/dhcp/statics/{id}/delete-preview`
(`alias_count`, plus the names of those you may read). A superadmin can restore
them from Administration → Trash once the address is reserved or allocated again
**under the same name** in the same subnet. While the address is free, under
another name or gone, the restore is refused (409): add the alias anew.
Deleting a scope is different: a soft delete keeps an address that has aliases,
and its aliases, until the Trash purge deletes them for good.
`GET /api/v1/dhcp/scopes/{id}/delete-preview` and the delete dialog give the
count.

Before this fix the freed address kept the name, so **Sync DNS** reported its
withdrawn records as missing. An `available` address that still carries a
client's MAC or DUID is now listed apart, under **Free addresses not published**
(`held_back` in `dns-sync/preview` and the count in `dns-sync/summary`): the sync
and auto-sync neither create nor delete its records, and saving it in Edit IP
under the same name does not publish it. An `available` address with a name you
typed, and no MAC or DUID, is published as before. To publish a held-back name,
set the address to `allocated`.

If an earlier sync already republished a deleted host, its records keep
answering: the list marks it "Records still answer". They are not offered as
stale, because nothing tells them from a name you want on a free address. Clear
the hostname on the freed address to withdraw them.

**Caveats / common "nothing happened" traps:**

- **A MAC is mandatory — a blank MAC is rejected, not silent.** Allocating a
  `static_dhcp` address without a `mac_address` returns **422**
  (`mac_address is required when status is 'static_dhcp'`) from both the
  `create` and `next-address` endpoints, so **nothing is created** — neither the
  IPAM row nor the reservation. The same 422 answers an edit that sends
  `mac_address: null` for a row that is (or is becoming) `static_dhcp`.
- **`static_dhcp` with a MAC but no unambiguous scope creates the IPAM row and
  warns.** If no DHCP scope serves the subnet, or several scopes match, the
  IPAM address is created but no reservation is — the server does not guess —
  and the response (or import result) carries a `dhcp_static_warning` saying
  so instead of silently skipping it. Create exactly one scope for the
  subnet, then re-save the row.
- **A conflicting reservation is not left as `static_dhcp`.** If another
  reservation already holds the device's MAC or the address, no reservation is
  made and the address is stored as `allocated` (an existing `reserved` row
  stays `reserved`), with the MAC, hostname and description as typed and a
  warning saying so. This applies to a create, an edit, a bulk edit and an
  address import (#6482).
- **The sync needs the `dhcp_static` permission.** Creating or updating a
  reservation through IPAM requires the acting user's `write` grant on
  `dhcp_static`; removing one requires `delete` — the same grants the DHCP
  statics endpoints enforce. Without the grant the IPAM write still succeeds
  but the reservation is left untouched and the response carries the
  permission warning (GHSA-44ph). Direct reservation CRUD on the DHCP side
  takes the same `dhcp_static` grants, as above.
- **Deleting the address follows the same rule.** Deleting an IPAM row (or
  purging orphans) removes the reservations linked to it, on the DHCP server
  too, so it needs `delete` on `dhcp_static`. Without it the delete is
  refused with 403 rather than leaving a reservation behind a row that no
  longer exists (GHSA-hxpx). Each reservation a delete removes writes its own
  `dhcp_static_assignment` audit row.
- **No backfill for rows from before the server-side sync.** A `static_dhcp`
  row created before #1628 that never got its reservation is not repaired
  in the background: it gets one the next time it is saved, or when it is
  re-imported with `overwrite`.

### Troubleshooting — reservations render empty in Kea

Reservations are emitted **per subnet**, nested inside each `subnet4` / `subnet6`
object — there is no top-level reservations list, so check the `reservations`
array *inside* the relevant `subnet4`. If a reservation you created never shows
up, walk this checklist — each item is a real, mostly-silent drop point:

- **The static was never actually created.** Confirm it exists via
  `GET /api/v1/dhcp/scopes/{scope_id}/statics` or the group's Static Assignments
  tab. If it's absent, distinguish two cases: the allocation was
  **rejected** (a blank MAC 422s the whole allocation — nothing was created), or
  it **succeeded without mirroring** (a MAC was given but there was no scope —
  or several — or the acting user lacked the `dhcp_static` grant; the response
  carried a `dhcp_static_warning` naming which). See the caveats above.
- **The scope is inactive.** Only `is_active = true` scopes (and the statics
  under them) are assembled into the config bundle — a disabled scope silently
  drops every reservation it holds.
- **The scope's subnet was deleted.** If the `Subnet` backing a scope is gone but
  the scope survived, the scope and all its statics are silently skipped during
  bundle assembly.
- **The scope's group has no Kea member.** A server not attached to a group (or a
  group with zero Kea members) renders an empty bundle — nothing polls for the
  reservation.
- **The reservation IP is outside the scope's subnet.** Rejected with a `422`
  since issue #619 — but a row created *before* that landed (or written by an
  importer) can still be out of range, and Kea rejects the *entire* config at
  load when a host reservation falls outside its subnet, so one out-of-range IP
  makes **all** statics on that server silently fail while the agent keeps
  serving its last-good config. Keep the reserved IP inside the subnet CIDR.
- **Pure-SLAAC IPv6 scopes emit no reservations by design** — a v6 scope in
  SLAAC-only mode has no stateful addressing role, so its `reservations` is
  always empty.

### Conflict Detection

`create_static` / `update_static` reject (never silently) on:
- **Duplicate MAC within the server group** — a MAC can be reserved only once
  across every scope in the same group (409).
- **IP outside the scope's subnet** — 422 (issue #619). See §16 for the
  rationale.
- **A body `scope_id`** — 422 (issue #619). The scope comes from the path on
  create and cannot change on update.
- **Malformed IP** — 422.
- **Malformed hostname** — 422. The reservation hostname is operator-entered,
  so it is validated against the RFC 1123 host rule rather than sanitized (see
  `DNS.md` §18).

An IP inside a `dynamic` pool is **not** a conflict: a reservation there is the
normal way to pin a device, and every driver honours it (#631; see §16).

---

### Re-provision a lease to a static address (issue #1287)

The usual way to onboard a UPS card, BMC, printer or camera: it plugs in,
takes a lease from a small dynamic pool under its factory hostname, and is
then moved to a permanent address with a real name. One preview + commit does
the whole move for a DHCPv4 lease on Kea:

- `GET /api/v1/dhcp/leases/{lease_id}/reprovision/preview` (optional
  `target_ip`, `hostname`) — read-only. Picks the **first free address in the
  scope's `reserved` pools** (the static range: held for static assignments,
  never rendered into Kea), or, for a scope without one, the first free address
  outside every dynamic and excluded pool. Shows why it chose it, the
  reservation, the A + PTR records created under the new name, the lease
  mirror and DNS records removed, the servers whose lease is deleted, and when
  the device is expected to move.
- `POST /api/v1/dhcp/leases/{lease_id}/reprovision` with `{"target_ip", "hostname"}`
  — superadmin, like the two steps it replaces. Re-runs every check and
  creates the reservation through the IPAM-row path (`static_dhcp` row →
  `sync_static_for_ipam_row`, #1628): reservation, driver push, A + PTR, audit.

What happens to the old lease depends on whether the device still holds it
(`old_lease` in the preview):

- **`kept_until_moved`** (live lease): nothing is deleted. The device keeps
  using its address until it moves, and the lease keeps Kea from handing that
  address to anyone else. With a reservation for the MAC elsewhere, Kea NAKs
  the next RENEW / REBIND; the device rediscovers and takes the reserved
  address, Kea drops the old lease, and the lease-event path removes the IPAM
  mirror and its DDNS records. (Deleting the lease up front does not work: Kea
  answers a RENEW for an address it holds no lease for with silence, not a
  NAK, so the device would keep the address until the lease ran out while Kea
  could give it to another client.)
- **`removed_now`** (the lease is expired or released): every copy of the
  lease in the group, its IPAM mirror and DDNS records are removed before the
  reservation is created, plus a `lease4_del` agent op per Kea server so a
  later lease snapshot cannot bring the lease back. The two commits keep a
  reused factory name's delete and create apart (#1489).

Refused: a target inside a dynamic pool (the point is to leave it) or an
excluded range, an address already in use, a MAC that already has a
reservation in the group, a name another address holds in the zone, a subnet
served by more than one scope, DHCPv6, and groups with a Windows DHCP or other
agentless server (Windows wants its reservations inside the scope range,
#631) — follow-ups.

In the UI, a superadmin finds **Re-provision to static…** in the DHCP server's
Leases tab (right-click an active lease) and in the right-click menu of a
lease-mirror ("Managed by DHCP") row on the IPAM subnet view; both open the
same preview-then-commit dialog.

When the device moves: at its next renewal (T1, half the lease) when Kea
NAKs it, or right away if it is rebooted. FORCERENEW (RFC 3203) is not used;
embedded management cards rarely support it.

The Kea agent also reads the memfile's deletion marker right: Kea records a
deleted lease by appending it again with `valid_lifetime` 0 and state 0, which
the agent used to report as an *active* lease (bringing the lease, its mirror
and its DNS records straight back). It is now reported as expired.

MCP: `preview_reprovision_lease` (read-only, on by default) and
`propose_reprovision_lease` (copilot proposal; the picked address is pinned into
the proposal so Apply moves the device where the preview said). The proposal
tool is off by default, like `propose_create_dhcp_static`: it removes the lease
from every Kea server in the group and drops DNS records, so an admin enables
it per install.

## 3a. Scope deletion, cascade, and restore

Deleting a DHCP scope is a **soft delete** by default: the row is stamped
(`deleted_at` / `deleted_by_user_id` / `deletion_batch_id`), disappears from
every read surface, and is recoverable from **Administration → Trash** for the
retention window (`PlatformSettings.soft_delete_purge_days`, default **30
days**) before the nightly purge sweep hard-deletes it. `DELETE
/api/v1/dhcp/scopes/{id}?permanent=true` skips the trash — but the UI never
sends that flag, so the soft path is what an operator actually exercises.

Four things happen on that path. Each was a shipped bug until `2026.07.11-1`
(issues #616–#619, migration `b3e7d21c9f04`).

### Pools and reservations cascade with the scope (#617)

`DHCPPool` and `DHCPStaticAssignment` carry `SoftDeleteMixin` and ride the
scope's `deletion_batch_id`
(`backend/app/services/soft_delete.py::_collect_descendants`), so one **Restore**
brings the scope back **whole** — its ranges and its reservations with it. They
are cascade-only children: never soft-deleted on their own, never listed in the
trash individually (`SOFT_DELETE_RESOURCE_TYPES` deliberately omits them), but
present in `TYPE_TO_MODEL` so `restore_batch` sweeps them.

Before this, a scope was treated as a cascade **leaf** — its pools and
reservations stayed live and un-stamped under a hidden parent:

- still answering `GET /api/v1/dhcp/scopes/{id}/statics`,
- still enforcing the group-wide MAC conflict check, which `409`'d naming a
  scope UUID the operator could no longer see,
- still visible to the `find_dhcp_statics` MCP tool,
- and the approval-workflow preview reported a **zero blast radius** for a scope
  holding hundreds of reservations.

The reservations of one deleted scope are checked against each other too (#6029).
An address kept through the Trash can still be edited: a MAC or DUID that another
of those reservations holds stays on the address, with a warning, and does not
reach the reservation. If two of them already hold the same one, Restore answers
409 naming both addresses; change it on whichever of the two is still in IPAM,
then restore.

Restore is conflict-checked per row: while the scope sat in the trash a live
scope in the same group may have claimed one of its MACs, so
`default_conflict_check` refuses the restore rather than resurrecting a
group-wide duplicate the create path would have refused. The two reservation
uniqueness rules are **partial** unique indexes (`WHERE deleted_at IS NULL`), so
a trashed reservation never holds the `(scope, mac)` / `(scope, ip)` slot against
a live one.

A reservation's address normally leaves IPAM with the scope and is re-created on
Restore. One that something hangs off (a DNS alias, an E911 binding, a device
descriptor) stays, and can be edited meanwhile. An edit by a user who may write
reservations reaches the trashed reservation too (#5651). One that does not (no
`write` / `delete` on `dhcp_static`, a MAC clash) stays on the address: Restore
leaves the address as it is and warns that the restored reservation is out of
step (#5925).

### Agentless write-through fires on the soft path (#616)

Soft-delete means *stop serving*, and that has to hold on every backend. Kea
members converge on their own — a stamped scope drops straight out of the
rendered `ConfigBundle` and the ETag shifts. **Agentless** members (Windows DHCP
today) only converge on an explicit push, and `push_scope_delete` previously ran
**only** on the `permanent=true` branch. Since the UI never sends that flag, a
UI-deleted scope vanished from SpatiumDDI and from Kea's rendered config while
the Windows DHCP server kept serving it — **and its reservations** — forever.
Nothing removed it later either: the trash permanent-delete skips the
write-through hooks, and the purge sweep is a Core `DELETE` that runs no Python.

The push is now driven off the **soft-delete batch**
(`backend/app/services/ai/operations_risky.py::_push_agentless_scope_deletes`)
rather than a hand-rolled per-handler query, so **every** delete whose cascade
can reach a scope — scope, subnet, block, space — is covered, and a new ancestor
type added to `_collect_descendants` cannot silently skip it. Order is
load-bearing: the push runs *before* `apply_soft_delete` stamps the batch, or the
global filter would hide the subnet the push needs to resolve the scope's CIDR.

**Restore pushes the inverse** — `push_scope_restore` re-creates the scope, its
exclusions, and its reservations on every Windows member. It is
best-effort by design (failures are logged, not raised): a `502` from an
unreachable Windows box would roll the DB restore back and make the row
*unrestorable*, which is the opposite of what a recovery action should do.

### Deleting a server (#2290, #6977)

Deleting a DHCP server, on the DHCP page or by revoking the appliance it is on,
marks the server and is answered at once (`202` on the DHCP page). A worker does
the rest. With the answer the server is out of its group:

- an HA partner gets a config without it and serves on its own, as soon as it
  asks for one;
- its agent is answered `404`. After a delete on the DHCP page an agent that
  still runs registers again and is a new server under the same name, in the
  group again, as before
  ([Recovering from an accidentally deleted server](../TROUBLESHOOTING.md#recovering-from-an-accidentally-deleted-dns-or-dhcp-server));
- it takes no change any more (`409`). It stays listed as **Removing…** under the
  group it was in, until the worker is done.

The worker works in batches, so nobody waits for the whole server. It takes
minutes when the server has a large log or thousands of leases, and longer when
those have names in DNS:

1. It takes the server off the lines of its **activity log**. The lines are kept,
   with the server's name, until the log retention removes them.
2. It purges its **leases** through the same teardown the expiry sweep uses: each
   lease's `auto_from_lease` IPAM mirror is freed and its DDNS A/PTR retracted,
   unless an HA / failover partner (or another client on the server) still holds
   an active lease on the address, in which case the shared mirror and DNS stay.
   When a server of that name is in the group again by then, only the old lease
   rows go: the server reports the leases it has, and its clients keep their
   addresses and names.
3. It deletes the server, with its metrics and its lease history.

The hourly mirror sweep also frees any `status="dhcp"` mirror that no lease row
backs, healing servers deleted before this fix, and what a server that came back
did not report again.

When a removal has not come to its end after five minutes, because the worker or
Redis was away or an error stopped it, a sweep starts it again every minute, and
it resumes where it stopped. After six hours the "server unreachable" alert names
the server.

### One address reserved by two server groups (#6079)

A subnet can have a scope in two server groups, for example while it moves from
one group to the other, and both can reserve the same address. IPAM has one row
for it, which carries the reservation written last. When that reservation goes
(its scope is deleted, it is deleted on its own or moved to another address, an
import overwrites its scope, or the Windows server no longer lists it), the row
goes to the other reservation: its MAC and host name, with the DNS records
republished under that name. Aliases and device records stay on the row. A
reservation in the Trash, or in a trashed scope, does not count, and neither does
one whose scope goes in the same delete. Restoring the deleted scope does not
take the address back; the restore says so.

### The IPAM mirror is released on wholesale deletes (#618)

A reservation owns an `ip_address` row at `status="static_dhcp"`, back-linked via
`IPAddress.static_assignment_id`. `_detach_ipam_for_static` used to live in the
router, so it was only reachable from the per-reservation CRUD handlers — every
path that destroys reservations *in bulk* (FK `CASCADE`, or a Core `DELETE`: no
Python runs) stranded the mirror at `status="static_dhcp"` pointing at a
reservation Postgres had already dropped. Not allocated, not free, not
reclaimable by any sweeper.

It is now `backend/app/services/dhcp/static_ipam.py` —
`detach_ipam_for_static` + `detach_ipam_for_scope_statics` — and wired into every
wholesale path:

| Path | Where |
|---|---|
| Scope permanent-delete | `services/ai/operations_risky.py::_apply_delete_scope` |
| Trash permanent-delete | `api/v1/admin/trash.py::permanent_delete_from_trash` |
| Nightly purge sweep | `tasks/trash_purge.py::_release_ipam_mirrors` |
| DHCP server-group delete | `services/ai/operations_risky.py::_apply_delete_group` |
| DHCP importer `overwrite` mode | `services/dhcp_import/commit.py` (keeps the addresses the file reserves again for the same MAC, and those something hangs off, as a scope going to the Trash does; see [MIGRATION.md](MIGRATION.md), #6000) |

The row is released to `available` (not `allocated`): a leftover `allocated` row
is skipped by the agent's lease-mirror refresh, so it would shadow a future
dynamic lease at that IP *and* never be reaped (#478). Migration `b3e7d21c9f04`
repairs the rows already stranded by pre-existing hard-deletes.

### Deleting a server group (#1399)

A group that still holds a live scope cannot be deleted: `DELETE
/api/v1/dhcp/server-groups/{id}` answers `409`, as it does while the group
holds servers, and so do the two-person approval queue and the Copilot,
which read the same preview. Delete the group's scopes first. The console's
Delete Server Group reads the group's servers and scopes before it offers
the delete: while the group holds either, the dialog says what it holds and
offers no delete, so the `409` is only the backstop. A scope already in
Trash does not block the group, but it goes with it: deleting the group
deletes its scopes in Trash for good, with their pools and reservations, and
the console's dialog and the approval preview say so. A DNS server group
behaves the same way for its zones.

The leases of those scopes in Trash are torn down first, in committed
batches, before the group goes (#3744). When more of them are left than the
request can tear down in 10 s (a scope trashed moments before, with its own
background teardown still running), the delete answers `409` with
`Retry-After: 60` and hands the rest to that teardown; retry once it has
finished.

### A reservation Windows holds at another address (#6481)

Windows keeps one reservation per device (client id) in a scope. Saving a
reservation in SpatiumDDI for a device that has one on the server at another
address, for example one made in the Windows console since the last Sync,
moves it. The save answers with a warning naming the address whose reservation
was removed (`warnings` on a reservation, `dhcp_static_warning` on an address,
`dhcp_warnings` on an address import), and an IPAM address left there as
`static_dhcp` for that device becomes `allocated`.

### A reservation removed or moved on a Windows server (#620, #6025)

The Windows pull diff-merges a scope's reservations by MAC, so an unchanged one
keeps its row and its IPAM mirror. A reservation the server no longer lists is
deleted with its mirror row, **unless another scope reserves the address** (see
above, #6079) **or something hangs off it**: a DNS alias, OT device, BACnet/IP
device, multicast membership or DICOM AE. That address is kept, as Delete Scope
keeps it: `allocated` with no reservation, or taken over by a new client's
reservation of the same address. An address only an E911 binding names, which
nothing reserves any more, is freed and the binding deactivated (#3964).

A reservation that **moves** to another address takes its aliases and device
records with it (an A / AAAA alias is published again at the new address). If
the new address already has its own OT device, or the same multicast
membership, the old address is kept, with no name, for what could not move.
The same applies when a reservation's address is edited here. Reservations that
swap addresses (or rotate three or more) keep their own IPAM rows, which change
address with them, so each host's aliases, device records, tags and description
stay with that host.

The poll runs unattended, so it says what it kept: `addresses_kept` in the
**Sync leases** answer and in the sync's audit row, a
`dhcp_pull_reservation_addresses_kept` log line, and an `ip_address` audit row
per kept address. The empty-wire floor (#482) still applies: a poll that reports
no reservation at all removes none.

The `IPAddress.static_assignment_id` `varchar` → `uuid` FK retype is still
deferred: it breaks the #296 rolling-upgrade contract and needs a two-release
expand/contract.

---

## 4. DHCP Client Classes

Client classes let you define rules for how clients are categorized and which pool or options they receive.

```
DHCPClientClass
  id, group_id          -- all members of the group get the same classes
  name: str             -- e.g., "VoIPPhones"
  match_expression: str -- Kea expression
                        -- e.g., "option[60].hex == 'Cisco7960'"
                        -- compiled from match_spec when that is set
  match_spec: json|null -- structured option 82 match (#54); NULL = hand-written
  description: str
  address_family: ipv4 | ipv6 | dual   -- which Kea daemons get it (#1229)
```

Classes are referenced by pool `class_restriction` field. The DHCP driver translates these to server-native syntax.

The reference is by name, and Kea accepts a name it does not define (the pool then matches nobody), so the API guards it (#2285): renaming or deleting a class, or deleting a device policy, is refused with a 409 while a pool in the group (or another class's `member()` test) still names it; a pool naming a class that does not exist is a 422. A dangling restriction that still reaches a bundle is rendered as stored (fail closed, never opened to every client) and logged as `dhcp_pool_restricted_to_undefined_class` when the set of dangling references changes.

**Class tests Kea can load (#6543, #6544).** Kea reads classes in order and refuses the whole configuration for a `member()` naming a class it has not read yet. Classes are therefore sent after the classes they name, otherwise in the order they were made. A save is refused for a class with no name, a test with unbalanced parentheses or a double quote, and a `member()` naming its own class, a class that does not exist (built-in names such as `KNOWN`, `ALL`, `VENDOR_CLASS_*` and `HA_*` are fine) or one that leads back to it. A stored class that breaks one of these is left out, with the same warning as above. Names and option values outside Latin-1 are written to Kea as UTF-8; an agent older than the control plane still escapes them, which Kea refuses.

### Relay agent (option 82) matching (#54)

A switch or relay that adds DHCP option 82 (RFC 3046, relay agent
information) tells the server which port a request came in on: the
circuit ID (sub-option 1) and the remote ID (2), often the subscriber ID (6).
A class can match on them without anyone writing Kea syntax. Send
`match_spec` instead of `match_expression`; the API compiles it and stores
the result in `match_expression` in the same write, so the bundle, the agent
and the ETag see an ordinary class.

```json
{
  "kind": "relay_agent",
  "combine": "all",
  "conditions": [
    {"sub_option": 1, "op": "starts_with", "encoding": "text", "value": "eth0/"},
    {"sub_option": 2, "op": "equals", "encoding": "hex", "value": "AA:BB:CC:01:02:03"}
  ]
}
```

`combine` is `all` or `any`. Up to 16 conditions, in the order you give them.
`sub_option` is any number 1-255 (1 circuit-id, 2 remote-id, 6 subscriber-id,
12 relay-id are the usual ones). `value` is 1-255 bytes, typed as `text`
(matched as its UTF-8 bytes) or `hex` (`0x`, `:`, `-`, `.` and spaces are
stripped; an odd number of digits is refused). It is stored normalised: hex
uppercase with no separators, text as typed.

| `op` | Matches when |
|---|---|
| `exists` / `not_exists` | the sub-option is / is not present |
| `equals` | the sub-option's bytes equal the value |
| `not_equals` | the sub-option is present **and** differs |
| `starts_with` / `ends_with` | the value is a prefix / suffix of the sub-option |
| `slice` | the bytes at `offset` (0-254), as long as the value, equal it |

`not_equals` requires the sub-option to be present because Kea reads a
missing sub-option as an empty string, so a bare "not equal" would also match
every client that is not behind a relay. To include those, add a
`not_exists` condition under `any`. A value shorter than the sub-option's
tail, or a slice past the end, simply does not match.

Every operand reaches Kea as a number or as a hex literal built from bytes,
never as a quoted string (Kea has no escape for `'` in a string literal), so
no value an operator types can change the expression or break the config.

**Rules.** An option 82 match is DHCPv4 only (`address_family` must be
`ipv4`; 422 otherwise). It is rendered by Kea only: a group whose servers are
all Windows DHCP (or FortiGate) refuses it with a 422, and manage option 82
policies on the Windows server itself. An empty group is allowed (servers may
join later), as is a mixed one, where only the Kea members render it. The
rule holds the other way round: a Windows or FortiGate server cannot join (or be
moved into) a group that already holds an option 82 class. A
request carrying both `match_spec` and a `match_expression` that is not what
`match_spec` compiles to is a 422; send one. On update, `match_spec: null`
converts the class to a hand-written one and keeps the compiled text as the
starting expression; an expression-only update of a builder class is a 422
telling you so.

`POST /api/v1/dhcp/client-classes/compile-match` takes `{"match_spec": ...}`
and returns `{expression, warnings, windows}` without writing anything (it
needs only read access); the UI previews with it. `windows.supported` says
whether a Windows DHCP policy could express the same match; nothing is pushed
to Windows in this release.

**Pools.** A class steers a pool through its `class_restriction`. Kea does not
decide the pool by class alone: a pool with no restriction is open to every
client, so a client matching a class can still be given an address from an
open pool in the same subnet. To keep a port's clients in one range, restrict
every pool in the subnet.

**Renewals need more than the class.** A client renews by unicast at half its
lease time, with no relay in the path, so its renewal carries no option 82
and a class built on it stops matching. Kea can remember the relay
information from the first request (`stash-agent-options` together with
`store-extended-info`); without both, the renewal of a lease that came from a
class-restricted pool is NAKed (measured on Kea 3.0.3). Turning these on from
the class is tracked separately; until it ships, a group that depends on an
option 82 pool restriction needs both set in its Kea configuration.

**In the UI.** The client class dialog has an Expression / Relay agent
(option 82) switch. The builder offers the named sub-options (1 circuit-id,
2 remote-id, 6 subscriber-id, 12 relay-id) or any code from 1 to 255, the
operators above, a text or hex value, and an all / any combine, with a live
preview of the compiled Kea test from `compile-match` (the server's refusal is
shown inline). Switching a saved builder class to Expression asks for
confirmation and saves it as a hand-written class (`match_spec: null`);
builder classes carry an "Option 82" badge in the Client Classes tab. A
Windows-only group refuses the save with the server's 422 message.

The Copilot can read these (`list_dhcp_client_classes` returns `match_spec`,
`count_dhcp_client_classes`) and stage one with
`propose_create_dhcp_client_class`; the operator's Apply performs the write
through the same checks as the REST create.

### Address family (#1229, #1295)

Kea runs one daemon per family, and a class goes only into the daemons its
`address_family` names. Every class used to go into both, and that broke
things two ways. First, some test tokens exist in only one daemon: `pkt4` and
`relay4` (option 82 matching) are DHCPv4-only, and `pkt6` and `relay6` are
DHCPv6-only. kea-dhcp6 rejects the whole config over a `pkt4` test, and
kea-dhcp4 does the same over `pkt6`. The agent then reverts the bundle for
**both** daemons. Second, one options map cannot serve both:
`dns-servers` is an IPv4 list in Dhcp4 and an IPv6 list in Dhcp6.

- `ipv4` / `ipv6` — the class and all its options go to that daemon only.
  The test may not use the other family's tokens; the API returns a 422
  saying which token and which family would take it.
- `dual` — the class goes to both daemons. The test may use neither
  family's tokens. Each option goes to the daemon it is valid in: an IPv4
  `dns-servers` to Dhcp4, `domain-search` to both, and `routers` to Dhcp4
  only, as before. The control plane works out the split, because only it
  holds the option tables, and ships it to the agent.

Named option lookups in a test (`option[host-name]`) are family-specific
as well, but by option name, which no short list covers. For those, Kea's
own check and the agent's revert (#882) are the backstop.

A pool that names a class its daemon does not define is fine to Kea, which
is exactly the danger: the pool loads and silently matches no client. So
the API refuses both ways of getting there. Changing a class's family is a
`409` while a pool in the family it would leave still restricts to it, and
the pools are named. Setting a pool's `class_restriction` to an operator
class not rendered for the pool's family is a `422`. Device-policy classes
and Kea's built-ins such as `KNOWN` are not checked.

Generated PXE (`pxe-…`) and phone (`voip-…`) classes are checked against
what the bundle renders (#3388). A pool may name one only while it exists
for that pool: a phone class while its profile is enabled and attached to
an active scope, a PXE class while its profile is enabled and bound to the
pool's OWN scope, since a PXE class is evaluated only in the scopes bound
to its profile (#2731). Anything else is a `422`. Taking the class away
while a pool names it is a `409` naming the pools: disabling a PXE
profile, unbinding it from the pool's scope, deleting a rule (#3374);
disabling, deleting or detaching a phone profile, or deleting or
deactivating the last active scope it is attached to.

The Kea importer keeps the daemon block each class came from. A class
defined in both the `Dhcp4` and `Dhcp6` blocks, with the same test and no
conflicting options, becomes one `dual` class. Otherwise the second copy
is flagged for manual review instead of being dropped.

Upgrading backfills the column (migration `c2f7a94e1d58`):

- A test using `pkt6` / `relay6` becomes `ipv6`.
- A test using `pkt4` / `relay4` becomes `ipv4`, including one that also
  uses a v6 token, which could never load in either daemon.
- Any other class becomes `dual` if its group has a live DHCPv6 scope,
  which is how it rendered before. Otherwise it becomes `ipv4`.

A bundle from a control plane older than this carries no family, so the
agent renders the class into both daemons as it always did.

Hand-authoring a match expression is not the only way to get a class:
[§17a](#17a-fingerprint-driven-device-policies-issue-700) compiles one
from fingerbank device classes, so "printers get a short lease and a
restricted resolver" does not have to start from Kea syntax.

---

### Option 43 vendor presets (#4490)

Wireless controllers find their controller through DHCP option 43, and each
vendor frames the payload differently. In a phone profile's editor, **Add
vendor preset...** takes a vendor and the controller address(es), shows the
encoded bytes, and on **Use this value** writes a `43` row into the option set
(replacing any earlier `43` row) and, where the vendor documents one, fills the
option 60 match so the option is offered to that vendor's devices only. The
value is stored as the plain hex the option library already uses for a binary
option, so Kea renders it as class-scoped `option-data` with the `binary`
definition for code 43. Phone profiles, and so these presets, are for Kea
server groups only: the console shows the **Phone Profiles** tab on a Kea group,
and no profile is written to a Windows DHCP or FortiGate server.

The option 60 match follows the preset: a match that an earlier preset or the
curated vendor filled, and that nobody edited, is replaced by the new preset's,
or cleared when that vendor documents none. A match you typed stays, and the
dialog says so. Enter in a controller address box does what **Use this value**
does, and does not save the profile.

| Preset | Bytes | Option 60 | Source |
|---|---|---|---|
| Ubiquiti UniFi | `01 04` + 4 address bytes | `ubnt` | Ubiquiti, "UniFi - Layer 3 methods for adoption" (`172.16.30.3` is `01:04:AC:10:1E:03`) |
| Cisco lightweight APs (WLC) | `f1` + 4 x count + each address | none required | Cisco document 97066 (`f108c0a80a05c0a80a14` for two WLCs) |
| Ruckus SmartZone / ZoneDirector | sub-option `06` / `03`, string length, the address as ASCII | none documented | Ruckus support article 000008703 (`060d3139322e3136382e312e313230`) |

Only layouts confirmed against the vendor's own documentation are bundled. Aruba
and other vendors are left out until their format can be confirmed, because a
wrong option 43 fails silently. The catalogue ships in the repository and makes
no outbound call. REST: `GET /api/v1/dhcp/vendor-presets` and
`GET /api/v1/dhcp/vendor-presets/{id}/encode?controller=<ip>` (repeat
`controller` for several); the Copilot tool `find_dhcp_vendor_presets` reads the
same data.

## 4a. DHCP MAC Blocklist

A group-level deny list. Any MAC address listed here is dropped on every scope served by every Kea and Windows DHCP member of the group — no leases, no response packets at all.

**A FortiGate member does not enforce it.** SpatiumDDI stores the block but does not send it to the FortiGate, so the device can still get a lease there and keeps its reservation. Block the device on the FortiGate itself. The MAC Blocks tab, the block dialog and answer on New Devices (`not_enforced_by`), the Copilot's `block_mac` preview and **Sync leases** say so, and name the server.

```
DHCPMACBlock
  id, group_id             -- every member blocks every listed MAC
  mac_address: MACADDR     -- unique per (group_id, mac_address)
  reason: str              -- rogue | lost_stolen | quarantine | policy | other
  description: str
  enabled: bool            -- soft-disable toggle
  expires_at: timestamptz  -- nullable; expired rows stay in DB, stripped from rendered config
  created_at, created_by_user_id
  updated_at, updated_by_user_id
  last_match_at, match_count  -- telemetry (wiring deferred)
```

**How each driver enforces the block**

| Driver | Enforcement | Update mechanism |
|---|---|---|
| Kea | Packets matching the reserved `DROP` client class are silently dropped before allocation. The agent renders active blocks as `hexstring(pkt4.mac, ':') == '…'` OR-clauses inside `DROP.test`. On DHCPv6 scopes the same class is rendered best-effort (#2268), see below. | ConfigBundle — blocklist changes shift the bundle ETag; agent long-poll picks them up and re-renders. |
| Windows DHCP | Server-level deny filter list (`Add-DhcpServerv4Filter -List Deny`). Deny filter is server-global — every scope on the server enforces it. | 60 s Celery beat task diffs desired-set against `Get-DhcpServerv4Filter -List Deny` and ships one batched PS script per WinRM round trip. |
| FortiGate | Not enforced. | None. The block sync leaves a FortiGate out. Block the device on the FortiGate itself. |

**What a MAC block can and cannot catch on DHCPv6.** A DHCPv6 packet has no hardware address field (Kea has no `pkt6.mac`), so the Dhcp6 `DROP` class derives the MAC from what the client sends: the link-layer address inside an Ethernet DUID-LL (type 3) or DUID-LLT (type 1) client-id, and the client link-layer address option (79, RFC 6939) that a first-hop relay may add (checked on both the innermost relay, which is the first hop, and the outermost, so a chain of relays is covered). It does **not** catch a client using DUID-EN or DUID-UUID, a DUID it randomised (many OSes generate a stable but non-MAC-derived DUID), a client that changes DUID, or a relayed packet whose relay adds no option 79. Treat the v6 block as a partial control: for a hard guarantee also block the device at the switch or router. Windows DHCP's deny filter is IPv4-only and does not apply to DHCPv6 scopes.

**On Windows, SpatiumDDI removes only the Deny entries it added.** Each one's description starts with `[SpatiumDDI] `. Unblocking, disabling or expiring a block removes that entry and nothing else. An entry without the marker is never changed or removed, with the one exception below. If a block's MAC already has such an entry, the sync adds nothing and keeps its description, and deleting the block leaves the device blocked on that server until the entry is removed on Windows. Editing a marked entry's description so that it no longer starts with the marker makes it yours. The MAC Blocks tab lists these entries per Windows server, read-only, as the last sync read them (`GET /dhcp/server-groups/{id}/mac-blocks/server-entries`); **Sync leases** on a server reads its list even with nothing blocked. A server whose list could not be read says so.

**Entries written before 1.1.2 are recognised once, by their exact text.** Releases 1.0.0 to 1.1.1 wrote no marker. Their description was the block's description, or its reason when that was empty, of which Windows keeps the first 127 characters. The upgrade records that text for every MAC block that exists at that moment, disabled and expired ones included, and the first successful sync of each Windows server compares it with the server's list. An entry for the same MAC with exactly that text is SpatiumDDI's: it gets the marker (rewritten in place, so the device is never unblocked in between) when the address is blocked then, and is removed when it is not (the block is disabled or expired, or was deleted after the upgrade). A change Windows refuses is tried again at the next sync. The log line `dhcp_mac_blocks_sync` names the MACs in `adopted_entries`. Everything else stays untouched and counts as an entry SpatiumDDI does not recognise, including an entry for a block whose description or reason was edited after it was pushed, and one with other or no text. A hand-added entry whose text is exactly a block's text for that MAC cannot be told from SpatiumDDI's.

**Blocks deleted before the upgrade stay on the server, and take effect.** Releases 1.0.0 to 1.1.1 never managed to remove an entry, so a Windows server can still hold entries for blocks that were deleted long ago. These cannot be recognised: a deleted block leaves nothing to match. Because those releases also left the Deny list disabled, such an entry did nothing until now; once the sync switches the list on for any active block of the group, the device it names is refused a lease again. Check before upgrading with `Get-DhcpServerv4Filter -List Deny`. Afterwards they are listed under **Other entries on the server** on the MAC Blocks tab (after a sync; **Sync leases** reads the list even with nothing blocked). Remove one on the Windows server with `Remove-DhcpServerv4Filter -MacAddress AA-BB-CC-DD-EE-FF`, or in the DHCP console under IPv4 > Filters > Deny.

**The Deny list is switched on for you, and that enforces the other entries too.** Windows ignores the entries of a disabled filter list, and the Deny list is disabled on a new server. When the group has at least one active block, the sync enables it (`Set-DhcpServerv4FilterList -Deny $true`), so every entry already in the list takes effect, not only the new block. Check the list on the server before adding the first block. **Sync leases** warns when the list holds entries SpatiumDDI does not recognise as its own. SpatiumDDI never disables the list again, and never touches the Allow list. Windows does not let one MAC be in both lists, so blocking a MAC that is in the Allow list is refused: the block is not enforced on that server and each sync reports the error until the Allow entry is removed. A change Windows refuses is reported as a sync error. A remove of an entry that is already gone, or an add of one that is already there with the same description, is not a refusal. One sync runs per server at a time: a periodic or forced sync that finds a server busy tries it again a few seconds later, and **Sync leases** during a running one warns that it left the Deny list to it.

Group-global is deliberate. Kea supports per-subnet via class/pool pinning; Windows doesn't support per-scope deny at all. A single "this device is bad, nowhere gets to serve it" rule is the usage pattern — per-scope precision is deferred until a concrete need surfaces.

**MAC input shapes** — the API accepts the common operator formats (`aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`, `aabb.ccdd.eeff`, or bare `aabbccddeeff`, any case) and canonicalizes to colon-separated lowercase server-side. Agents see canonical form only.

**Expiry** — null = permanent; setting `expires_at` in the past is idempotent with `enabled=False` (both filter the row out of the rendered config). Blocking the device again from New Devices or the Copilot's `block_mac` switches such a row on again with no end; **Block MAC** on the MAC Blocks tab refuses it and says to edit the row. The beat task scanning for Windows DHCP means expiry transitions propagate within 60 s even without a config push.

**UI** — DHCP server → "MAC Blocks" tab. Filter-as-you-type over MAC / vendor / IP / hostname; vendor column sourced from `oui_vendor` (opt-in feature, null when OUI lookup is disabled); IPAM cross-ref shows any `IPAddress` rows currently tied to the blocked MAC, with IP + subnet + hostname. Per-row edit toggles `enabled`, `expires_at`, `reason`, and `description` — the MAC itself is immutable so the audit trail for each MAC stays linear (rename = delete + re-add).

**Permission** — `dhcp_mac_block`. The built-in "DHCP Editor" role gets it automatically.

---

## 4b. Kea Lease Cache (#637)

Kea 3.0 (shipped from Alpine since 3.23) enables **lease caching** by default —
`cache-threshold: 0.25`. When a client re-requests a lease that still has more
than 75% of its lifetime remaining, Kea hands back the *same* lease with an
**unchanged expiry** and skips the lease-database write entirely.

That is a sensible default for a standalone Kea. It is **not** a safe default
for SpatiumDDI, because our lease pipeline is driven by exactly those writes:

```
kea-dhcp4 → memfile CSV write → agent tails the file → POST /dhcp/agents/lease-events
                                                          ↓
                                              DDNS record + IPAM lease mirror
```

Suppress the write and the lease event never happens — so a chatty client's DDNS
record and its IPAM "last seen" timestamp quietly go stale, with nothing in the
UI to indicate why.

So SpatiumDDI **renders the value explicitly rather than inheriting Kea's
default**, and ships it as an operator setting that defaults to **`0.0`
(disabled)** — i.e. every renewal writes through, exactly as on Kea 2.6. An
install upgrading across the Kea major keeps its existing behaviour with no
action required; operators who want the reduced database churn opt in.

| Setting | Where | Default | Meaning |
|---|---|---|---|
| `lease_cache_threshold` | `DHCPServerGroup` | `0.0` | Fraction of the lease lifetime (0–1). `0.0` disables caching. |
| `lease_cache_max_age` | `DHCPServerGroup` | `NULL` | Cap on how long a cached lease may be reused. `NULL` = uncapped (Kea's own default). |
| `lease_cache_threshold` | `DHCPScope` | `NULL` | Per-scope override. `NULL` = inherit the group. |
| `lease_cache_max_age` | `DHCPScope` | `NULL` | Per-scope override. `NULL` = inherit the group. |

Rendered as Kea's `cache-threshold` / `cache-max-age` on the `Dhcp4` / `Dhcp6`
root (group-wide) and on the individual `subnet4` / `subnet6` entry (per-scope
override).

> **`0.0` is a value, not an absence.** A scope with `lease_cache_threshold = 0.0`
> means "caching explicitly off for this scope" and must survive even when the
> group has caching on; `NULL` means "inherit". Every layer therefore tests
> `is not None` rather than truthiness — a truthy check silently converts an
> explicit disable into an inherit (and `"0"` is falsy in JS too, which is why the
> scope modal compares the input string against `""`).

Kea takes a `cache-threshold` below 1 only, so `1` is refused at save. A stored `1` is not sent: a scope then inherits its group, and a group has caching off.

---

## 4c. Packets lost before Kea reads them (#980)

A Kea server that is short of CPU does not slow down — it loses packets, in
the kernel, before the server ever sees them. Everything Kea can tell you
about itself stays green: it answers **100 % of what it reads**, its own
`pkt4-receive-drop` stays at zero, its health check passes, it heartbeats
normally and its pools have free addresses. The only symptom is clients
taking several retransmit rounds (4 s apart, and up) to get an address,
which from the server looks like somebody else's problem.

Measured on a 4 vCPU appliance serving a relayed burst: at 1,200 devices /
20 DORA per second, 32-48 % of first DISCOVERs had to be resent, while Kea
reported having answered every packet it received.

### Where the loss actually is, and where it isn't

Three counters, and only one of them moves:

| Counter | What it means | Moves here? |
|---|---|---|
| per-socket `sk_drops` of the sockets Kea serves from (`/proc/net/udp`; with `dhcp-socket-type: raw`, kea-dhcp4's AF_PACKET sockets, #1283) | the kernel found the receive buffer full and discarded the datagram | **yes** |
| `pkt4-receive-drop` / `pkt6-receive-drop` | Kea read the packet and discarded it (unparseable, `DROP` class, no subnet; on 3.2.1 also a queue eviction) | no |
| `pkt4-discover-received` vs `pkt4-offer-sent` | Kea answering what it read | always equal |
| `pkt4-queue-full` (#6297), or on Kea 3.0.x DHCPv4 arrivals − `socket_drop` − `pkt4-received` (#2889) | Kea read the request and then evicted it from its full packet queue | under bursts deeper than the queue — see [the queue below](#keas-packet-queue) |

Verified against kea-dhcp4 3.0.3: a run that lost **9,700** datagrams to
buffer overflow reported `pkt4-receive-drop = 0` for its entire duration.
All three are reported per 60 s bucket on `dhcp_metric_sample` as
`socket_drop`, `queue_evicted` and `receive_drop`. The first two are
treated as loss; `receive_drop` is not, and the agent takes queue evictions
out of it, so nothing is counted twice.

> **`receive_drop` is context, not a fault.** Kea counts a packet there when
> it reads one and throws it away — *including on purpose*. Verified against
> kea-dhcp4 3.0.3: a client matching a `DROP` client-class increments it once
> per packet, and a `DROP` class is exactly what the shipped
> [DHCP MAC blocklist](#4a-dhcp-mac-blocklist) renders; Kea's HA hook drops
> out-of-scope queries in `hot-standby` the same way. So the *DROPPED* line,
> the `N dropped` chip and the alert rule read `socket_drop` +
> `queue_evicted` and **never** `receive_drop` — a rule that counted it
> would fire permanently, and never auto-resolve, on any install with a
> blocklisted MAC or an HA pair.
> `receive_drop` is still surfaced beside it, labelled as what it is.

The server detail modal's **Stats** tab draws a dashed *DROPPED* line and a
red `N dropped` chip from `socket_drop` + `queue_evicted`, and the default-on
**`dhcp_packets_dropped`** alert rule fires on any confirmed loss of either
kind over a 15-minute window (raise the rule's minimum-count threshold to alert
only past a number of packets).

> **`NULL` is not zero, anywhere in this chain.** An agent older than #980,
> or one whose runtime cannot read `/proc/net/udp`, reports no `socket_drop`
> and the column stays NULL. So does one that, in raw mode, cannot read
> Kea's AF_PACKET sockets. That renders as *loss not measured*, the alert
> skips the server rather than vouching for it, and nothing folds it to 0 —
> a wall of green zeros from an un-upgraded fleet is precisely the false
> reassurance this section exists to remove. Every "was this measured?" test
> keys on `socket_drop` **by itself**: `receive_drop` always arrives from a
> #980 agent, so testing the pair would report a server whose kernel-side
> loss is unmeasurable as measured-and-clean.
>
> A partial read counts as no read. If one of `/proc/net/udp` /
> `/proc/net/udp6` exists but cannot be read, the whole sample is discarded
> rather than returning the half that succeeded — otherwise the missing
> inodes drop out of the baseline, and when the next read succeeds they
> return as new sockets whose entire lifetime `sk_drops` is charged to that
> one bucket. On a socket up for days that is a fabricated spike, on a rule
> whose floor is one packet. (A file that is *absent* is different, and is
> a valid partial answer: no IPv6 stack means no v6 sockets to miss.)
>
> **In raw mode the DHCPv4 count comes from the AF_PACKET socket (#1283).**
> With `dhcp-socket-type: raw` (`dhcp_socket_mode: direct`, the default),
> Kea reads every DHCPv4 packet from an AF_PACKET socket, relayed unicast
> included. The copy that lands on its UDP :67 socket is LPF's fallback,
> which Kea drains and discards. So in raw mode the drops that cost a client
> a retransmit are on the AF_PACKET socket, and the fallback's drops are
> copies.
>
> In that mode the agent counts the AF_PACKET socket in place of UDP :67. In
> `udp` mode (`dhcp_socket_mode: relay`) it counts the UDP sockets, as
> before. DHCPv6 has no raw mode, so its :547 sockets always count. The
> agent takes the mode from the config it rendered for Kea. An unreadable
> config counts both kinds rather than guess.
>
> Measured under relayed bursts on kea-dhcp4 3.0.3 (AF_PACKET socket against
> UDP :67):
> - 261 against 126;
> - 41 against 0;
> - 505 against 300. Here the 505 were exactly the requests Kea never
>   received.
>
> How the agent reads it:
> - `/proc/net/packet` has no drop column, so the count comes through
>   sock_diag, which needs no privilege.
> - Kea's fd table is closed to the agent. So the agent counts the raw
>   `ETH_P_ALL` sockets owned by the pod's user that it does not hold itself.
> - Another program's raw socket under the same numeric uid is counted too.
>   On the appliance that is the host's lldpd, whose BPF filter keeps DHCP
>   traffic out of its queues, so it adds 0.

### What actually helps

Two things do not help with *sustained* overload, and it is worth knowing why
before reaching for them:

* **A big socket receive buffer** removes the drops and replaces them with
  latency. Measured under #952: with 8 MiB of buffer the drops vanish and a
  DORA takes **34 s instead of 1.5 s**, because Kea then works through a
  backlog answering requests whole retransmit rounds late. A *modest* buffer
  is a different case, and the one the appliance ships (#4544): Kea never
  sets `SO_RCVBUF`, so its socket takes `net.core.rmem_default` (212,992
  bytes stock, a few hundred milliseconds of DHCP arrivals), and a
  receive-thread stall of that length drops a burst that the packet queue
  behind it had room for. The appliance sets `net.core.rmem_default` and
  `rmem_max` to **1 MiB** (`/etc/sysctl.d/60-spatium-net.conf`), which rides
  out a 1 to 2 second stall and keeps the worst-case added wait under the
  client's 4 second first retransmit. Do not go higher without measuring.
  The setting is host-wide, so BIND and other UDP sockets get the same
  default.

  **Docker Compose and plain Kubernetes** cannot set it from the container:
  `net.core.*` is not a namespaced sysctl. Set it on the host that runs Kea,
  then restart the Kea container (only sockets opened afterwards see it). The
  two `wmem` lines are the send buffer's, for
  [the replies](#replies-kea-could-not-send-7199):

  ```
  echo 'net.core.rmem_default = 1048576
  net.core.rmem_max = 1048576
  net.core.wmem_default = 1048576
  net.core.wmem_max = 1048576' | sudo tee /etc/sysctl.d/60-spatium-net.conf
  sudo sysctl --system
  ```

  On Linux 6.18 and later leave the two `_max` lines out: those limits are 4 MiB
  there already. The two defaults are not.

  Read it back with `ss -uanm 'sport = :67'`: `rb` is the buffer size and `d`
  is the drop count.
* **A bigger `packet-queue-size`** does not raise throughput. At 12,000
  relayed pkt/s offered, 64 → 2048 (32x) changed neither throughput nor
  socket drops. That queue sits *behind* the receive thread, and no queue
  holds a rate the workers cannot serve. A short burst is a different case,
  and there the queue does matter: see
  [the queue below](#keas-packet-queue).

What helps is giving the receive thread the CPU. The chart already ships a
500m CPU request on the Kea pod (#953 / #967 — see
[`APPLIANCE.md`](../deployment/APPLIANCE.md)), whose `node_pressure` alert
reads the kernel's PSI stall time and names the *cause* where `socket_drop`
names the *effect*; a node stalling with no DHCP loss still has headroom.
Two group settings tune the packet path itself:

| Setting | Where | Default | Meaning |
|---|---|---|---|
| `kea_thread_pool_size` | `DHCPServerGroup` | `1` | Kea's `multi-threading.thread-pool-size`. `0` = let Kea auto-size. |
| `kea_packet_logging` | `DHCPServerGroup` | `true` | Log every packet received and sent. |

**`kea_thread_pool_size` is the important one, and its default changed.**
Left to Kea, `thread-pool-size` is `0` — one worker per CPU that
`hardware_concurrency()` reports, which is the *machine's* CPU count and
knows nothing about the cgroup share the container is held to. Verified: a
container limited to 0.20 CPU starts **ten** workers, which then compete,
inside that one cgroup, with the single thread that has to drain the receive
socket. Packets served on kea-dhcp4 3.0.3 (memfile, relayed unicast, 12,000
pkt/s offered, median of 4 runs):

| cgroup CPU | pool = 1 | pool = 2 | pool = 4 (what "auto" gives on 4 vCPU) |
|---|---|---|---|
| 0.25 | **19,381** | 11,119 | 6,723 |
| 4.0 (no quota) | **93,717** | 73,089 | 55,957 |

Monotonic in both shapes, so the default is 1 and every existing group picks
it up on upgrade (one Kea config-reload, no restart). Note this is a *resize*
and not `enable-multi-threading: false` — with MT off one thread must both
receive and process, which measured **15,170** socket drops in a run where a
pool of one measured **none**, and it also changes host-reservation lookup
order.

Kea's HA hook does **not** keep independent HTTP pools by default —
`http-listener-threads` / `http-client-threads` default to `0`, which Kea
reads as *"same as `thread-pool-size`"*. Counting OS threads with the hook
loaded: pool=1 gave 8, pool=8 gave 29, a delta of 21 for a pool delta of 7,
i.e. three pools of N. Left alone, this change would have taken a failover
pair's peer HTTP concurrency to 1 as an unmeasured side effect, so the agent
pins both to 4 and the setting moves only the packet-worker pool.

**`kea_packet_logging` defaults to on, which is exactly today's behaviour.**
At INFO, Kea writes four lines per transaction to two appenders, one of them
flushed. Turning this off raises only the `kea-dhcpN.packets` child logger to
WARN — silencing `DHCP4_PACKET_RECEIVED` and `DHCP4_PACKET_SEND`, which carry
the source address and receiving interface — for 1.30x more packets served
(24,997-26,077 against 19,026-20,403 on the same rig). The lines naming the
client and the address handed out come from other loggers and stay, so the
Logs tab keeps one entry per transaction. It is an opt-in because it removes
something an operator can see; the `socket_drop` counter above is what tells
you whether you are at the knee where it is worth it.

> `kea-dhcpN.dhcpN` is *not* touched, though it looks like the same kind of
> noise. At INFO it also carries `DHCP4_OPEN_SOCKETS_FAILED` — a real failure
> Kea logs at INFO — plus `DHCP4_CONFIG_COMPLETE`, `DHCP4_STARTED` and
> `DHCP4_MULTI_THREADING_INFO`, the last being the line that reports whether
> the pool size above took effect.

#### Kea's packet queue

**`packet-queue-size` is rendered as 1024, not left at Kea's 64 (#1283).**

*What the queue does.* Under multi-threading, Kea's receive thread puts
each packet on a queue that the workers take from. When a burst fills the
queue, Kea evicts the oldest packet to make room. The only trace is a
debug-level log line, and the client simply retransmits 4 s later. On Kea
3.0.x `pkt4-received` is counted by the worker, so an evicted request appears
in no statistic and no drop counter. Kea 3.2.1 counts it, as `pkt4-queue-full`
(see below).

*What we measured.* A three-node cluster's relayed load ramp: kea-dhcp4
3.0.3, a pool of 1, arrival bursts of 2-4 s. Only the queue size changed
between runs:

| `packet-queue-size` | requests evicted, counted nowhere | handshakes re-sent | answer latency p99 / max |
|---|---|---|---|
| 64 (Kea's default) | 2,286 | 35.1 % | 0.14 s / 0.33 s |
| **1024** | **0** | 15.1 % | 1.17 s / 1.21 s |
| 4096 | 0 | 7.8 % | 1.37 s / 1.39 s |

*Why 1024.* The cost of a bigger queue is the wait in it: at most its size
divided by the rate the workers serve at.
- At 1024 the queue's deepest point was about 570, so those bursts fit with
  room to spare.
- At the roughly 470 packets/s one worker served there, a full queue drains
  in about 2 s, inside the client's first retransmit.
- At 4096 it would take over 8 s. Kea would then answer requests their
  clients have already re-sent, the shape #952 measured as a 34 s DORA.

The size is not scaled by `kea_thread_pool_size`, because more workers only
drain the queue faster.

*What is left.* The re-sends at 1024 and 4096 match the kernel's drops on
Kea's raw socket in those runs: 1,042 and 505. Those drops are counted:
they are `socket_drop` (above).

#### Counting what the queue evicts (#2889)

A burst deeper than the queue still evicts. On the gate load (12 relays,
~4,000 devices, each minute's new devices released in a 2-4 s burst) a
burst of 2,521 devices lost 690 requests that way, with `socket_drop`,
`receive_drop` and `pkt4-received` all silent about them. The size of the
queue, the worker count and Kea's per-packet logging were left as they
are (#980 made those calls); the loss is **counted** instead, as
`queue_evicted`.

**Where Kea has `pkt4-queue-full`** (3.2.1, which the images ship) that is
the number (#6297). Kea counts each evicted packet in `pkt4-received` and in
`pkt4-receive-drop` as well, so the agent subtracts it from `receive_drop`
before storing the bucket. Measured: 8,000 DISCOVERs in a burst, 3,119
answered, `pkt4-queue-full` 4,881, `pkt4-receive-drop` 4,881. A Kea restart or
`statistic-reset-all` drops that minute's bucket, as for every counter. An
agent older than this stored those evictions in `receive_drop` and reported
`queue_evicted` 0; those buckets are not rewritten. kea-dhcp6 has
`pkt6-queue-full` and behaves the same way, but its statistics are not polled,
so DHCPv6 evictions are not reported.

`pkt4-queue-full` is not only the queue. Kea 3.2.1 counts there, too, a
request it throws away because `parked-packet-limit` (default 256, which
SpatiumDDI does not change) requests are already parked, and an HA pair parks
a request while the partner takes its lease update. Measured on a
hot-standby pair: 2,000 REQUESTs with the standby paused,
`pkt4-queue-full` 1,744 (2,000 less 256), although the 1,024-packet queue is
not what ran out; the same 2,000 with the standby running added nothing.
Those are lost requests and the alert fires on them, but the cause is the
partner, not the CPU.

**On a Kea without the statistic** (3.0.x) it is derived, and the rest of
this section describes that. The agent decides by whether the statistic is
there, not by Kea's version.

```
queue_evicted = DHCPv4 arrivals − DHCPv4 socket_drop − pkt4-received
```

Kea 3.0 keeps no statistic for the eviction, so it is the remainder once
everything that accounts for an arrival is taken out. That identity held
to the packet over five measured runs.

*Counting the arrivals.* The agent holds an `AF_PACKET` socket of its own
with a classic-BPF filter and reads `PACKET_STATISTICS` from it every
minute. The kernel counts every packet the filter accepts, and the socket
is never read, so a counted packet costs an increment, not a copy. The
socket is bound to no interface, so the filter itself (about 20
instructions) runs on **every** inbound IPv4 packet on the host, not only
on DHCP; on a node that also carries heavy unrelated traffic that is a
measurable, if small, per-packet cost. It taps the receive path ahead of
netfilter, as Kea's own raw socket does, though after VLAN untagging and
bridge handling (one consequence is the 802.1p case below). It needs `CAP_NET_RAW`, which the agent already holds for the
fingerprint sniffer, so nothing new is granted. The filter counts:

- IPv4, UDP, destination port 67, first fragment only;
- received, not sent, on an interface in Kea's `interfaces` (`*` = every
  interface except loopback) that has an IPv4 address;
- addressed to the address Kea serves from on those interfaces (the
  interface's primary address, or the one pinned as `iface/address`) —
  in `raw` mode also to 255.255.255.255. Those are the only destinations
  Kea's own raw-socket filter admits. Without this check, a node that
  announces a MetalLB relay VIP (#272) and forwards most of the relayed
  requests to another node's Kea would count every one of them as
  evicted;
- in `udp` mode (`dhcp_socket_mode: relay`) unicast only, because Kea's
  UDP sockets are bound to interface addresses and never see a broadcast.

*Only where Kea has a socket* (#6282). The configuration says which
interfaces Kea was asked to serve, not which it opened. An interface that
was down when Kea loaded its configuration, and came up with its addresses
unchanged, has no socket until something opens one: nothing reads the
requests that arrive there, and the subtraction counted them as evicted, with
an alert that blamed the CPU. (A Kea with `pkt4-queue-full` cannot count
them: it never read them.) An interface is counted only while Kea holds a UDP socket on its address
and port 67 (`/proc/net/udp`, sockets of the agent's own user; Kea has one
in both socket modes). Requests on any other interface are not counted as
loss, and the agent logs `kea_not_listening` with the interface names when
that set changes. Kea's own log says why it has no socket
(`DHCPSRV_OPEN_SOCKET_FAIL`). The packet-loss alert does not cover this: an
operator whose clients on one interface get no address should look there.

> **Why not an nftables counter.** The issue proposed one on the
> appliance. Reading it needs `CAP_NET_ADMIN`, which neither the DHCP pod
> nor the supervisor pod holds, so a root host runner would have had to
> copy the value into a file on a timer, seconds out of step with Kea's
> own counters. A counter on the existing `udp dport 67 accept` rule would
> also miss most relayed traffic: `ct state established,related accept`
> sits ahead of it in the chain, so every relay packet after the first in
> a flow never reaches it. And `/etc/nftables.conf` re-creates its table
> whole on every firewall apply, which resets the counter. Counting in the
> agent avoids all of that, works on Compose and Kubernetes as well as on
> the appliance, and reads on both sides of Kea's own counter snapshot.

*The arithmetic.* Kea's counters are one snapshot, taken inside Kea at
some instant, and the arrivals cannot be read at that same instant. A
single read on one side of it is not good enough: on a server with steady
traffic the packets that arrive in between make the remainder wobble by a
few packets at every read, and an estimator fed that wobble reports some
of it as eviction. Simulated, a mean of 0.2 packets of skew per read was
enough to raise the default-on alert in a third of the day's 15-minute
windows. So the agent reads the arrivals **twice**, once before it sends
`statistic-get-all` and once after the reply and the socket drops are in.
That brackets the remainder at Kea's snapshot between a lower and an
upper bound.

The first read is also **aged**. The agent waits `packet-queue-size` ÷
100 seconds between it and the snapshot (10 s for the rendered 1,024,
clamped to 2-15 s). Kea's queue never holds more than its depth, so in a
queue that is not full every packet is taken by the worker within depth ÷
service rate seconds, and 100 packets a second is far below any measured
Kea rate. A packet counted by the first read and still not received at
the snapshot is therefore one Kea evicted, not one waiting behind a backlog.
Without the wait, a few packets still queued at two consecutive reads
(after a 253 ms Kea stall, in the QA walk) were confirmed as an eviction.
The wait is taken off the minute, so the poll period is unchanged.

From those two bounds:

- an eviction is confirmed only from the **lower** bound, and only once it
  has held at two reads in a row, so a backlog in flight at one read is
  never loss and read skew can only make the count lower;
- the zero point is moved down only from the **upper** bound, so a
  baseline taken while a backlog was in flight is corrected as it drains,
  without any skew turning into loss;
- what is reported is a high-water mark: never negative, never reported
  twice, and an eviction lands in the bucket **after** the one it happened
  in.

The only way left to over-report is a packet that waited longer than the
aging wait at two reads a minute apart, without being evicted: Kea serving
under 100 packets a second, or stalled for most of the wait, with a backlog
at both reads. A backlog below the queue's depth, however long it lasts,
is not enough.

The wait has a price, and it is paid in the safe direction. A request that
arrives during the wait and is served before the snapshot is counted as
received but not yet as arrived, so it pulls the remainder down. Under
continuous background traffic the count can therefore read LOW, by up to
the requests served during the wait (about 10 s of traffic), until a read
whose wait was quieter. It never reads high. On bursty load (bursts with
quiet between them, like the gate load) an eviction is counted exactly,
one bucket after it happened. A delivery path on which Kea
receives packets the filter does not count can only lower the estimate.

*NULL is unmeasured, as everywhere above.* A derived `queue_evicted` is NULL
when the agent cannot open the raw socket (no `CAP_NET_RAW`), on a DHCPv6-only
server (it counts DHCPv4 only), when `socket_drop` was not measured, and for
the bucket in which the counting socket was (re)opened because Kea's interfaces, their addresses or the socket mode
changed. It is also NULL when Kea's interfaces resolve to more than 200
interfaces or addresses, which one filter cannot express. It is never 0 in
those cases. The minute in which the agent starts, or Kea restarts, has **no
bucket at all**, for every counter, as since #980: it is the baseline the
next minute is diffed against. Counting resumes in the next bucket, against
a fresh baseline, so on the Stats tab that minute is a gap, not a NULL.

*Where the identity can be wrong.* Each of these counts as an eviction:

- a DHCPv4 packet that Kea's sockets do not accept but the filter does.
  In `raw` mode: unicast to the address of one Kea interface arriving on
  another (asymmetric routing), or a frame carrying an 802.1p priority tag
  (VLAN ID 0) — the kernel strips that tag before the filter sees the
  packet, while Kea's raw socket drops any tagged frame;
- in `udp` mode, a packet the host firewall drops before Kea's socket.
  The appliance accepts UDP/67 unconditionally.

Each of these goes the safe way, and is under-counted instead: traffic Kea
serves on an address other than the interface's primary one, and traffic
it receives on an interface outside its `interfaces` list.

### Replies Kea could not send (#7199)

A burst can also cost replies on the way out. In `raw` mode (the default)
kea-dhcp4 does not wait when the send buffer of its socket is full, and it does
not try again. The lease is there, but the client was not told and has to ask
again. It takes a burst of several hundred requests a second and a network
interface that stands still for a moment, as that of a virtual machine on a busy
host can.

| `net.core.wmem_default` | Replies that wait in it | At 700 replies a second |
|---|---|---|
| 212,992 bytes, the kernel's own | about 160 | a quarter of a second |
| **1 MiB**, on the appliance | about 800 | a little more than a second |

Kea never sets the size itself, so the appliance sets it for the whole node, in
the same file as the receive buffer.
[The lines for a Docker or Kubernetes host](#what-actually-helps) are above. The
warning there about a large receive buffer does not apply here. Requests in a
receive buffer still have to be worked through, and the last one is answered
late. Replies in the send buffer are ready and leave as soon as the interface
runs again, so none waits longer than the standstill lasts.

**No counter shows this loss.** Kea 3.2.1 has no statistic for it, so
`socket_drop`, `queue_evicted` and `receive_drop` stay as they were. The DHCP
server's log has a line `DHCP4_PACKET_SEND_FAIL` with `errno=11` for each lost
reply, though in a burst some of these lines may not reach the Logs tab. In the
numbers of that minute, fewer ACKs than REQUESTs is the only sign.

On the node, `ss -0anm` lists Kea's raw sockets. In the `skmem` field `tb` is the
size of the send buffer and `t` what waits in it right now.

## 4d. An OOM-killed Kea is reported (#2023)

Kea runs under the dhcp-kea container's memory limit. When it reaches
that limit the container is killed and restarted into the same config,
and without a record that is a crash loop in which every surface reads
healthy between kills. The kill is now reported as the daemon state
`degraded` with an `oom_killed:` reason, which the control plane reads
as **not serving**: the red chip on the server row and the default-on
**Agent daemon not serving** alert (five-minute grace, the same rule
the DNS side uses; no new rule or column). An unreported state stays
NULL (unknown), never "no OOM".

How the kill is seen depends on the deployment:

- **Appliance (Kubernetes / k3s).** The kubelet sets
  `memory.oom.group` on every container, so Kea and the DHCP agent die
  together and the agent can write nothing. The supervisor reports the
  container's last termination (`OOMKilled`) in `role_health`, and the
  control plane stamps it onto the live Kea row (the most recently seen
  of the rows the appliance owns), over the restarted agent's `ok`,
  timed from the kill. It counts for 10 minutes after the container is
  back up, and only while the supervisor is heartbeating (15 minutes).
- **Docker Compose.** Docker kills the one largest process, so the agent
  survives. It samples the container cgroup's `oom_kill` counter
  (`memory.events`, or `memory.oom_control` on cgroup v1) once a
  second, persists a record in its state dir (`daemon_oom.json`) and
  reports it on every heartbeat, over the sync loop's own `ok`. The
  record clears when the counter has been still for 10 minutes. The
  counter says a process in the container was OOM-killed, not which one,
  and Kea is not the only candidate: the agent's own `kea-dhcpX -T`
  config preflight loads the whole config, and radvd runs there too. So
  a move is recorded only when Kea did not survive it, read from Kea's
  pid files (`/run/kea/kea-dhcp{4,6}.kea-dhcp{4,6}.pid`): a pid gone, or
  changed since the previous second, is a killed Kea. Both daemons alive
  under the same pids means something else was killed; the agent logs
  `dhcp_oom_kill_not_kea` and reports nothing, because Kea is serving.
  Unreadable pid files prove nothing either way, so the kill is reported,
  worded as unconfirmed. If the agent itself is the victim nothing is
  recorded: the entrypoint takes the container down with it.
- **Plain Helm install (umbrella chart)** group-kills like the
  appliance but has no supervisor, so only the pod's last state
  (`kubectl get pod ... -o jsonpath='{.status.containerStatuses[0].lastState}'`)
  records it. The kubelet's `singleProcessOOMKill: true` (Kubernetes
  1.32+) restores the single-process kill and the agent's own record.

---

> **Logs → DHCP Activity across a group (#2120).** The Kea activity log
> reads one server, one DHCP server group, or every server:
> `POST /logs/dhcp-activity` takes an optional `server_id` and an optional
> `group_id`, each row carries the `server_name` that logged it, and the
> selection is narrowed to the servers the caller may read — so an HA pair's
> two halves read as one time-ordered stream. See
> [`OBSERVABILITY.md` §4½](../OBSERVABILITY.md).

### Interfaces that come and go (#6154)

The agent's passive listeners (new-device watch, DHCP fingerprints, Router
Advertisements, DISCOVER watch) set to `any` hear every interface but
loopback, including one added later or one that was down and returns; a named
interface is heard again when it comes back. A lost interface is logged once
(`dhcp_listen_interface_lost`, then `dhcp_listen_interface_back`).

Kea opens its own sockets only when it loads a configuration, and skips an
interface that is down or has no carrier at that moment. Once the interface
has been usable for 10 seconds, the agent has Kea retry its skipped sockets
(`interface-add`, sent Kea's own interface list, so the configuration does not
change), without a reload, so the other sockets, the leases and the HA state are
untouched. A socket that does not open (UDP 67 held by another process) is
logged as `dhcp_interface_socket_not_added` and tried again, ever more slowly,
at most five minutes apart. A changed address set still draws a reload (#4428).

With its default event handler, Kea 3.2.1 uses a full CPU core once an
interface it has a socket on is set administratively down or removed. The Kea
image starts Kea with `KEA_EVENT_HANDLER_TYPE=poll` so that it does not (#6224):
it logs one socket error for the interface and stays idle (see
[Socket event handler](../drivers/DHCP_DRIVERS.md#socket-event-handler-6224)).

## 4e. DISCOVER-flood detection (#4737)

One misbehaving device, or a client rotating its MAC, can drain a pool in
minutes. The pool-utilisation alerts fire only once the pool is nearly full, and
rogue-DHCP detection (#370) looks for unexpected *servers*, not chatty clients.
The **`dhcp_discover_flood`** alert rule names the source while there is still
free space to act in.

**Data source.** Kea keeps no per-client DISCOVER count (its `pkt4-discover-received`
statistic is one number per server), so the agent counts them itself with a
scapy sniffer (same `CAP_NET_RAW` and scapy posture as the fingerprint sniffer;
optional `DHCP_DISCOVER_WATCH_IFACE`, `DHCP_DISCOVER_WATCH_CLIENT_FLOOR`
default 5, `DHCP_DISCOVER_WATCH_RELAY_FLOOR` default 10). Each 60 s window it
counts DISCOVERs per client MAC and distinct MACs per relay (`giaddr`), and
posts only the sources above a floor to `POST /api/v1/dhcp/agents/discover-rates`. A DISCOVER is counted whatever UDP
source port it came from, so a relay that forwards from a port other than 67 or
68 (RFC 8357) is counted too; clients are keyed on the packet's `chaddr`, never
on the relay's Ethernet address.
The stream is new and optional: an older agent never sends it, the table stays
empty and the rule has nothing to fire on; an older control plane answers 404
and the batch waits in the `discover_rates` spool (entries older than 15
minutes are dropped, a window that old is no longer evidence). Memory is
bounded (50,000 MACs per window) so a MAC-rotating flood cannot grow the agent
without limit.

**What turns the watch on (#5704).** Enabling the rule does: the config bundle
every Kea agent polls carries `discover_watch`, true while an enabled
`dhcp_discover_flood` rule exists. The agents start (or stop) the sniffer at
runtime, without restarting Kea, and a cached bundle restores the state after
an agent restart with the control plane down. Enabling, disabling, editing or
deleting the rule wakes the agents at once. The rule has no server or group
scope, so every Kea agent watches. Nothing needs setting per deployment
(appliance, Compose, Helm alike), provided the agent can open a raw socket
(`CAP_NET_RAW`, which the shipped Compose files, charts and appliance pods
grant).

The agent's environment can override the bundle: `DHCP_DISCOVER_WATCH_ENABLED=1`
forces the watch on whatever the rule says, `=0` forces it off, and unset or
empty (what the Compose files pass when `.env` does not set it) follows the
bundle. An agent too old to know the flag behaves as before: off unless the
variable is `1`.

Each agent reports whether the watch is actually counting (`running`, `off`, or
`failed` when the sniffer could not open, for instance without `CAP_NET_RAW`,
or its thread died later; the agent logs which capability is missing),
shown as `discover_watch_state` on the DHCP server. A heartbeat that carries no
`discover_watch` (an agent from before the field) clears it to unknown. When the rule is enabled and
no Kea agent reports `running`, the rule's row on **Admin → Alerts**, its Edit
dialog, `GET /api/v1/alerts/rules` (`discover_watch.warning`) and the
`list_alert_rules` MCP tool all say so, instead of an enabled rule that
silently watches nothing. **Windows DHCP servers cannot be watched** (there is
no agent on them to count); they are named in that message.

**The rule** (seeded **disabled** -- the right threshold is a fact about the
site):

* **Per MAC** -- fires when one MAC sends at least `threshold_percent` (reused
  as a count; default 30) DISCOVERs per minute.
* **Per relay** -- when `min_free_addresses` (reused as a count; empty = off) is
  set, fires when one relay forwarded DISCOVERs for at least that many
  *distinct* MACs in a window, the shape of a MAC-rotating flood.

The alert names the MAC or relay, the rate, and the subnet / scope the relay
address falls in, or the scope that lists it under Relay agents (giaddr) (a
direct broadcast, or a relay no scope holds or lists, is reported against the
server). It auto-resolves when the source stops or falls
under the threshold. A reading that resolves to a scope in the **Trash**, or to
one with no live dynamic pool, is ignored: there is nothing there to exhaust.
Restoring the scope brings the alert back on the next window; deleting a server
removes its readings. Attributing the source to a switch port through the SNMP
MAC-to-port mapping is a later step.

`GET /api/v1/dhcp/servers/{id}/discover-sources` and the
`find_dhcp_discover_sources` copilot tool list the readings the rule evaluates
(empty for a server whose agent does not run the watch, which is not the same
as "no flood").

## 4f. Lease files and power cuts (#6347)

Kea's memfile backend writes its CSV files and never syncs them to disk, so a
power cut could lose the last half minute of leases, and one just after the
hourly lease-file cleanup could leave both the live file and its `.2` empty.
The DHCP agent syncs them: the cleanup's new files as soon as it sees them
(it looks five times a second), the live file at most every 5 seconds while it
grows. A cleanup deletes the old files before any sync can happen, so the agent
also keeps a second name (a hard link, not a copy) for the live file and
`.2`, `<file>.kept`, and moves it only once the new file is on disk. If a cut
leaves `.2` or `.completed` empty or all zeros, the container puts the kept
files back before it starts Kea and logs
`kea_lease_file_restored`.

A cut can also leave the live file ending in zero bytes. Kea would write its
next row behind them, on the same line, and discard both at the following
start, so before each start of Kea the container ends that line with a newline
(`kea_lease_file_line_ended`, #6394). Nothing else in the file changes.

The syncing runs in a thread of its own, so a slow or hung disk does not delay
Kea or the agent's other work; `kea_lease_file_sync_failed` is logged once when
a sync fails, and `kea_lease_file_keep_failed` once when the filesystem refuses
the hard link.

**What a power cut can still take:** the leases granted or renewed in about the
last 5 seconds, longer on a disk that takes longer than that to sync. The kept
copies are as new as the agent's last sync, so after a restore a lease that was
released or deleted since then can show again until it expires. On a volume
without hard links (some network filesystems) there are no kept copies: the
files are still synced, but a cut in the moments around a cleanup can lose
every lease. The kept names use extra space only while a new file is not yet on
disk, or for as long as syncing fails. Damaged files are repaired at the next
start (see
[Troubleshooting](../TROUBLESHOOTING.md#the-dhcp-container-keeps-restarting-over-a-damaged-lease-file)).

---

## 4g. A subnet answered by two DHCP systems (#4724)

Two independent DHCP systems on one subnet both answer a DISCOVER, so a client
gets two offers with different options and the fault looks intermittent. The
pool-overlap guard (#844) only sees SpatiumDDI's own scopes and the Windows
failover verdict (#1110) only sees one group's members; this compares every
*system* known to serve a subnet:

- a SpatiumDDI server group with an active scope on it (its dynamic pools are
  the ranges);
- a Windows group that reports the scope but holds no `DHCPScope` for it;
- a firewall mirroring DHCP leases onto the subnet (OPNsense, FortiGate,
  PAN-OS). The mirrors store leases, not pool ranges, so the firewall's range
  is inferred from the leased addresses; Meraki (reservations only) and UniFi
  (range kept only as description text) are not read. Only an enabled target
  with lease mirroring on and a sync within the last 5 intervals (at least an
  hour) counts, and expired / declined leases are ignored, so a paused or
  decommissioned firewall's leftover rows never warn. A firewall that only
  relays DHCP records no leases and is never a side. A single lease is a range
  of one address: it warns (prefix overlap), and fails only if it sits inside
  the other system's pool.

A failover pair is one system: Kea HA (one group), Windows members of one group,
or two Windows groups whose servers a failover relationship covering the scope
names as partners. A Kea and a Windows member inside one group is #1110's
`uncoordinated` verdict, not reported here.

`range_overlap` means the systems can hand out the same address; `prefix_overlap`
means disjoint or unknown ranges on one prefix. Disjoint pools still warn: they
do not stop both systems answering, and only relay separation (which
SpatiumDDI does not model) would. Nothing is probed: it reads stored scopes,
Windows observations (fresh ones only) and mirrored leases. Expect it to flag a
cutover (#756) while both systems run.

Surfaces: a banner on the IPAM subnet view; `GET /dhcp/dual-served-subnets`
(`severity`, `limit`, `offset`) and `GET /dhcp/subnets/{id}/dual-served`, both
permissioned on `subnet` read and narrowed to the subnets the caller may read;
the MCP read tool `find_dhcp_dual_served_subnets`; and the built-in conformity
policy "Subnets are answered by one DHCP system" (check `dhcp_single_system`,
off until enabled). It is a conformity check rather than an alert rule because
the finding is a standing property of one subnet's configuration that needs a
per-subnet pass/fail history and a PDF line, which is what that framework
holds; a `fail` (range overlap) already raises through its conformity alert,
a `warn` (prefix overlap) shows in the report only.

---

## 5. DHCP Lease Tracking

Leases are **read-only** in SpatiumDDI — they are pulled from the DHCP server, not managed directly.

```
DHCPLease (not persisted long-term — cached in Redis, written to DB for history)
  ip_address, mac_address, hostname
  duid, iaid            -- DHCPv6 identity (#1141); mac_address is NULL on most v6 leases
  scope_id, server_id   -- per-server (each Kea owns its own memfile)
  starts_at, ends_at, expires_at
  state: enum(active, expired, released, abandoned)
  client_id, user_class
  last_seen_at
```

### Lease Sync Strategy

- **Kea (agent)**: the agent tails Kea's lease CSV and posts each lease change
  to `POST /api/v1/dhcp/agents/lease-events` in batches, spooling them on disk
  while the control plane is unreachable.
  `last_seen_at` on the lease, and on its IPAM address, is the client's last
  grant or renewal (Kea's `starts_at`), not the last report: the agent re-sends
  its whole lease table after a start and after an outage (#6144). The agent
  stamps each request with its host's clock (`X-Agent-Time`), so a Kea host
  whose clock is off, or a renewal replayed after an outage, is dated in the
  control plane's time. Without the header (an older agent) a renewal is dated
  at the report. A release, expiry or decline is never a sighting
- **Releases sent again (#6251).** Kea's lease file is a log, so after a start
  the agent sends a release it has sent before, between the grant it ended and
  the next one. It applies nothing that way: an end that lease history already
  holds takes nothing from a lease that is over, or from a later grant to the
  same client, and the IPAM address and its DNS records follow each lease's
  last event in a batch. A declined lease is not over until Kea removes it, so
  that removal is applied. The agent sends the rows of one address in one batch,
  leaves out renewals that a later one replaces, and sends a deletion with the
  start of the lease it ended. An older agent sends no such start; the control
  plane takes it from the grant before the deletion, so only a batch cut
  between those two rows can still apply that release again
- **Agentless (Windows DHCP, FortiGate)**: the `auto_pull_dhcp_leases` Celery
  task pulls leases through the driver API on the interval set in
  `dhcp_pull_leases_interval_seconds` (see §15)
  A poll that lists a lease again is not a sighting (#6155): `last_seen_at`
  moves when the lease is new, when the address has a new client, or when the
  server rewrote the lease's expiry, which it does at a renewal. See
  [what presence means for polled leases](#what-last_seen_at-means-for-a-polled-lease)
- Leases are used to update `IPAddress.status`, `IPAddress.last_seen`, and trigger DDNS

### Which IPAM row a lease takes

A lease creates the address's IPAM row, or takes over an `available` row, an earlier lease's mirror, or a `discovered` row nobody has edited (#6392): no name other than a reverse-DNS one, no description, tags, custom fields, owner, role, DNS records or registry record on it, and no audit-log entry by a person. Any other row is left as it is.

A grant of an address to another client ends the earlier client's lease on the reporting server (#6391): Kea holds one lease per address, and a member of an HA pair that was away while the address changed hands gets the current lease from its partner, not the end it missed. Start times are Kea's clock, so a replayed grant whose end is already in history ends only leases that have ended too. A lease released while a member was away, whose address no other client took, stays on that member's list until it expires.

### What `last_seen_at` means for a polled lease

Windows gives no start time for a lease, only `LeaseExpiryTime`. So a device
reads as seen at its **last renewal**, not at the last poll. A client renews
about half-way through its lease (every 4 days on an 8-day scope), so a
presence window shorter than half the lease time reads a device that is still
there as away between renewals. Where that matters, shorten the scope's lease
time or add another signal: a discovery sweep (ping / ARP) or SNMP ARP polling.
The stale-IP report does not list lease mirrors, so it is not affected.

- The stamp is the time of the poll that first shows the new expiry. After the
  server was unreachable, a renewal made meanwhile is dated at the first poll
  that succeeds again. A lease first met after its expiry (Windows lists it
  until its cleanup runs) is dated at the expiry.
- **Shorter lease time.** The first renewal after the scope's lease time was
  shortened moves the expiry earlier. It counts while the new expiry is still
  ahead. Changing the lease time alone moves no expiry.
- **Reservations and unlimited leases show no renewals.** A Windows
  reservation has no expiry and an unlimited lease never moves it, so their
  presence is **unknown** unless another source has seen the address (see
  [below](#unknown-reservations-and-unlimited-leases)). The lease is stamped
  when first listed (an `InactiveReservation` is not imported, so also each
  time it comes back).
- **An expiry you edit counts as a renewal.** Changing one lease's expiry on
  the server (PowerShell or the console) to a later time, or to an earlier one
  that is still ahead, cannot be told apart from the client renewing.
- **Upgrading** stamps nothing as new. Leases already held keep the stamp of the
  last poll before the upgrade until they are renewed, so they age out of a
  short presence window in the meantime.
- A server added, or re-added, stamps every lease it lists as seen at its first
  poll: nothing says when each was last renewed.

The same stamp goes to the lease, its IPAM address and the MAC history. A
FortiGate's leases follow the same rule, on the expiry it reports.

### Unknown: reservations and unlimited leases

An active lease from an agentless server (Windows, FortiGate) with no expiry,
or with an unlimited one, says nothing about whether its client is still there.
Unless ping, ARP, SNMP, L2 sniffing or a scan saw the address, SpatiumDDI
reports it as **unknown**, with the reason, not as present and not as away.
Kea agents report every renewal, so this never applies to their leases.

| Where | What unknown looks like |
|---|---|
| `POST /api/v1/presence`, `find_device_presence` | `present: null` and `unknown_reason`, when nothing else saw the MAC within `window_seconds` |
| Address list, search and detail | a hollow "unknown" dot; `seen_unknown_reason`, when no other source saw it in 7 days |
| Server lease table and lease API | "Unknown" in place of Last seen; `seen_unknown_reason` |
| Stale-IP report and its deprecate action, `stale_ip_count`, `stale_reservation` | left out |
| Reconciliation | in neither `in_ipam_not_seen` nor `status_mismatch` |
| `last_seen_within` conformity check | not applicable (a subnet is judged on its other addresses) |
| `ip_free_but_responding` | the listing does not count as the host answering |

`last_seen_at` keeps the stored time (the CSV / JSON export and `find_ip` show
it too): for such a lease it is when the lease was listed, not a renewal. A
reservation whose client has no current lease is an `InactiveReservation` on
Windows and is judged like any other address. To get a real answer for a
reserved device, enable a discovery sweep or SNMP ARP polling on its subnet.

### DDNS on renewal (#3776)

A renewal with an unchanged hostname writes nothing when the published records are already right. Otherwise it repairs them: a deleted A/AAAA or PTR is republished, and a changed effective `ddns_ttl` (subnet, block or space) is applied to the existing records. The TTL of a DDNS-generated record follows `ddns_ttl`, so a TTL hand-edited on such a record is reset to the effective `ddns_ttl` at the next renewal. To pin a TTL, change `ddns_ttl` on the subnet, block or space, or replace the record with a manual one; an operator's own record keeps its TTL. See [DNS.md §7](DNS.md) for the rest of the DDNS pipeline.

### Lease History (forensic trail)

Landed in `2026.04.26-1` via migration
`f4e1d2a09b75_lease_history_and_nat`. The `dhcp_lease_history`
table records every lease that ended (expired, released, declined or
removed) or was reassigned to a different MAC — gives operators a
"who had this IP last week" audit trail when the live
`dhcp_lease` row is gone.

- Written by whichever path sees the end first: a Kea agent's lease report
  (`released` / `expired` / `declined`, or `removed` when Kea deleted the
  lease before its time, as `lease4-del` does),
  the `dhcp_lease_cleanup` expiry sweep, a lease teardown (`removed`:
  absence-delete, or a lease, scope or server delete) and the `pull_leases`
  MAC change (`superseded`).
- One row per server per lease, where a lease is one address, one client and
  one start time. An agent re-reading its lease file, a replayed spool and the
  sweep do not write it twice. Each member of a Kea HA pair records its own.
- A declined lease (the client found the address already in use) shows as
  `declined` with the client it was granted to, keeps no DNS name, and its
  address stays taken in IPAM until Kea's probation period ends
  (`decline-probation-period`, 24 h). Needs a DHCP agent that reports declines.
- The expiry sweep deletes an ended `dhcp_lease` row (expired, released or
  declined) 24 hours after its expiry, once history holds it.
- The sweep runs every 5 minutes and commits 25 leases at a time, the oldest
  end first, so lease reports go on beside a backlog (#6447). A run stops
  after 3 minutes and leaves the rest to the next one: its log line
  `dhcp_lease_sweep_cut_short` and `leases_left` in its audit row say how
  many.
- A lease the sweep fails on stays as it is, and the sweep goes on with the
  others (#6737). The log line `dhcp_lease_sweep_batch_failed` names it with
  the error, `leases_failed` in the audit row counts it, and the task ends as
  failed. Every run tries it again. The log names the first 50 failures of a
  run.
- Surfaced on the DHCP server detail as a new **Lease History**
  tab with filtering by MAC / IP / time window.
- Daily prune task (`app.tasks.dhcp_lease_history_prune`) honours
  `PlatformSettings.dhcp_lease_history_retention_days` (default
  90; set to 0 to keep forever).

#### Leases of a server waiting for approval

A server waiting for approval cannot report, so its silence says nothing about
its leases. The expiry sweep leaves them, their IPAM rows and their DNS records
as they are, also past their expiry; the lease list goes on showing them as
`active`. In a server group, an address that an approved partner has seen since
is not held back: the partner's reports decide, its releases and expiries
included.

After the approval they are left alone for one more hour, in which the agent
sends the lease reports it kept and a list of its current leases. Then the sweep
ages them as usual, whether or not the agent came back. A server that is never
approved keeps its leases until you approve it or delete it; deleting it removes
them and their mirrors as for any server.

---

## 6. Local Config Caching on DHCP Agents

**Critical resilience requirement**: DHCP servers must continue operating even when SpatiumDDI control plane is unreachable.

### Caching Architecture

Each DHCP server is managed by an **SpatiumDDI Agent** — a lightweight sidecar process running on or near the DHCP server.

<p align="center">
  <img src="../assets/diagrams/dhcp-host-internals.svg" alt="DHCP agent host internals" width="900"/>
</p>

### Agent Behavior

**When control plane is reachable:**
1. Agent long-polls `GET /api/v1/dhcp/agents/config` with its last ETag; the
   control plane holds the request (up to `LONGPOLL_TIMEOUT`, default 30 s)
   and answers as soon as the bundle changes, woken by a Redis pub/sub
   message published after the change commits. A heartbeat goes out
   separately every `HEARTBEAT_INTERVAL` (default 30 s)
2. On config change: agent validates new config, writes to local cache, applies to DHCP daemon
3. Agent reports lease events back to SpatiumDDI API in real time
4. Agent writes a "last successful sync" timestamp to local disk

**When the container starts
([#6308](https://github.com/spatiumnorth/spatiumddi/issues/6308)):**
Kea comes up on the image's idle configuration, which listens on no
interface, and answers nobody until the agent has applied the cached bundle
(or, on a server with no cache, the first one from the control plane). A
client that renews in that moment hears nothing and asks again. A daemon
whose control socket does not answer at that moment is asked again after each
poll of the control plane until it takes the configuration. Before #6308 the
idle DHCPv4 configuration listened on every interface with no subnet, so
such a client was refused with a DHCPNAK and dropped its address. A server
with no usable configuration (never configured, cache lost or refused with no
previous good one) stays silent, and on the appliance its Kea pod stays not
Ready.

**When control plane is unreachable:**
1. Agent detects connectivity failure after 3 consecutive failed polls
2. Agent logs: `"Control plane unreachable — operating from cached config"`
3. Agent continues serving from cached config — **DHCP service is NOT interrupted**
4. Agent retries connectivity every 60 seconds
5. On reconnect: agent replays every push it spooled during the gap — lease
   events, activity log, metrics — in order, then reconciles leases from a
   full Kea snapshot (see *Push spool* below, #1077)

**When a second agent process claims the same server
([#3143](https://github.com/spatiumnorth/spatiumddi/issues/3143)):**
A cloned Kea VM, or two agent containers given one state directory, keeps
the same `agent_id`, so both authenticate as one server. Before #3143 they
shared the server's one token: each registration or token rotation made
the other's token stale, and the pair traded `401 Stale token` and
re-registrations forever while the server row flapped between them. The
DHCP agent now names its process (`X-Spatium-Agent-Instance`, a random id
per process, not persisted) on every config poll, heartbeat and
registration, and the control plane applies the DNS agent's rules
(see [DNS_AGENT.md §2, *Duplicate agent processes*](../deployment/DNS_AGENT.md#duplicate-agent-processes)):
1. Only the newest process is served. A process the server has never seen
   takes over at once, so replacing or restarting an agent is unchanged.
2. The one it displaced, if it polls or registers again while the owner is
   still polling, is answered `409` with
   `X-Spatium-Duplicate-Agent-Instance: 1`. No token is minted, and its
   heartbeats never rotate the token, so the owner keeps a working one.
3. The refused agent logs `sync_duplicate_agent_instance` (or
   `register_duplicate_agent_instance`), **keeps Kea serving the config it
   already has**, and asks again every 30 s. If the owner stops polling for
   5 minutes, it takes the server back by itself.
4. Refusals that last over 2 minutes show a **Duplicate agent** chip on the
   server row and detail, with the address the refused agent polled from,
   set `duplicate_agent` on the `list_dhcp_servers` MCP tool, and raise the
   default-on `dhcp_agent_duplicate_instance` alert ("Two DHCP agents on one
   server"). All clear 10 minutes after the extra agent stops.

**A second machine under a name already in use
([#7220](https://github.com/spatiumnorth/spatiumddi/issues/7220)).** It has
its own `agent_id` and reaches the server by name. While the server's own
agent was heard from (heartbeat or config poll) within the last minute, the
registration is answered with the same `409`: nothing on the server changes,
no token is issued, and the same chip and alert follow. A replaced machine, a
lost state directory or a re-made container has a new identity too, and is let
in by itself once the old agent has been silent for a minute (its next retry,
so up to about 90 seconds). With `DHCP_REQUIRE_AGENT_APPROVAL=true` a new
identity waits for approval instead, as before. Being let in also clears the
duplicate episode. Give every machine its own server name (`DHCP_HOSTNAME` in
`docker-compose.agent-dhcp.yml`). A machine that has already run as that
server keeps its `agent_id` in the agent state directory and is refused under
a new name too: clear the state directory (or volume) when renaming it.

Kea HA pairs are not affected: each peer has its own `agent_id` and its own
server name. An agent
older than #3143 sends no process id and registers and polls exactly as
before. To fix a duplicate, stop the extra agent, or clear its state
directory so it registers as a server of its own.

### Cache Format

Cached config is stored in a structured JSON file:
```json
{
  "version": "1.4.2",
  "generated_at": "2024-01-15T14:30:00Z",
  "checksum": "sha256:...",
  "scopes": [...],
  "pools": [...],
  "static_assignments": [...],
  "client_classes": [...]
}
```

The Kea daemon config file (JSON) is generated from this cache. On startup, the agent always checks if the cache is newer than the running daemon config and applies if so.

### Cache Invalidation

- Cache is **never automatically deleted**
- A manual "force resync" is available from the admin UI (`POST /api/v1/dhcp/servers/{id}/sync`)
- Cache version is tracked; SpatiumDDI will reject applying a cache version older than the current DB version

### Last-known-good revert (issue #882)

The section above covers a control plane that is *unreachable*. It does not
cover one that is *wrong* — a bundle that renders to a Kea config the daemon
refuses.

Two files back the fallback, under `config/` in the agent state dir:
`previous.json` is the last bundle Kea **accepted** (not, as it used to be,
whichever bundle came before this one — that rotation destroyed the fallback
after two poll cycles), and `quarantine.json` records an etag whose apply
failed so it is not re-rendered on every poll.

The preflight (`kea-dhcp4 -T` / `kea-dhcp6 -T` on the written file, in a
separate process) is what makes the distinction usable: a rejection is a
verdict about the config, whereas an unreachable control socket says nothing
about it — Kea may simply be restarting. A rejection reverts; reverting on an
unreachable socket would discard a good bundle because of a timing accident.
A check that could not run at all (missing binary, 30 s timeout, crash) is
not a verdict either, but it is not an acceptance: the reload is skipped and
the apply fails in the `validate` phase, so it is reverted on disk,
quarantined and retried on the backoff. The agent does not use Kea's
`config-test` command: on Kea 3.0.3 it leaves the running daemon unable to
start the HA listener (#1447).

The revert rewrites the on-disk `kea-dhcp4.conf` / `kea-dhcp6.conf`, not just
the agent's bookkeeping. The `-T` check rejects *without* disturbing the
running daemon, so Kea itself is fine either way — but the refused document
has already been written to those paths, and that file is what Kea reads on
its next start. Leaving it turns a rejected apply into a crash loop the next
time the container restarts. When there is no previous bundle to re-render
(or Kea refuses that one too), the file of every daemon that refused the
render, or that it could not be checked for, is put back as it was: on a
fresh server the idle configuration that answers nobody
([#6308](https://github.com/spatiumnorth/spatiumddi/issues/6308)).

Before #882 a refused config was reported as a **success**: the loop advanced
its etag, called `_record_success()`, logged `dhcp_config_applied` and stamped
the Kubernetes readiness marker. The agent now reports the verdict on its
heartbeat (`config` field → `dhcp_server.config_apply_*`), which drives the
server-row chip, the `agent_config_rejected` alert rule and the
`find_agents_with_config_failures` Copilot tool.

The heartbeat's `daemon` field — `{"status": "ok"}` after a good reload,
`{"status": "degraded", "reason": ...}` when a control socket is
unreachable or a config was rejected — lands on `dhcp_server.daemon_status`
/ `daemon_reason` / `daemon_status_since` since #1067 (it was declared and
read by nothing before), is exposed on the server row, drives a chip and a
detail banner, and feeds the `agent_daemon_degraded` alert rule once a
daemon that is not serving has stayed that way past a five-minute grace. A
rejected config is not that: the `-T` check refuses without disturbing the
running Kea, so a `degraded` whose reason is `config_apply_reverted: …` or
Kea's own `dhcp4_config_rejected: …` / `dhcp6_…` is the verdict above,
reported by `agent_config_rejected`. The server response's
`daemon_not_serving` is `false` for it, and that one field is what the
chip, the banner and the alert read.

### Agent version (#5941)

Each server list shows the version its agent reports in an **Agent** column,
with a `behind` or `ahead` badge when it is another release than the control
plane's, and a **Version differs** filter. The platform health card on the
dashboard and the Fleet page say how many agents differ and link to the
filtered lists. On the API each server row carries `agent_version` and the
derived `version_skew` (`same` / `behind` / `ahead` / `unknown` /
`not_applicable`), and the list endpoint takes `?version_skew=` (repeatable).
`unknown` is a dev or nightly build on either side, or no version reported: it
is never read as behind. `not_applicable` is a driver without an agent
(Windows DHCP, FortiGate). An older agent may be fine for a while, so this is information;
the `agent_version_skew` alert rule, disabled by default, turns it into an
alert after a set number of days (see
[OBSERVABILITY.md](../OBSERVABILITY.md#9-alerting)).

### Push spool + lease snapshot (issue #1077)

Kea lease events are the **only** way the control plane learns about
agent-managed leases — `KeaDriver.get_leases()` is a stub and the scheduled
lease pull deliberately skips agent-based drivers. So before #1077 an outage
long enough to overflow the agent's 5,000-event memory buffer, or any agent
restart during one, left leases with no `dhcp_lease` row, no IPAM mirror and
no DDNS record until the client happened to renew.

Two mechanisms close that, push-plus-pull like the Windows path:

* **Durable spool.** Every push the control plane does not accept is written
  under `<state dir>/spool/<stream>/` (`/var/lib/spatium-dhcp-agent/spool/`)
  and replayed in order on reconnect, surviving agent restarts. Streams:
  `lease_events`, `dhcp_log`, `metrics`, `mac_sightings`, `fingerprints`,
  `ra_observations`, `discover_rates`. The rogue-DHCP probe and HA status are deliberately
  **not** spooled — they are current-state readings with no observation
  time, and replaying a stale one would be wrong rather than late. Same
  settings as the DNS agent: `AGENT_SPOOL_ENABLED` (default `true`),
  `AGENT_SPOOL_MAX_BYTES` (default 256 MiB, split across streams; oldest
  batches trimmed at the cap — keep it well under the agent state volume,
  1 Gi `storage.agentState` in the Helm chart), `AGENT_SPOOL_LOG_MAX_AGE_HOURS`
  (default 24; applies to the activity log only). See
  [`DNS_AGENT.md` §3](../deployment/DNS_AGENT.md) for ordering and replay
  semantics.
* **Lease snapshot backstop.** After each agent start and each recovery from
  an outage (at most once per 5 minutes) the agent pages Kea's full lease
  table over the control socket (`lease4-get-page`, 100 leases per POST) and
  posts it to the existing `POST /dhcp/agents/lease-events` endpoint. That
  ingest is an upsert, so the snapshot reconciles whatever the spool missed —
  including leases trimmed at the cap. DHCPv4 only.

Every spooled batch carries a `batch_id`; the control plane records it in
`agent_ingest_receipt` in the same transaction as the rows, so a batch whose
response was lost is acknowledged `{"duplicate": true}` on replay and inserts
nothing. That is load-bearing for metrics, which **accumulate** per bucket
since #980 — an undeduplicated replay would double a minute of packet counts
and packet loss. The activity-log endpoint also skips lines older than its
24 h retention (`expired` in the response). The agent reports lease state
`released` (Kea 3.0 CSV state 3) as such; the ingest treats it like any other
non-active state and tears down the auto IPAM mirror + DDNS.

The spool's state rides the heartbeat as `spool` → `dhcp_server.spool_status`
(NULL = never reported), shown as an amber *Replaying … backlog* or red
*Spool trimmed* chip on the server row. The default-on `agent_spool_trimmed`
alert fires for 24 h after a trim, **critical** when `lease_events` were among
the batches dropped; `find_agents_with_spool_backlog` is the Copilot tool.

---

## 7. DHCP ↔ IPAM Synchronization

### Push (IPAM → DHCP Server)
Triggered by:
- Scope/pool/static assignment create/update/delete
- Manual "Force Sync" from UI (every server except Windows DHCP)

There is no scheduled full push. Kea agents long-poll the control plane for the whole config bundle by ETag, so any change that alters the rendered config reaches them within seconds; the agent applies the bundle it gets rather than a diff.

### Pull (DHCP Server → IPAM)
Triggered by:
- Lease events (real-time via webhook or Kea hook)
- Scheduled lease pull for agentless servers (Windows DHCP, FortiGate), gated by **Settings → DHCP Lease Sync**
- Manual **Sync Leases** on a Windows DHCP server's detail page (other servers show Force Sync instead)

There is no DHCP reconciliation report in the console or the API; drift between IPAM and a live DHCP server is not reported as a diff.

---

## 8. Import / Export

### Export (IPAM → file)
- Export all DHCP scopes + pools + static assignments for a server or subnet
- Formats: JSON (native), Kea config JSON

### Import (file → IPAM)
- Import from Kea JSON config
- Import from CSV (static assignments: IP, MAC, hostname columns)
- Dry-run mode: shows what would be created before committing
- Conflict resolution: skip / overwrite / error on duplicates

### Migrating from an existing DHCP server (issue #129)

The **DHCP configuration importer** is the one-shot path for loading a
real DHCP estate into SpatiumDDI without retyping every scope, pool,
reservation, and option-set. It lives under **DHCP Import** in the
sidebar (gated by the `dhcp.import` feature module, default-on) and
covers three sources:

- **Kea** — upload a `kea-dhcp4.conf` / `kea-dhcp6.conf` from a
  non-managed daemon.
- **Windows DHCP** — live-pull every IPv4 scope from a registered
  `windows_dhcp` server over WinRM (reuses the Windows driver's reads).
- **ISC DHCP** — upload a `dhcpd.conf` (the importer ships its own
  tokeniser; ISC is supported as an *import source* only — SpatiumDDI
  does not run ISC daemons).

The flow is preview → commit: the preview parses the source and shows
the would-create scopes (with pool / reservation counts, conflicts,
IPAM linkage, and a "didn't import" panel) before any DB write; commit
writes each scope in its own savepoint. Every imported row is stamped
with `import_source` + `imported_at` provenance. Each scope either
links to an existing IPAM subnet on its CIDR or auto-creates one under
an operator-chosen IP space + block. **Live leases are never imported**
— they repopulate from the running daemon once a Kea server is attached
to the target group.

Full reference: [Migration](MIGRATION.md). Parser internals:
[DHCP Drivers § Importing existing daemon configs](../drivers/DHCP_DRIVERS.md).

---

## 9. DHCP Permissions

| Role | Capability |
|---|---|
| **superadmin** | Full server, scope, pool, static assignment management |
| **admin** (subnet scope) | Manage scopes and static assignments within their subnets |
| **operator** (subnet scope) | Add/modify/delete static assignments; cannot change pool ranges |
| **viewer** | View scopes and leases; no modifications |

---

## 10. Environment Variables for DHCP

```bash
# DHCP agent (read by agent/dhcp/spatium_dhcp_agent/config.py)
SPATIUM_API_URL=https://spatium.example.com  # control plane URL
SPATIUM_AGENT_KEY=...                # bootstrap PSK, exchanged for a JWT
CACHE_DIR=/var/lib/spatium-dhcp-agent # token, config cache, spool
LONGPOLL_TIMEOUT=30                 # seconds the control plane holds /config
HEARTBEAT_INTERVAL=30               # seconds between heartbeats
AGENT_SPOOL_MAX_BYTES=268435456     # on-disk spool cap during an outage (#1077)
```

---

## 11. DHCP Options Reference

The following standard DHCP options can be configured at the scope, pool, or host level. Most options are configurable in the UI and via API; options 58 and 59 are not (see below). Parent scope options are inherited by child pools unless overridden.

| Option Code | Name | Description |
|---|---|---|
| 1 | Subnet Mask | Auto-computed from subnet prefix |
| 3 | Router | Default gateway IP(s) |
| 6 | Domain Name Server | DNS server IPs. Canonical option name is `dns-servers`; the IANA name `domain-name-servers` is accepted as a legacy alias on write and still maps to code 6 on read |
| 12 | Host Name | Override hostname sent to client |
| 15 | Domain Name | DNS search domain (e.g., corp.example.com) |
| 28 | Broadcast Address | Auto-computed |
| 43 | Vendor Specific | Raw hex or vendor-specific encapsulated options |
| 51 | IP Address Lease Time | Seconds; default lease time |
| 58 | Renewal Time | T1 — derived from each lease (50% of its lifetime); **not settable** |
| 59 | Rebinding Time | T2 — derived from each lease (87.5% of its lifetime); **not settable** |
| 66 | TFTP Server Name | Boot server hostname (PXE) |
| 67 | Bootfile Name | PXE bootfile path |
| 119 | Domain Search | Multiple search domains |
| 150 | TFTP Server Address | Cisco VoIP boot server IP |

**Renewal / rebind timers (58 / 59)** cannot be set (#1690): the API refuses `dhcp-renewal-time`, `dhcp-rebinding-time` and `code:58` / `code:59` with a 422. Kea is rendered with `calculate-tee-times` so every lease gets T1 / T2 at 50% / 87.5% of its own lifetime (v6: 50% / 80% of the preferred lifetime). A Kea import drops `renew-timer` / `rebind-timer` and says so: a subnet's in that scope's `parse_warnings`, a global one in the preview's `warnings`.

**Min/Max lease times**: Configured as `min_lease_time` / `max_lease_time` on the DHCPScope. Clients requesting shorter/longer leases are clamped to this range. The API refuses (422, naming the field) any set that is not ordered `min_lease_time <= lease_time <= max_lease_time`, on create and on update (judged on the stored row merged with the patch), because Kea rejects the whole config for an out-of-order set (#2499).

---

## 12. Parent/Child Setting Inheritance

DHCP options follow the same inheritance model as IPAM:

```
IPSpace → IPBlock → Subnet → DHCPScope → DHCPPool → DHCPStaticAssignment
```

At each level, options can be:
- **Inherited** (not set → use parent's value)
- **Overridden** (set → use this level's value, ignoring parent)
- **Extended** (for list-type options like domain-search: append to parent list)

Example:
```
IPSpace: Corporate
  domain-name: corp.example.com

  Subnet: 10.1.2.0/24 (HR VLAN)
    domain-name: hr.corp.example.com   ← overrides parent

    DHCPPool: Guest
      domain-name: guest.corp.example.com  ← overrides subnet
      lease-time: 7200                      ← 2-hour lease for guest
```

---

## 13. Hostname → IPAM Sync (Configurable)

When a DHCP client receives a lease, the hostname provided by the client can be automatically written back into the IPAM module (setting `IPAddress.hostname`).

```
DHCPScope.hostname_to_ipam_sync: enum(disabled, on_lease, on_static_only)
```

| Mode | Behavior |
|---|---|
| `disabled` | No hostname sync — IPAM hostname is managed manually |
| `on_lease` | Hostname from every DHCP lease is written to IPAM (the default) |
| `on_static_only` | Lease hostnames are not written to IPAM; only static DHCP assignments set an IPAM hostname |

The setting governs the **hostname only**. Every lease is still mirrored into IPAM as an `auto_from_lease` row (status, MAC, last-seen) in every mode, and the same rule applies to the Kea lease-event path, the Windows poll path and a reservation handing its address back to a live lease. Turning the setting off changes nothing already stored: existing mirror rows are not deleted and their hostnames are not blanked or overwritten by later lease events. A subnet with DDNS enabled still gets the hostname DDNS publishes; that is governed by the DDNS settings, not this one. Upgrade note (#2269): the setting used to be ignored, so scopes stored as `on_static_only` (the old default) were rewritten to `on_lease` to keep their behaviour; `disabled` is honoured as set.

**Recommendation**: Set to `disabled` or `on_static_only` for large dynamic subnets (e.g., WiFi /16) where lease hostname data is noisy. Set to `on_lease` for server subnets where every IP should have a known hostname.

---

## 14. DHCP Pool Coordination — Kea HA on a Server Group

When two DHCP server containers serve the same pool, they must not hand the same IP to different MACs. SpatiumDDI solves this by treating a **`DHCPServerGroup` with two Kea members as an implicit HA pair** — HA tuning lives on the group, per-peer URL lives on each server, and Kea's `libdhcp_ha.so` hook is rendered on every member's config. There is no separate "failover channel" row any more (that was removed in 2026.04.22-1 when scopes moved to the group).

> **HA covers DHCPv4 only (#1238).** The agent renders `libdhcp_ha.so` into the `Dhcp4` config alone; `Dhcp6` loads `libdhcp_lease_cmds.so` and nothing else, and the HA state the UI shows is read from the DHCPv4 daemon. A DHCPv6 scope on a group with two or more Kea members is served by **each member on its own**: pools are not split, leases are not shared, and two members can hand the same address to different clients. The UI marks an enabled stateful scope like that `v6: no HA` (a `stateless` or `slaac` scope hands out no address, so it is not flagged) and says so in the scope form, and every HA pill reads `HA v4: <state>`. Until DHCPv6 HA lands ([#1258](https://github.com/spatiumnorth/spatiumddi/issues/1258)), serve DHCPv6 from a group with one Kea member.

### Data model

- HA config fields live on `DHCPServerGroup`: `mode`, `heartbeat_delay_ms`, `max_response_delay_ms`, `max_ack_delay_ms`, `max_unacked_clients`, `auto_failover`.
- **Scope changes do not reload Kea (#3790).** Creating, deleting, restoring or editing a scope's pools and reservations on a `hot-standby` pair (or a standalone Kea) is applied in memory through Kea's `subnet_cmds` / `host_cmds` hooks, so the HA state does not move. The two members take a change one after the other (an added subnet reaches the standby first, a deleted one the primary first), so a scope change appears on the primary a poll or two later than on the standby. Any other change still reloads, as does a load-balancing group; see [DHCP_DRIVERS.md](../drivers/DHCP_DRIVERS.md#ha-coordination).
- **`heartbeat_delay_ms` defaults to 2000** (it was 10000, #3779). Every Kea `config-reload` restarts the HA hook's state machine, and each transition is paced by the heartbeat: measured on a live Kea 3.0.3 pair, a joint reload takes about 4 s out of hot-standby at 2 s and about 21 s at 10 s. The cost is a little more traffic between the members (one small HTTPS request every 2 s, answered by the HA hook's dedicated listener threads rather than the packet workers). Failover does not get more eager: Kea declares communication interrupted only after `max_response_delay_ms` (60000) without any successful exchange with the partner, so a busy member missing a heartbeat or two does not leave hot-standby. Keep `max_response_delay_ms` several times larger than the heartbeat if you tune either. On upgrade, migration `ede3bcd2aff4` moves groups still at exactly 10000 to 2000 (a deliberate 10000 cannot be told apart from the old default); any other value is kept. The agent also reloads only the daemon (dhcp4 / dhcp6) whose document changed, so a v6-only scope change no longer resets v4 HA.
- Each `DHCPServer` has its own `ha_peer_url` — the listener endpoint the partner calls for heartbeats + lease updates. Empty string for standalone servers.
- A server's name is its peer name in Kea, except where Kea cannot take it (#6272): a space, tab or newline at either end, a character outside Latin-1 (Chinese, Cyrillic, emoji, a combining accent, a zero-width space) or a newline. The pair then runs under a name derived from it (ends trimmed, those characters left out, part of the server id appended where needed, e.g. `server-1a2b3c4d`), which is what Kea's own logs show. Nothing needs renaming; SpatiumDDI keeps showing the name you typed. The API trims the ends of a name on create and rename and refuses a blank one.
- A group with **one Kea member** is standalone; HA fields are ignored. A group whose `mode` is `hot-standby` or `load-balancing` with **two Kea members + non-empty `ha_peer_url` on both** renders HA into their configs. A `standalone` group never does, whatever URLs its members carry (#2969): Kea refuses `"mode": "standalone"` and would reject the whole config. The HA listener firewall rule and the `kea_ha_version_skew` pre-flight follow the same rule. A standalone group with two or more Kea members and an active scope has every member serving that scope uncoordinated, and raises the `dhcp_scope_uncoordinated` alert naming the group; so does a `hot-standby` / `load-balancing` group whose two servers do not work as a pair (#7219, see §15.8). A third or later Kea member renders as a `backup` peer (#332): it takes no part in the heartbeat but receives lease updates. **Only members with a URL take part (#3151):** HA renders between the Kea members that have a non-empty `ha_peer_url`, once there are at least two of them. A Kea member without one, in a group where two or more others have one, is **sidelined**: it gets no HA hook and serves none of the group's scopes (no pools, reservations or router advertisements), because serving the group's pools beside a running pair with no lease sync would hand one address to two clients. So assigning a third node to a working pair's group leaves the pair as it was, and the third node serves nothing until you give it a URL (it then joins as a `backup`, or by server order as a partner — see the autofill note below) or move it out. The group API lists it in `ha_sidelined_members` and the group page says "More than two Kea members", naming it. With fewer than two URLs, HA does not render and every member serves the scopes, as before; so if a pair member later leaves a group whose third member has no URL, the remaining two serve uncoordinated until the URL is set (the page then shows "HA is not running").
- Mixed groups (Kea + Windows DHCP) are **refused** (#1110): creating or moving a server into a group that already has the other kind is a `422`. Kea serves every active scope of its group and cannot coordinate with Windows failover, so a scope both serve would be two uncoordinated DHCP servers. A mixed group that predates the refusal is flagged on the group's Windows failover panel, and each shared scope is reported uncoordinated. Two or more *Windows* members are handled by §15.8.

### Modes

- **`hot-standby`** — one active peer + one passive standby. The primary serves all clients; the standby takes over on `partner-down`. Secondary peer's role is rendered as `standby` in the HA hook.
- **`load-balancing`** — both peers active; Kea splits traffic by hash of client identifier. Secondary peer's role is rendered as `secondary`. Every dynamic pool is shared out between the two (below).

#### Load-balancing: each pool is shared out in slices (#6262)

Kea's load balancing decides which server *answers* a client. It does not decide which addresses that server may offer: with one shared pool, two new clients that arrive together can be offered the same address, and Kea's own manual requires the pool to be divided. The agent does this when it renders the config, so the pool in SpatiumDDI stays one pool, with one occupancy figure:

- Each dynamic DHCPv4 pool is cut into thin slices, given to the primary (the first member) and the secondary in turn. A pool is at most 17 slices; up to 16 addresses each slice is a single address, a pool of 129 to 256 addresses is cut into slices of 16, a /16 into slices of 4,096. The two servers' totals differ by at most one address, over all the pools of a scope that have the same class restriction.
- **Excluded ranges** are cut out first, and each part that is left is sliced on its own. A part of a single address cannot be sliced, so the single addresses take turns between the two servers, afresh in each block of 16 addresses (#6410). With every second address excluded, the first server offers one of them, the other server the next. Both work this out from the configuration, so there is nothing to set.
- Why slices and not two halves: a server with one shared pool hands addresses out from the low end, so a pair that has been running has its leases there. Cut in two, the lower half would be full and the upper one empty right after the upgrade. With slices both servers keep about the same number of free addresses however full the pool is.
- A server only chooses from its own slices when it answers a **DHCPDISCOVER**. A **DHCPREQUEST** (renew, rebind, or a client rebooting with the address it remembers) may use any of them, so a lease taken before the upgrade keeps its address.
- In `partner-down` or maintenance the surviving server serves both shares and renews every lease.

In the server's own config file a pool therefore appears as many address ranges. **Changing a pool's start or end** leaves the other addresses with their server, apart from a few at the top of the pool, as long as the slice width stays the same. **Changing an exclusion** can move the other single addresses of the same block of 16, and one or two addresses higher up that keep the totals level. A part that is divided or joined by the change is sliced afresh at its new size, so up to about half of its addresses can change server. It changes when the pool grows past (or shrinks to) 16, 32, 64, 128, 256, 512 addresses and so on; then about half of the addresses change server. A very large installation reloads Kea more slowly: with 2,000 scopes of 200 addresses a reload took 1.6 s on our test host, against 0.5 s with whole pools.

What this costs, compared with one shared pool:

- **One server's share can run out while the other's is free.** Which share a new client is offered from depends on its identifier, so a client whose share is full gets no offer, in normal operation and in `partner-down` alike. The other server does not take it over, however often it retries (the `secs` field, `max-ack-delay` and `max-unacked-clients` only count while the two servers have lost contact): it is served once an address in its own share frees up. Leave spare room in a load-balancing pool. In a pool of two or three addresses, a given client can use only one or two of them.

  How full a pool can get before a device is refused (chance that at least one device is turned away, with random client identifiers):

  | Pool size | Under 1 % up to | 10 % at | With as many devices as addresses, turned away on average |
  |---|---|---|---|
  | 20 | 60 % | 75 % | 2 |
  | 100 | 75 % | 86 % | 4 |
  | 250 | 85 % | 91 % | 6 |
  | 1,000 | 90 % | 95 % | 13 |
- **A client that has forgotten its lease can be renumbered.** A client that sends a DHCPDISCOVER while it still holds a lease in the other server's slices is offered a new address, or none while that server has no free address in its share. That is about half of the clients that do this, and it can happen to leases taken before the upgrade or before the group was switched to `load-balancing`, and to leases whose address changed server because you resized a pool past one of the sizes above or changed an exclusion. Give a device that needs a fixed address a reservation; reservations are honoured in either share. The same applies if the two servers swap which one is primary, for example after replacing one of them.

Pools that are **not** split:

- A single address that is the only one of its kind: a scope (or a class restriction within a scope) that serves one address in all. Both servers can offer it.
- A pool you already divided by hand with a client class that is `HA_<server name>`, or that tests `member('HA_<server name>')`. It is rendered as you wrote it.
- A pool restricted to a class SpatiumDDI cannot combine with the server's: a class with no match expression (assigned only by reservations), or a name that is not one of the group's classes or a Kea built-in. The agent logs `kea_ha_pool_not_split`, and two clients of that class can still be offered one address.

A restricted pool that is split shows up in Kea as two classes, `SPATIUM_HA1_<class>` and `SPATIUM_HA2_<class>`, each requiring your class and the server's share.

Both members have to run an agent that splits. During an upgrade of the pair, while one member still offers from the whole pool, the same address can still be given twice. `hot-standby` and standalone servers are rendered as before.

### What the agent ships

On each `ConfigBundle` long-poll, the control plane emits a `failover` block alongside scopes / client-classes when the server's group is an HA pair. The agent's `render_kea.py` injects two hook entries in `Dhcp4.hooks-libraries`:

```json
{ "library": "/usr/lib/kea/hooks/libdhcp_lease_cmds.so" }
{ "library": "/usr/lib/kea/hooks/libdhcp_ha.so",
  "parameters": {
    "high-availability": [{
      "this-server-name": "<local server name>",
      "mode": "hot-standby|load-balancing",
      "heartbeat-delay": 2000,
      "max-response-delay": 60000,
      "max-ack-delay": 10000,
      "max-unacked-clients": 5,
      "peers": [
        {"name": "dhcp1", "url": "http://10.0.0.5:8000/", "role": "primary",   "auto-failover": true},
        {"name": "dhcp2", "url": "http://10.0.0.6:8000/", "role": "standby",   "auto-failover": true}
      ]
    }]
  }
}
```

The `libdhcp_lease_cmds.so` hook is a hard prerequisite for HA and is loaded unconditionally — leaving it out will cause the HA hook to refuse to load.

### Live state reporting

A fourth thread in the agent (`HAStatusPoller`, `agent/dhcp/spatium_dhcp_agent/ha_status.py`) calls `status-get` against the local Kea control socket every ~15 s with small jitter and POSTs the result to `POST /api/v1/dhcp/agents/ha-status`. Kea 2.6 folded HA state into the generic `status-get` response under `arguments.high-availability[0].ha-servers.local.state`; the extractor also accepts pre-2.6 `ha-status-get` shapes for forward-compat. The control plane stores the state on `DHCPServer.ha_state` + `ha_last_heartbeat_at`. Kea keeps reporting `hot-standby` / `load-balancing` after it has lost its partner and says so only in the partner's `communication-interrupted` field, so such a report is stored as `communications-interrupted` (#7219). The poller self-disables when the most recent bundle carried no `failover` block, so standalone servers don't spam Kea with commands that return an error.

Kea state names otherwise pass through verbatim (`normal` / `hot-standby` / `load-balancing` / `ready` / `waiting` / `syncing` / `communications-interrupted` / `partner-down` / `backup` / `passive-backup` / `terminated`). The DHCP server detail header renders a colored `HA v4: <state>` pill; the `v4` is there because this is the DHCPv4 daemon's state and says nothing about DHCPv6. The dashboard's DHCP column lists one row per HA-paired group with a state dot per peer. The group detail view shows the same pill inline per-server so you can see HA state without drilling into each server page; use the Refresh button there after changing HA mode to repaint without waiting for the 30 s React Query poll.

### Peer IP drift self-healing

Kea's HA hook parses peer URLs with Boost asio, which only accepts IP literals — hostnames aren't looked up by Kea itself. The agent resolves hostnames at render time (`agent/dhcp/spatium_dhcp_agent/ha_peers.py`), but the IP can change afterwards (compose `--force-recreate`, k8s pod restart, bridge-IP reshuffle), leaving Kea pointing at a stale peer. A fifth thread (`PeerResolveWatcher`, `agent/dhcp/spatium_dhcp_agent/peer_resolve.py`) re-resolves peer hostnames every 30 s and, when an address differs from the one in Kea's file, triggers a render + config-reload with the fresh URL. A name never reaches Kea's file, because Kea then refuses the whole configuration, scopes included (#7209):

- A **partner** whose name does not resolve is treated as away. It keeps the last address its name had (remembered in `ha-peers.json` in the agent's state directory), or gets `192.0.2.1`, an address that never answers, when there is none or when that address is now this server's own. Kea starts, finds the partner silent and after `max-response-delay` serves alone (`partner-down`). The agent's log names the unresolved host (`ha_peer_unresolved`); check it for a typing error if the pair never forms.
- **This server's own** listener takes the address of its own interface. It does not need DNS for it, and never takes a loopback address.
- When a name resolves again, or for the first time, the address is written within 30 s, and a configuration Kea had refused is tried again then.

A brief DNS outage changes nothing: the last address stands.

### Not yet shipped (follow-up)

- **State-transition actions** — `ha-maintenance-start`, `ha-continue`, force-sync. The state machine is observable today but operators can't drive it from the UI; `kubectl exec` + manual `kea-shell` is the workaround.
- **Peer compatibility validation** — the control plane doesn't yet refuse groups with ≥ 3 Kea members (Kea HA only supports pairs).
- **Per-pool HA scope tuning** — the Kea HA hook supports per-subnet scope overrides; we render the relationship globally only.
- **Kea version skew guard** — `status-get` HA shape shifted between Kea 2.4 and 2.6. The extractor handles both, but the control plane still accepts pairing peers on mismatched Kea versions.
- **DDNS double-write under HA** — agent-side `apply_ddns_for_lease` doesn't gate on HA state. If the standby ever serves a lease (pre-sync window, partner-down), both peers could try to write the same RR.
- **HA DHCP e2e test** — the kind-based workflow stands up a single DNS agent; an HA DHCP variant would have caught all the bootstrap / port-split / `status-get` / wire-shape regressions shaken out in 2026.04.21-2.

### Managing HA

HA is configured on the server group, not a separate page. Edit the group under the DHCP tab, pick mode (`hot-standby` / `load-balancing`), tune the heartbeat / max-response / max-ack / max-unacked fields if the defaults don't fit your network, and make sure each Kea member has its **HA Peer URL** filled in (the server-level field) — typically `http://<host>:8000/` on the SpatiumDDI-shipped image. **On appliances this is filled for you (#2963):** when an appliance-hosted Kea server joins a host-networked group in `hot-standby` or `load-balancing` mode and the group then has exactly two Kea members, each empty URL is set to `http://<node IP>:8000/`, using the node's k3s InternalIP as the supervisor reports it (the first IPv4, else IPv6) — the same address the cluster join URL and the HA firewall rule use. It happens when a member joins: an agent registering a new server row, a Fleet or Copilot role assignment that moves the server in, or a server PUT that changes its group. An agent restart is not a join, so a URL you clear to keep the pair from forming stays cleared. Never derived: a URL you set (never overwritten), a `standalone` group (the operator's "no HA"), `bridged` groups (the node IP is not where Kea listens), a member that is not an approved appliance, and a third or later member — it would join as an HA `backup`, and because roles follow server order it could take the primary role from the live pair, so that stays your decision. The group API reports `ha_peer_urls_missing` (members still without a URL in an HA-mode group) and `ha_autofill_skipped_reason` (`bridged_network_mode` / `more_than_two_kea_members`), and the group page shows the same warning. A derived URL is not refreshed if the node is later re-addressed; re-enter it, or clear it and re-assign the role. The HA hook renders automatically once the group has two Kea peers with non-empty URLs. Removing a server from the group or clearing its URL drops it from the relationship on the next config push (and drops the hook for the whole group once fewer than two members have a URL).

**On appliances, the firewall opens the HA listener to the pair (#1167).** The host `input` chain is `policy drop`, and nothing used to open the HA port, so two appliances in one HA group could not reach each other. The control plane now works out, for each appliance in a rendered HA group, the port in its own member's `ha_peer_url` (80 / 443 when the URL names none) and the addresses of the group's other Kea members. A partner's address is the IP literal in its URL, else the node IPs of the appliance running it, else the address its agent last connected from. The rule is scoped to those addresses and never opened to `any`: the HA API accepts lease updates, and a group whose peer credential is not yet active (below) runs it without authentication. It follows the same readiness rule as the HA hook, so the port is open exactly while Kea listens on it. A change reaches the firewall on the appliance's next heartbeat, within about 30 s. The Appliance → Firewall effective view shows the rule as `role:dhcp-ha`.

**HA peers authenticate to each other with a generated per-group credential.** Every server group holds its own CA and peer certificate, generated by the control plane and never shown or returned. Once every Kea member of the group runs an agent that supports it, both members render it into the HA hook (`trust-anchor` / `cert-file` / `key-file`, `require-client-certs`) and the peer URLs switch to `https` on the same port, so each HA listener accepts only its own group's partner. Until then — a pair part-way through an upgrade — the group keeps its current HA configuration, and both members switch together when the last one upgrades. The group shows `ha_peer_auth_active` when it is in use. A superadmin can replace the credential with `POST /api/v1/dhcp/server-groups/{id}/ha-peer-credential/rotate`; the members re-render within seconds and HA reconnects. Details, including why Kea's `basic-auth-user` is not used, are in [DHCP drivers → HA peer authentication](../drivers/DHCP_DRIVERS.md#ha-peer-authentication).

---

## 15. Windows DHCP (agentless, WinRM)

SpatiumDDI supports Windows Server DHCP as an **agentless** backend, driven over WinRM. It polls each Windows server for its leases and scopes and reflects them into IPAM, and writes scope / pool / reservation edits through to the server per object (it does not push config bundles — Windows has no whole-config entry point). A group with more than one Windows member is covered in §15.8.

### 15.1 What's implemented

| Capability | Status | Mechanism |
|---|---|---|
| Read leases | ✅ | `Get-DhcpServerv4Scope` + `Get-DhcpServerv4Lease` per scope, JSON-serialised back. |
| Read scopes | ✅ | `Get-DhcpServerv4Scope` + options + exclusions + reservations in one PowerShell call. |
| Read server options | ✅ | For the import and the cutover parity check only; the sync stores scope options. |
| Per-object scope CRUD | ✅ | `Add-DhcpServerv4Scope` / `Remove-DhcpServerv4Scope`. |
| Per-object reservation CRUD | ✅ | `Add-DhcpServerv4Reservation` / `Remove-DhcpServerv4Reservation`. |
| Per-object exclusion CRUD | ✅ | `Add-DhcpServerv4ExclusionRange` / `Remove-DhcpServerv4ExclusionRange`. |
| Read failover relationships | ✅ | `Get-DhcpServerv4Failover`, on the lease-sync poll (#1110). |
| Manage failover relationships | ✅ | `Add-` / `Set-` / `Remove-DhcpServerv4Failover`, `Add-` / `Remove-DhcpServerv4FailoverScope`, `Invoke-DhcpServerv4FailoverReplication` (#1110). Needs the CredSSP WinRM transport. |
| Bundle push (`/sync`) | ❌ | Rejected by the API (the driver is listed in `READ_ONLY_DRIVERS`, which means "no config push", not "no writes"). Windows DHCP is cmdlet-driven, not config-file-driven. |
| `reload` / `restart` / `validate_config` | ❌ | Not applicable to Windows; raise `NotImplementedError`. |

The driver lives at [`app/drivers/dhcp/windows.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dhcp/windows.py) (class `WindowsDHCPReadOnlyDriver`). See [DHCP_DRIVERS.md](../drivers/DHCP_DRIVERS.md#4-windows-dhcp-driver-agentless-winrm) for internals.

### 15.2 Credentials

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

Service account requirements:
- **Reading only** (leases, scopes, reservations): member of the Windows `DHCP Users` local group. Windows refuses every write from such an account, so a save in SpatiumDDI fails.
- **Per-object scope/reservation/exclusion CRUD**: member of `DHCP Administrators`.
- **Managing failover relationships**: `DHCP Administrators` on **both** partners, and `"transport": "credssp"` — each cmdlet runs on one server and acts on its partner from there (see §15.8).

See [WINDOWS.md](../deployment/WINDOWS.md) for the WinRM + account setup.

### 15.3 Scheduled lease pull

Scheduled Celery beat task: [`app.tasks.dhcp_pull_leases.auto_pull_dhcp_leases`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/tasks/dhcp_pull_leases.py). Beat fires every **10 seconds**; the task gates on platform settings so the UI can change cadence without restarting beat. A 10-second beat tick means operators can configure near-real-time IPAM population from Windows DHCP — the interval is the only knob that limits poll frequency now.

| Setting | Default | Description |
|---|---|---|
| `dhcp_pull_leases_enabled` | off | Master toggle. |
| `dhcp_pull_leases_interval_seconds` | 15 | How often to poll each agentless server, in seconds. Floor is 10 (matching the beat tick). Operators who don't need sub-minute freshness can raise it to 60 / 300 / etc to reduce WinRM load. |
| `dhcp_pull_leases_last_run_at` | — | Claimed when a pass **starts** (#2262), so a pass slower than the beat tick is not started again while it runs; visible in Settings. |

Two further beat tasks open a session per agentless server and are gated the same way (#4759), both on a 60 s beat tick:

| Setting | Default | Description |
|---|---|---|
| `dhcp_health_interval_seconds` | 60 | How often agentless servers (Windows DHCP, FortiGate) get a health probe, 60 to 3600 s. Agent-based servers (Kea) are not governed by it: their status follows the agent heartbeat and is evaluated every minute. |
| `dhcp_mac_blocks_sync_interval_seconds` | 60 | How often each agentless server's MAC deny list is reconciled, 60 to 3600 s. A server with no active block in its group and none pushed before is skipped with no WinRM round trip; removing the last block still syncs once to clear the filter list. Saving a block in the UI pushes immediately regardless of the interval. |

> **Windows DHCP has no streaming primitive.** The lease audit log (`DhcpSrvLog-<Day>.log`) and `Get-DhcpServerv4Lease` are the only real windows into the running service, and both are pull-based. WinRM itself is request/response — `Get-Content -Wait` does exist in PowerShell but it holds the HTTPS connection open indefinitely and can't flush partial output back through `pywinrm.run_ps`, so true push-style streaming would require an agent process on the DC that POSTs events back to SpatiumDDI. Short-interval polling is the practical upper bound without adding that complexity.

Per poll:

1. Enumerate agentless DHCP servers (`DHCPServer.driver in AGENTLESS_DRIVERS`).
2. For each, call `driver.get_leases(server)` over WinRM.
3. Upsert the lease into `DHCPLease` by `(server_id, ip_address)`. One pull per server runs at a time: the scheduled pass and the manual Sync share a per-server Postgres advisory lock, so a server another pull is already reconciling is skipped for that pass (#2262). If an address already carries more than one row (left by overlapping pulls before that lock existed), the pull keeps the most recently seen row and deletes the rest instead of failing.
4. If the lease's IP falls inside a known subnet, mirror it into `IPAddress` with `status="dhcp"` and `auto_from_lease=True`. A `discovered` row nobody has edited is taken over (#6392); other rows that are not lease mirrors are left as they are.

   **Windows host names (#6196).** Windows reports `HostName` fully qualified. A lease keeps the first label only, whatever the domain, and DDNS publishes it in the subnet's zone. A reservation's name is free text, so only a domain comes off it: the scope's option 15, the subnet's domain name, DDNS override or DNS zone. When Windows renames a reservation to the client's full name and that is the held name plus a domain, the held name stays. A name in another domain with nothing held for it is taken as reported. Names stored in full by an earlier release are corrected, and their DNS records replaced, at the next poll.

   **Windows client ids (#6194).** Windows reports a `ClientId`, not a MAC. Six octets (or seven behind the `01` Ethernet type) are the MAC. An RFC 4361 id (`ff` + IAID + DUID, the `systemd-networkd` default) is stored as the lease's DUID and IAID, and any other id is stored whole in the same column; such a lease and its IPAM row carry no MAC. A *reservation* keyed on an id that is not a MAC cannot be imported: the sync lists it in its warnings, and IPAM does not show its address as reserved.
5. **Absence-delete** — any active `DHCPLease` row for this server whose IP didn't appear in the wire response is deleted, along with its mirrored `auto_from_lease=True` IPAM row. The Windows DHCP driver only returns *currently-active* leases, so absence from the response is the server's way of saying "that lease is gone" (admin purged it, client released it, etc.). Before this fix, deleted-on-server leases persisted in our DB indefinitely because `pull_leases` was upsert-only and the time-based cleanup sweep only looked at `expires_at`. The response adds two counters — `removed` (lease rows dropped) and `ipam_revoked` (IPAM mirrors cleaned up alongside) — both surface in the scheduled-task audit row and the manual sync modal.
**Failures are visible on the server row (#2306).** When a server's scheduled pull raises, the reason is stored on `dhcp_server.last_sync_error` (with `last_sync_error_at`) and the server list shows an amber **Sync failing** chip; the next successful pull clears it. `status` is not used for this because the health probe rewrites it every cycle.

6. The existing time-based `dhcp_lease_cleanup` sweep still handles leases that drift past `expires_at` between polls (e.g. when lease pull is disabled). The two mechanisms overlap harmlessly.

**Scope absence** — not yet deleted. If an operator removes a scope on the Windows server, the `DHCPScope` row stays in SpatiumDDI's DB until deleted via the UI. Scope-absence cleanup is tracked separately. The next save of the scope (with or without a change) creates it on the server again, with its exclusions and reservations.

### 15.4 Manual "Sync Leases" button

Agentless DHCP servers have a **Sync Leases** button on the server detail header that runs the same lease pull immediately without waiting for the scheduled task. Useful after adding a new server, or when debugging a new lease. From the **subnet detail**, a `[Sync ▾]` dropdown with a **DHCP** entry fans out `POST /dhcp/servers/{id}/sync-leases` across every unique server backing a scope in that subnet and opens a result modal with per-server counters (active / refreshed / new / removed / IPAM revoked + any errors).

While the scheduled pull (or another Sync) is reconciling the same server, `sync-leases` answers **409** rather than running a second pull alongside it; try again once that pass finishes (#2262).

`sync-leases` is an agentless-only operation — agent-based Kea streams lease events continuously and converges scope/config via the ConfigBundle long-poll, so there is nothing to pull. As of `2026.06.25-1` (#453) calling it against an agent-based server is **no longer a 400**: the endpoint returns a no-op `SyncLeasesResponse` with an explanatory `note` (and nudges the agent to re-poll its config so the scope definition converges immediately), rendered as an info line in both the subnet sync modal and the server-detail banner.

### 15.5 Scope auto-import

A lease pull against a Windows DHCP server also reads its scopes — a scope found on the server whose CIDR matches an IPAM subnet is created (or updated) with its options, exclusions, and reservations. This mirrors the auto-import pattern from the DNS "Sync with Servers" flow.

**The same network in several IP spaces (#6200).** A Windows scope names only its network. The sync keeps the subnet the group's scope is already on, else takes the one assigned to the server's group (on the subnet, its block or its space). If neither names exactly one, the network's scope, reservations and IPAM addresses are not imported or updated, and the sync warns. The leases are still listed, and one that ends is removed as usual. The one-shot importer follows the same rule when no IP space is picked. A duplicate scope an earlier release made is no longer refreshed once the right subnet is assigned to the group; note that deleting it in SpatiumDDI also deletes the scope on the Windows server.

### 15.5-1 A scope without a dynamic pool

A Windows scope always has one range and hands out all of it that is not excluded. SpatiumDDI writes the dynamic pool as that range. A scope with **no dynamic pool** gets the whole subnet as its range and one exclusion over all of it (#7385), so that the server gives no address to anyone but a device with a reservation. This covers a scope made without a pool, one whose last dynamic pool was deleted and one whose pool was changed to **excluded**. The excluded pools listed in SpatiumDDI are inside that one exclusion; they are written on their own again once the scope gets a dynamic pool, where they lie inside it. The sync reads such a scope as having no pool and leaves its pool rows alone. While exclusion ranges change, the scope is switched off for the moment in between.

A scope that an earlier release wrote without a pool keeps handing out the whole subnet until it is saved again. If a sync has stored that range as a dynamic pool, delete the pool.

**A server that does not have the scope** (a replaced server, one that joined the group later, or a scope deleted on Windows) gets it from the next save together with its exclusions and reservations, all or nothing, and it is switched on only once they are there (#7386).

**An exclusion outside the scope's range (#7442).** Windows may refuse an excluded range that lies outside the range it hands out. The save goes through, says which server did not take it, and keeps the range in SpatiumDDI: none of those addresses is handed out there anyway. A sync keeps an excluded range that lies wholly outside the scope's range, as it cannot be on the server; one inside the range that was removed on Windows is removed here too.

### 15.5a When a write fails

A scope, reservation or exclusion save that Windows refuses changes nothing: SpatiumDDI reads each target before writing and puts back what a failed write had already changed, on every server of the group. The error says if a server could not be put back or checked (#6182). An IP address import works row by row: a row whose reservation Windows refuses is not stored as Static DHCP (a new address is stored as `allocated`, an existing one keeps its earlier status and MAC), and the row is listed in the result's errors (#6177).

### 15.5b A sync while SpatiumDDI is writing

A save reaches Windows one cmdlet at a time. A lease pull, manual or periodic, never merges what it read from a server while SpatiumDDI was writing to it (#7443): if a write was under way when the read began, or began before the pull had merged it, the pull changes nothing. **Sync Leases** then answers 409 and says so, and the periodic pull tries again at its next run. A save never waits for a pull. Writes are noted in PostgreSQL, so this holds across API pods and the worker, and a writer that dies leaves nothing locked. A change made on the Windows server itself is not covered by this: it comes in at the next pull as before.

If a save failed and could not be undone, do what its message says before the next sync, which deletes here what the server no longer holds. For a scope the save was creating: delete the half-made scope on Windows, then click **Save**.

### 15.6 What is not written to Windows

There is no config push: Windows DHCP has no whole-config entry point. Scopes (with their options), pools, exclusions, reservations and MAC blocks are written one object at a time; the scope / pool / static endpoints write through before committing (`services.dhcp.windows_writethrough`). Client classes and policies are not rendered to Windows.

### 15.7 Migrating off Windows DHCP entirely (issue #756)

Everything above treats Windows as a supported *backend*. When the goal is to stop using it, the guided **Windows cutover** surface (feature module `migration.cutover`, ships **disabled**, `/api/v1/migration/cutover`, superadmin) drives the switch per scope: parity against the live server (lease time, pools, reservations, options), the lease handover, the switch itself, and a decommission checklist.

Two things matter here. The **lease handover** exists because the DHCP importer (§8) deliberately skips live leases — so a naive switch hands clients to a Kea with an empty lease database, and the first renewal offers a fresh pool address to a client still using the one Windows gave it. The handover promotes each live Windows lease to a reservation (stamped `import_source="windows_cutover"`) so a renewing client keeps the address it already holds. And the **switch is ordered**: the Windows scope is deactivated *before* the managed scope is activated, so the two never answer the same subnet at once; if the managed side then fails to come up, the Windows scope is re-activated. A Windows DHCP server or a FortiGate as the managed side has no agent: the handover, the switch and the way back write the scope to it, and the old server is activated again only once that one reads switched off. Rollback reverses it, with the recovery-time expectation stated as the scope's lease time. See [MIGRATION.md](MIGRATION.md#windows--spatiumddi-cutover-756).

### 15.8 Two or more Windows servers in one group (issue #1110)

Two Windows DHCP servers only share a scope safely inside a **failover relationship** that covers it; without one they hand out the same addresses. So on a group with two or more Windows members:

- Writes go only to the members that already **hold** the scope, and never create it anywhere else. A covered scope is written to **both** partners — Windows failover syncs leases between partners, not configuration.
- A **new** scope goes to one member, by its **Windows placement**: into a failover relationship (created on one side and added to it, so Windows copies it to the partner) or on one server only. Without a placement, the one relationship the members share is used; otherwise the create is **refused (422)** with the choices. Activating a scope several members hold with no relationship covering it is **refused (422)**.
- **Deleting** a scope a failover pair in the group covers takes it out of the relationship and then deletes it; a scope whose partner is outside the group is **refused (409)**.
- A **split scope** (no relationship, the servers' parts kept apart) is left alone unless a change would make the parts overlap — then it is **refused (422)**.
- **Relationships are managed from the group's panel** — create, edit, delete, add or remove scopes, replicate one partner's configuration over the other's — over the CredSSP WinRM transport, which is the only one that can reach the partner from the server a cmdlet runs on.
- The lease-sync poll records each server's relationships and the scopes it holds; one member imports each shared scope and the others are compared against it for drift.
- A lease's shared IPAM mirror and DDNS records are not torn down while another server in the group still holds the lease.
- The default-on **DHCP scope served uncoordinated** alert rule (`dhcp_scope_uncoordinated`, critical) fires per scope two servers serve without coordinating, and per `standalone` group with two or more Kea members (#2969). It also fires per `hot-standby` / `load-balancing` group with an active scope whose Kea servers serve on their own (#7219): no failover because fewer than two have an HA Peer URL, or both partners are `partner-down`, or have refused the configuration and report no HA state (a mix of the two counts). That must hold for 5 minutes, so a restart or a pair being set up is quiet; one server in `partner-down` whose partner is switched off is a plain failover and does not fire, and a paused server (#182) is not counted.

The group page shows it all under **Windows DHCP failover**; the scopes table and the IPAM subnet's scope card carry a **Windows** badge. REST: `GET /dhcp/server-groups/{id}/failover`, `GET /dhcp/scopes/{id}/failover`, and the management routes under `/dhcp/server-groups/{id}/failover/relationships` (superadmin, audited — never the shared secret); MCP: `find_dhcp_failover_relationships` (read-only — deliberately no `propose_*` for relationship changes). Setup and every refusal: [WINDOWS.md](../deployment/WINDOWS.md#more-than-one-windows-dhcp-server-in-a-group). Internals: [DHCP_DRIVERS.md](../drivers/DHCP_DRIVERS.md#failover-relationships-and-multi-member-groups-1110).

## 16. Rules & constraints

Server-side validations that reject requests with a human-readable
error. Clients should render the `detail` string into their UI — every
rule here has been surfaced to an operator, not just silently logged.

### Scopes

- **Scope already exists for this group + subnet.** A subnet may host
  at most one scope per server group. `409` at
  `backend/app/api/v1/dhcp/scopes.py`.
- **Overlapping CIDR from another IP space (#844).** IPAM allows the
  same CIDR in different IP spaces (VRF semantics), but one Kea server
  renders one `subnet4`/`subnet6` entry per scope and rejects the whole
  config at load on a duplicate prefix — an outage for every scope on
  the group. Creating or *activating* a scope whose subnet overlaps
  another active scope's subnet in the same group is refused. `409` at
  `backend/app/api/v1/dhcp/scopes.py`. IPAM's Resize and Merge refuse a
  new range that would bring about the same overlap (a conflict in the
  preview, `409` at commit). The bundle build additionally
  drops any raced-in duplicate (oldest scope wins, logged as
  `dhcp_bundle_duplicate_prefix_dropped`) so a bad combination can never
  reach an agent. **Overlapping IP spaces need a separate DHCP server
  group per space.**
- **`group_id` required when multiple groups are registered.** If
  more than one DHCP server group is defined, scope-create must name
  one explicitly; single-group deployments can omit the field.
  `422` at `backend/app/api/v1/dhcp/scopes.py`.
- **Hostname sync mode must be one of the configured values.** Mode
  picker is validated against `VALID_SYNC_MODES`; reserved / internal
  modes are not selectable from the API. `422`.
- **DDNS hostname policy enum.** `ddns_hostname_policy` must be one of
  `client`, `server_name`, `derived` or `none`, on create and on update
  (#1308). An edit checks the policy only when it changes it, so a value
  stored before update checked it does not block an unrelated edit.
  `422`.
- **A field must not be set twice, under both its names, to different
  values.** Two scope fields are accepted under two names: `enabled`
  (what the response emits) is the same column as `is_active` (what
  the model, the services layer and this document call it), and
  `hostname_sync_mode` is the same as `hostname_to_ipam_sync`. Sending
  both names of a pair with values that disagree is a `422`; sending
  either name alone works as it always has. This closes a silent
  no-op: a read-modify-write — `GET`, edit `is_active`, `PUT` the whole
  representation back — used to resolve in favour of the `enabled` the
  `GET` supplied and answer `200` while the scope kept handing out
  addresses. A `null` or empty string on either name counts as "not
  supplied", not as a disagreement.  `422`, [#774](https://github.com/spatiumnorth/spatiumddi/issues/774).

### Pools

- **Pools in the same scope cannot overlap.** Start/end ranges are
  checked against every other pool on the scope before insert. `409`
  at `backend/app/api/v1/dhcp/pools.py:143`.
- **Pool type enum.** `pool_type` must be in `VALID_POOL_TYPES`
  (`dynamic`, `reserved`, `excluded`). Validator at
  `backend/app/api/v1/dhcp/pools.py:40`.

### Static reservations

- **Duplicate MAC in the same group.** A MAC can only be reserved
  once per server group, regardless of which scope it's attached to
  — under the group-centric model every peer in the group serves
  the same reservation so duplicates across scopes in the same
  group are rejected. `409` at `backend/app/api/v1/dhcp/statics.py`.
- **Static IP inside a dynamic pool is allowed (#631).** Pinning a
  reservation whose IP falls inside a `dynamic` pool is the standard
  idiom on every driver we ship — Kea honours it (default
  `reservations-out-of-pool: false` won't hand the reserved address to
  another client), FortiGate renders `reserved-address` independently
  of `ip-range`, and Windows *requires* the reservation to fall inside
  the scope's range. No conflict check refuses it. Pool occupancy
  counts in-pool reservations as assigned so exhaustion isn't
  under-reported even while the reserved device is offline.
- **Reservation IP outside the scope's subnet.** `422` at
  `backend/app/api/v1/dhcp/statics.py:177` (issue #619). Kea renders a
  reservation **nested inside** its subnet's `subnet4` stanza and Windows
  binds it to the scope's network address, so an out-of-CIDR reservation
  ships structurally invalid config to the agent — Kea refuses the whole
  config at load, taking every *other* reservation on that server down with
  it. Caught here as a legible 422 instead of a downstream agent failure.
- **A body `scope_id` on create / update.** `422` at
  `backend/app/api/v1/dhcp/statics.py:41` (issue #619). A reservation belongs
  to its scope (uniqueness is keyed on it, and there is no renderable form of
  a relocated row), so on create the scope comes from the path and on update
  it cannot change at all. It used to be **silently dropped with a `200`**
  (Pydantic's default `extra="ignore"`), so a caller re-pointing a reservation
  got no error and no effect. Rejected as a *declared* field rather than via a
  blanket `extra="forbid"` — that would also `422` an ordinary
  GET → edit → PUT round-trip, since `StaticResponse` carries the server-owned
  `id` / `created_at` / `modified_at`.
- **Malformed IP.** Non-parseable IP strings return `422` at
  `backend/app/api/v1/dhcp/statics.py:162`.
- **Malformed hostname.** The reservation hostname is operator-entered, so a
  bad value is rejected (`422`), not sanitized — RFC 1123 host rule, via
  `app.core.dns_names.validate_hostname` at
  `backend/app/api/v1/dhcp/statics.py:30`. (A *client-supplied* hostname
  arriving off the DHCP lease wire is sanitized instead — see `DNS.md` §18.)
- **Malformed `domain-name` / `domain-search` scope option.** `422` — validated
  as an FQDN at `backend/app/api/v1/dhcp/scopes.py:90`.

### Servers & server groups

- **Duplicate server name.** Each `DHCPServer.name` is globally unique.
  `409` at `backend/app/api/v1/dhcp/servers.py:228`.
- **Driver enum.** `driver` must be one of `kea`, `windows_dhcp`.
  `422` at `backend/app/api/v1/dhcp/servers.py:73`.
- **Windows DHCP refuses config push.** Attempting to push a
  config bundle to `windows_dhcp` returns `400` with a message directing the operator
  to `/sync-leases` instead. `backend/app/api/v1/dhcp/servers.py:378`.
- **Windows credentials must be complete on first set.** Setting
  credentials on a `windows_dhcp` server requires both `username` and
  `password` — you can't partial-update an empty credential blob.
  Later edits may include either field alone. `400` at
  `backend/app/api/v1/dhcp/servers.py:310`.
- **Duplicate server-group name.** `409` at
  `backend/app/api/v1/dhcp/server_groups.py:73`.
- **Server-group mode enum.** `VALID_MODES` only; enforced at
  `backend/app/api/v1/dhcp/server_groups.py:35`.

### Kea HA (on a server group)

- **HA covers DHCPv4 only.** A DHCPv6 scope on a group with two or
  more Kea members is served by every member independently, with no
  lease coordination; the UI flags an enabled stateful one `v6: no HA`. DHCPv6 HA is
  [#1258](https://github.com/spatiumnorth/spatiumddi/issues/1258).
- **Load-balancing shares out every dynamic pool** between the two
  partners (#6262, see §14). One server's share can fill while the
  other's is free.
- **Two HA partners.** `libdhcp_ha.so` pairs two servers; a third or
  later Kea member renders as a `backup` peer (#332), which receives
  lease updates but takes no part in the heartbeat.
- **Group mode enum.** `mode` must be `standalone`, `hot-standby`, or
  `load-balancing`. Enforced at `backend/app/api/v1/dhcp/server_groups.py`.
- **HA rendering requires two peer URLs.** If either Kea member in
  a 2-member group has an empty `ha_peer_url`, the config bundle
  drops the `failover` block and neither peer loads the HA hook —
  both serve the group's scopes uncoordinated until the URL is set
  (the group page says "HA is not running"). In a larger group a
  URL-less member beside two or more with URLs is sidelined instead:
  no hook and no scopes, while the others keep running HA (#3151).
- **Mixed driver groups are refused (#1110).** Creating or moving a
  server into a group that already has the other driver is a `422`:
  Kea HA cannot coordinate with Windows failover. See §14.

### Client classes

- **Duplicate client-class name per group.** Class names are scoped
  to the server group — every member renders the same classes. `409` at
  `backend/app/api/v1/dhcp/client_classes.py`.

## 17. Passive DHCP Fingerprinting (Phase 2 device profiling)

Auto-populate "what is this thing?" for every DHCP-leasing client by
sniffing each DISCOVER / REQUEST and looking the resulting
option-55 / option-60 signature up against fingerbank's device
taxonomy. Pairs with the active layer (auto-nmap on lease) — both
write into the same `IPAddress.device_type` / `device_class` /
`device_manufacturer` columns, so the IP detail modal shows one
consolidated answer regardless of which layer enriched the row.

### How it flows

1. The DHCP agent's `DhcpFingerprintShipper` thread runs scapy's
   `AsyncSniffer` against the BPF filter `udp and (port 67 or port 68)`
   and extracts option-55 (parameter request list), option-60
   (vendor class), option-77 (user class) and option-61 (client id)
   from each DISCOVER / REQUEST.
2. Observations are buffered + deduped at the agent layer (one
   batch per MAC per minute) and POSTed to
   `/api/v1/dhcp/agents/dhcp-fingerprints` every 10 s in batches of
   up to 50.
3. The control plane upserts the fingerprint into the
   `dhcp_fingerprint` table (keyed by MAC) and enqueues a Celery
   task per fresh / changed signature.
4. The task hits fingerbank's `/api/v2/combinations/interrogate`
   endpoint, caches the result on the row for 7 days, and stamps
   matching `IPAddress` rows (joined on MAC) with the resolved
   `device_type` / `device_class` / `device_manufacturer`. Rows
   with `user_modified_at` set are left alone — the operator's
   edits win.

### Enabling it

The feature is **default off** for two reasons: it requires
`CAP_NET_RAW` to bind a BPF socket, and sniffing every DHCP
transaction is privacy-sensitive on guest / BYOD subnets.

**On the agent** — add the env var **and** the Linux capability to
your compose override:

```yaml
services:
  dhcp-kea:
    cap_add:
      - NET_RAW
    environment:
      DHCP_FINGERPRINT_ENABLED: "1"
      # Optional — defaults to "any" which works for host-networked
      # containers. Bridge-networked containers should pick a real
      # interface name (eth0, etc).
      DHCP_FINGERPRINT_IFACE: "any"
```

The shipped `docker-compose.yml` does **not** add `NET_RAW`
unconditionally — operators who don't need fingerprinting shouldn't
have to grant the capability. Same reasoning for not enabling it via
default env.

**On the control plane** — set the fingerbank API key in
**Settings → IPAM → Device Profiling**. The form is a password-style
input with a "Configured ✓ Replace… Clear" view once a key is on file
(the encrypted value is never echoed back). Without a key, the agent
still ships raw signatures (visible as the option-55 / option-60
strings under the "Raw signature" disclosure on the IP detail
modal), but no enrichment runs. Get a key at https://fingerbank.org
(free tier: 30 lookups / hour / account is plenty for small-to-medium
fleets).

### Privacy + data shape

The fingerprint table is **MAC-keyed, not lease-keyed**. We don't
record per-transaction history; one row per device, refreshed
in-place on every observation. That means:

- A device that comes and goes still produces a single row with
  `last_seen_at` bumped on every observation.
- The raw option-55 / option-60 strings persist in the DB for
  operator triage. There's no separate retention sweep — the table
  is bounded by the number of unique MACs the agent has ever seen,
  which scales with the size of your physical fleet.
- We don't capture client IPs in fingerprints — the linkage to a
  specific IP comes from `IPAddress.mac_address` and is updated on
  every lease event (the existing path).

### Operator-facing UI

The IP detail modal surfaces both the enriched device line and (in
a "Raw signature" disclosure) the option-55 / option-60 strings.
The same surface lets operators force a re-lookup if they think the
fingerbank result is wrong (the dispatched task ignores the cache
window for that one MAC).

## 17a. Fingerprint-driven device policies (issue #700)

Section 17 tells you what a device *is*. Section 4 lets you treat
classes of device differently. This joins them: the operator picks
fingerbank device classes and an outcome — an option set, a lease
time, and optionally a pool — and SpatiumDDI compiles it into a real
Kea client-class `test` expression.

Each policy has a **Priority**, 100 unless changed, set in the New and
Edit dialogs. The policy list shows it and is ordered by it: the lower
number first, then the name.

### Device classes are fingerbank's strings, not tidy categories

Worth setting expectations before the first policy: `device_class` is
fingerbank's own taxonomy (the first parent of the matched device), and
it sits at mixed granularity. Verified against a live key, real values
look like:

| `device_class` | `device_name` | score |
|---|---|---|
| `HP Print Server` | HP JetDirect Print Server | 89 |
| `Operating System` | Windows OS | 78 |
| `Generic Android` | Samsung Android | 60 |
| `Hardware Manufacturer` | Apple, Inc. | 29 |
| `Generic IoT` | Raspberry Pi | 15 |

There is no plain `Printer` or `IoT` class to select. Always pick from
`GET …/device-observations` rather than typing a string — one that does
not appear there compiles to an empty expression and renders nothing,
which looks configured and does nothing.

**The score is part of the safety story, not decoration.** A low
fingerbank score means it could not identify the device and fell back to
the MAC vendor — which is exactly what `Hardware Manufacturer` at 29
above is. A class like that groups unrelated hardware, so building a
quarantine on it targets an arbitrary set of unidentified devices. The
class picker shows the score per class and flags anything under 30, and
the compiler adds a warning when the best score among matched devices is
below that.

That produces NAC-lite outcomes with no 802.1X and no switch
configuration: unknown and IoT devices get a short lease, a restricted
resolver and a quarantine pool; corporate laptops get the normal
treatment.

### What the expression actually matches

Fingerbank classifies by querying their corpus with the signature a
device emitted. Kea cannot do that mid-packet, and there is no
`device-class == IoT` predicate to render. So the compiler matches
**the signatures we have observed and had classified into the
selected classes** — not the abstract category.

Two consequences, repeated in the UI rather than hidden:

1. A device whose signature we have never seen matches nothing,
   however obviously it belongs to the category. It is classified on
   its first lease and the policy applies from the **next renewal**.
   Nothing here is instant enforcement.
2. The policy tracks observation. As new signatures land in a selected
   class the expression grows on its own — which is the feature, but
   it also means the rendered config changes with no operator edit,
   and the bundle ETag legitimately shifts. It is bounded by *distinct
   signatures*, not device count, so it settles once the estate has
   been seen: a fleet of 500 identical handsets adds one term, not 500.

### Ambiguous signatures are excluded by default

DHCP signatures are not unique to a device class. A minimal parameter
request list like `1,3,6,15` is emitted by embedded Linux in a
doorbell and by a rack server alike. If a signature appears on devices
both inside **and** outside the selected classes, matching it applies
the policy to devices the operator did not choose — which for a
feature whose headline use is "put unknown devices in a quarantine
pool" is how the CEO's laptop ends up quarantined.

Such signatures are excluded, counted, and listed in the preview.
`include_ambiguous` is the explicit, audited opt-in.

Devices fingerbank has **not** classified are treated differently:
they are not evidence of a different class (excluding an otherwise
clean signature because of one would make the feature unusable before
an API key is set), so they do not trigger ambiguity. They *will*
receive the policy, so the count is reported instead — and only for
signatures that survived filtering and the term cap, so the number
reflects devices the rendered expression actually reaches.

### Nothing device-controlled becomes syntax

Option 60 is a value the *device* chooses, and it lands inside a
config file with quoting. Both halves of every term are emitted as hex
literals:

```
(option[55].hex == 0x0103060F and option[60].hex == 0x4D53465420352E30)
```

so a vendor class of `' or 1--` becomes inert bytes rather than
expression syntax. Verified against kea-dhcp4 3.0.3.

A device that sent no option 60 compiles to `not option[60].exists`
rather than omitting the test — ignoring the absence would widen the
match to every device sharing the request list, including ones that
*do* send a vendor class.

### The compiled expression is visible and overridable

`GET /dhcp/device-policies/{id}/preview` returns the expression, the
signatures behind it, the excluded ones, and the MACs currently
matched. `match_override` replaces the generated expression entirely,
and the preview still shows what the compiler produced so the two can
be compared. Nobody should end up debugging a black box against
`kea-dhcp4.log`.

An override is structurally checked at the API (balanced parentheses
and quotes, length). This is deliberately not a Kea expression parser
— operators need the real language for the escape hatch to be usable —
but Kea rejects a malformed config **whole**, so an unbalanced paren
would stop every other class, scope and reservation in the group
converging, not just this policy. Same blast radius `named.conf`
validation exists for in #876 / #899. The agent still runs Kea's own
`kea-dhcp4 -T` check before applying, and #882's quarantine means a rejected
bundle is reverted rather than re-applied in a loop.

### Rendering

| Property | Value |
|---|---|
| Table | `dhcp_device_policy` (migration `f3b8d21c74ae`) |
| Kea class name | `spatium-device-<slug>`, stored not derived |
| Per-class lease | Kea `valid-lifetime` on the class |
| Address family | **DHCPv4 only** — options 55/60 are v4 option codes |
| Order | After operator, PXE and phone classes |

`class_name` is a stored column rather than derived from `name` at
render time. Pools bind to a class **by name** via
`DHCPPool.class_restriction`, so regenerating it on rename would leave
every pool restricted to a class that no longer exists — which Kea
accepts, and which silently stops the pool serving anyone.

A policy that compiles to nothing is **dropped**, never rendered with
an empty `test`. Kea assigns a class with no test to no packet, so it
would do nothing, and standing `member('ALL')` in for the empty test
would hand a quarantine's option set and lease time to the whole
network. The agent renderer fails closed the same way.

**Which value wins (#6540).** A device a policy matches gets the policy's
value of an option even where the scope or the pool sets that option too. A
host reservation's own option still wins over the policy. Kea takes an option
from the pool and the subnet before any class, so SpatiumDDI also writes the
policy's value into each subnet and pool that sets the option, tagged with the
policy's class (`client-classes` on the `option-data` entry). Where several
enabled policies match one device and set the same option, the one with the
lower `priority` number wins, then the name that sorts first; the same order
decides the lease time. Kea does not promise an order between tagged entries,
so a later policy's entry is tagged with a helper class,
`spatium-device-<slug>-over-<hash>`, which matches the policy's devices that
no earlier policy setting that option matches. Policies are group-wide, so
this applies in every DHCPv4 scope of the group. Hand-written client classes
and phone profiles do not do this. A scope's or pool's own option still wins
over theirs, and where neither sets the option they are evaluated before
policies. So for a device that matches both, the policy's value wins where
the scope sets the option, and the class's or profile's where it does not.

The maximum number of signature terms in one expression is 128. Kea's
parser is not the constraint (a 1024-term / 32 KB expression loads
fine); per-packet evaluation cost and operator legibility are. Hitting
the cap is **reported**, never silent.

### Endpoints

| Method | Path |
|---|---|
| GET/POST | `/dhcp/server-groups/{gid}/device-policies` |
| GET/PUT/DELETE | `/dhcp/device-policies/{id}` |
| GET | `/dhcp/device-policies/{id}/preview` |
| GET | `/dhcp/server-groups/{gid}/device-observations` |

Permissions ride on `dhcp_client_class` — a device policy *is* a
client class, generated rather than hand-written — so the builtin DHCP
Editor role gains **read** with no role migration. **Writes are
superadmin**, matching the hand-authored client-class surface rather
than quietly widening it: the two produce the same Kea object, and a
policy that can move devices into a quarantine pool is not a smaller
privilege than typing that class by hand.

The preview is genuinely read-only — it commits nothing, so it cannot
become an unaudited write on a path authorised by `read` and not gated
by maintenance mode.

A vendor class that was stored after a lossy decode (option 60 arrived
as non-UTF-8 and `DHCPFingerprint` decodes with `errors="replace"`) is
**refused**, not re-encoded: `EF BF BD` is not what the device puts on
the wire, so the term could never match while the preview claimed the
device was caught. It falls back to matching option 55 alone.

MCP: `find_dhcp_device_policies` and `preview_dhcp_device_policy`,
both read-only and default-enabled.

**Deferred:** auto-creating the quarantine pool alongside the policy
(today the operator points a pool's class restriction at the generated
class name); DHCPv6, which needs the option 16 / ORO equivalents and a
different fingerbank input; and rules that key on fingerbank
*device name* rather than class.

---

## 18. PXE / iPXE provisioning profiles (issue #51)

Operator-curated `pxe_profile` rows wrap the per-architecture TFTP
boot story so the same scope can serve legacy PXE BIOS, EFI x86_64,
EFI ARM64, and EFI x86 clients without hand-written client classes.

**Data model.** New `pxe_profile` table — name + description +
`next_server` (TFTP host) + four nullable `boot_filename_*` columns
keyed on architecture (`bios_x86` / `efi_x86_64` / `efi_arm64` /
`efi_x86`) + an optional `ipxe_script` body. Profiles live at the
DHCP server-group level so the same profile serves every Kea
server in the group.

**Per-scope binding.** `DHCPScope.pxe_profile_id` is a SET-NULL FK
to `pxe_profile`. The scope create / edit modal surfaces a "PXE
profile" picker; null = no PXE on this scope.

**What Kea accepts (#6543, #6554, #6547).** `next_server` must be an IPv4 address; a stored host name is not sent, and the console says so. A boot file name is at most 127 bytes; a stored one of more than 128 bytes is not sent. Kea also sends a scope's own Bootfile Name (option 67) to clients that ask for it, which UEFI firmware does, so that name wins over the profile's there. The scope dialog warns when both are set.

**Kea render.** When a scope has a PXE profile attached, each rule
(arch-match) selects its clients by vendor class (option 60) and
architecture (option 93). A rule of the kind `ipxe_chain` also requires the
user class `iPXE` (option 77), so it answers iPXE and nobody else (#6539).
iPXE sends the same vendor class and architecture as the firmware that loaded
it, so in a profile that has a chain rule no `first_stage` rule gives iPXE its
boot fields, whatever the priorities say: the firmware is offered its iPXE
binary, and iPXE is offered the script URL. Priority orders rules of the same
kind. A pool restricted to a `first_stage` rule's class still serves iPXE; one
restricted to a chain rule's class serves iPXE only. An `iPXE` vendor class on
a chain rule, which the form once suggested, is ignored: iPXE never sends it
in option 60. In a profile with a chain rule for one architecture only, iPXE
of another architecture is offered no boot file.

**Admin UI.** New `/dhcp/groups/{id}/pxe` page lists profiles for a
group with create / edit / delete + an in-line preview of the
rendered Kea client-class block.

## 19. IPv6 Router Advertisements + rogue-RA detection (issue #524)

SpatiumDDI ships DHCPv6 via Kea, but Kea does not emit ICMPv6 Router
Advertisements. This feature lets the DHCP agent run **radvd** from
config rendered by the control plane, and passively watches the segment
for **rogue RAs**. Both live behind the `ipv6.router_advertisements` feature module, which
ships **disabled** (Features & Integrations): it is the one DHCP-adjacent surface
that ends in something transmitted onto the wire, and a v4-only install has no
use for it ([#1069](https://github.com/spatiumnorth/spatiumddi/issues/1069)).

### 19.1 RA management (radvd)

RA config is per-IPv6-scope, opt-in via `DHCPScope.ra_enabled`. When on,
the control plane renders a full `radvd.conf` stanza for the subnet and
ships it in the **DHCP ConfigBundle** (`radvd_conf`, folded into the
bundle ETag so a change wakes the agent long-poll — same path as the Kea
config). The agent writes it to `RADVD_CONFIG_PATH` and reloads radvd
(SIGHUP via pidfile); the last-known-good config rides the on-disk bundle
cache, so radvd keeps advertising if the control plane is unreachable
(non-negotiable #5).

Per-scope RA columns (v6 scopes only; edited in the scope modal's IPv6
section):

| Column | Meaning |
|---|---|
| `ra_enabled` | Opt-in — emit RAs for this subnet |
| `ra_mo_override` | Use `ra_managed_flag`/`ra_other_flag` verbatim instead of deriving M/O from the mode |
| `ra_router_lifetime` | `AdvDefaultLifetime` (s); 0 = not a default route |
| `ra_max_interval` | `AdvMaxInterval` (s) between unsolicited RAs |
| `ra_prefix_valid_lifetime` / `ra_prefix_preferred_lifetime` | Advertised prefix lifetimes (s) |
| `ra_prefix_on_link` / `ra_prefix_autonomous` | Per-prefix `AdvOnLink` / `AdvAutonomous` (SLAAC) |
| `ra_interface` | Host NIC radvd advertises on (blank = agent `RADVD_DEFAULT_IFACE`) |

**M/O derivation.** By default the advertised M (Managed) / O (Other)
flags derive from the scope's `v6_address_mode`: `stateful` → (1,1),
`stateless` → (0,1), `slaac` → (0,0). Set `ra_mo_override` to advertise
the literal `ra_managed_flag`/`ra_other_flag` instead.

**RDNSS / DNSSL.** The RA advertises RDNSS (RFC 8106 IPv6 resolvers) from
the scope's `dns-servers` option (IPv6 only), falling back to the
subnet's `dns_servers`; DNSSL search domains come from `domain-search` /
`domain-name` / the subnet's `domain_name`.

**Running radvd.** radvd is baked into the Kea agent image but started
only when `RADVD_MANAGED=1` (needs `CAP_NET_RAW` + `CAP_NET_ADMIN` and
host `net.ipv6.conf.all.forwarding=1`). The entrypoint waits for the
agent to render a config before launching radvd. The `/dhcp/groups/{id}`
→ **Router Adverts** tab previews the rendered `radvd.conf` + resolved
per-subnet M/O.

### 19.2 Rogue-RA detection

The IPv6 twin of the rogue-DHCP probe. An opt-in passive sniffer on the
DHCP agent (`DHCP_RA_SNIFFER_ENABLED=1`, same `CAP_NET_RAW` posture as
the fingerprint sniffer, default OFF) uses a scapy `AsyncSniffer` for
ICMPv6 type-134 RAs and ships each observed router (source IP + MAC,
advertised prefixes, M/O flags, router lifetime) to
`POST /dhcp/agents/ra-observations`.

The control plane classifies each source against the group's
**expected-router allowlist** (`ra_router_allowlist`, matched on source
IP or MAC): on the list → `expected`, otherwise → `rogue`, upserting a
`ra_observed_router` row per (group, source IP). The **`rogue_ra` alert
rule** (seeded disabled; classification alone raises nothing until an
operator enables it under Alerts → Rules, once the sniffer is on) fires on rows
classified `rogue` within its recency window and rides the standard
AlertEvent fan-out (syslog / webhook / SMTP / chat). Acknowledging a
router from the Router Adverts tab allowlists it and reclassifies it so
the alert auto-resolves.

### 19.3 API + MCP

REST (gated by the module): `GET /dhcp/ra/groups/{id}/ra-config`
(rendered preview), `GET|POST /dhcp/ra/groups/{id}/observed-routers`
(+`/{id}/acknowledge`), and `GET|POST|DELETE
/dhcp/ra/groups/{id}/ra-allowlist`. Operator-Copilot tools:
`find_ra_subnets`, `find_observed_ra_routers`, `count_rogue_ra_routers`
(reads, default on) + `propose_allowlist_ra_router` (write proposal).

---

## 20. DHCP server management — reference summary

_Moved here from the README feature tour (#3410), so the detail stays in the documentation._

### Kea servers, scope authoring and PXE profiles

Kea container + agent with lease tracking.

- Group-centric HA (hot-standby + load-balancing) with live state reporting
- Self-healing peer-IP drift
- Supervised daemons for crash-loop-safe restarts
- **Scope authoring**:
  - 95-entry RFC 2132 + IANA option-code library with autocomplete on the custom-options row (search by code or name, description shown inline)
  - Named option templates (group-scoped, e.g. "VoIP phones", "PXE BIOS clients") — apply to a scope in one click; apply is a stamp not a binding, so later template edits don't propagate
- **PXE / iPXE provisioning profiles** — netboot a mixed-architecture estate without hand-writing Kea client classes
  - A profile is group-scoped and reusable; a scope selects one via `pxe_profile_id`. It carries the `next_server` (TFTP / HTTP boot host) and N **architecture matches**
  - Each match pairs a vendor-class + DHCP arch-code filter with the boot file that architecture should pull — `undionly.kpxe` for BIOS, `ipxe.efi` for UEFI x64, the arm64 or ia32 equivalents, or a chained iPXE config URL
  - **iPXE chainloading** is the case that makes this worth modelling: the classic two-stage boot needs a class guarded on `dhcp.user-class` matching the iPXE signature, so the second request (from iPXE itself) is answered with a script URL instead of the binary it already loaded — otherwise the client loops
  - Profiles can be **disabled** rather than deleted; a disabled profile renders no classes at all, so an operator can A/B-test boot files and roll back by flipping one switch
