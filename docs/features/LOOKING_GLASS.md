---
layout: default
title: BGP Looking Glass
---

# BGP Looking Glass

Issue [#566](https://github.com/spatiumnorth/spatiumddi/issues/566). A per-appliance-node
**receive-only** BGP collector that peers with the operator's edge/core routers,
accepts their routing table, and turns the live Adj-RIB-In into an operator surface
where every prefix, origin ASN, and BGP community is a clickable link back into
IPAM / the ASN catalog / the community catalog.

> **Documentation is incomplete.** The receive-only invariant, the collector
> architecture, and the router/firewall peering examples below are current. This
> page does not yet carry a full data-model / API / UI reference, nor a section
> for the Query tab, the IPAM chips or the `bgp_lg_*` alert rules.

---

## Hard safety invariant: receive-only

**The collector is a pure sink. It never advertises a route back to the operator's
network.** No export policy, no next-hop-self, no redistribution — import-only,
every session. A per-peer `max-prefixes` cap protects the collector daemon from a
full-table blow-up, and that cap is rendered directly into the daemon's peer
config (not merely stored in the database).

> SpatiumDDI never advertises routes to your network from this session.

This is a first-class review criterion on every change that touches the rendered
collector config — a rendering bug that adds an export policy would turn a passive
observability tool into a transit path on the operator's network.

## Architecture

The collector (`agent/looking-glass/`, image `ghcr.io/spatiumnorth/looking-glass`)
reuses the DNS/DHCP agent architecture wholesale: PSK→JWT bootstrap, ConfigBundle
ETag long-poll + Redis wake, absence-reconcile telemetry push, ready-marker
readiness gate, and the same supervisor role model (`can_run_looking_glass`
capability, `spatium.io/role-looking-glass` per-node label, `LG_AGENT_KEY`
bootstrap secret). See `docs/deployment/DNS_AGENT.md` for the shared agent
architecture this collector clones.

The collector engine is [GoBGP](https://github.com/osrg/gobgp) (Apache 2.0) — a
single Go binary with a gRPC RIB-read API, chosen for its clean receive-only
posture and easy programmatic peer management (no daemon restart needed to
add/remove a peer).

It runs as a DaemonSet with `hostNetwork: true` (see
`charts/spatiumddi-appliance/templates/looking-glass.yaml`) so the BGP TCP/179
session originates from the node's real routable IP — a router has no route to a
pod-CNI address. Per-node hostPath state (`/var/lib/spatiumddi/agents/looking-glass/`)
caches the last-known-good peer config so sessions stay up when the control plane
is briefly unreachable (non-negotiable #5).

## Configuring the collector

The collector is configured exactly like the BIND9 / Kea agents — a shared
`LG_AGENT_KEY` pre-shared key plus one of three deploy shapes. Generate the key
once (`openssl rand -hex 32`) and use the **same** value on the control plane and
every collector.

**1. Same host as the control plane (Docker Compose).** Set `LG_AGENT_KEY` in
`.env` and turn on the `looking-glass` profile — the mirror of `COMPOSE_PROFILES=dns,dhcp`:

```bash
# .env
LG_AGENT_KEY=<openssl rand -hex 32>
LG_HOSTNAME=core-collector-1          # optional friendly name

COMPOSE_PROFILES=looking-glass docker compose up -d
#   …or add `looking-glass` alongside your existing profiles.
```

The service (`looking-glass` in `docker-compose.yml`) runs with
`network_mode: host` so BGP originates from the host's real NIC, and reaches the
API at `http://127.0.0.1:${API_PORT}`.

**2. A separate VM (standalone collector).** Use
`docker-compose.agent-looking-glass.yml` — the mirror of the standalone
`docker-compose.agent-dns-bind9.yml` / `agent-dhcp.yml`. Set `CONTROL_PLANE_URL`,
`LG_AGENT_KEY`, and `LG_HOSTNAME` in that host's `.env`, then
`docker compose -f docker-compose.agent-looking-glass.yml up -d`.

**3. On the k3s appliance (a node role).** Assign the **looking-glass** role to a
node from *Fleet* — same as assigning the BIND9 or Kea role. The supervisor
injects `LG_AGENT_KEY`, stamps the per-node `spatium.io/role-looking-glass` label,
and the DaemonSet (`charts/spatiumddi-appliance/templates/looking-glass.yaml`,
`hostNetwork: true`) schedules onto that node. Nothing to hand-edit — the key and
the TCP/179 nftables opening are wired by the role assignment. The opening holds
with fleet firewall enforcement on as well as off: until #1166 only the
supervisor's own renderer carried it, so switching enforcement on closed 179 and
dropped every session the router initiated.

Whichever shape you use, the collector self-registers and shows up under *Network
→ Looking Glass* as a collector row; then add peers to it as below.

## Peering a router with the collector

You configure **your** router to peer with the collector and advertise your routing
table to it. The collector is receive-only — it accepts your routes and never sends
one back, so no inbound filtering/route-map is needed on your side to protect the
router. The collector normally **initiates** the TCP session outbound to the router,
so the router only has to (a) have the collector configured as a BGP neighbor and
(b) permit inbound TCP/179 from the collector's IP (see [Firewall](#firewall-tcp179)).

**Fill in these three values** (from the peer you create under *Network → Looking
Glass → Add peer*):

| Placeholder | Where it comes from | Example |
|---|---|---|
| Collector IP | the appliance node's routable IP (the collector uses `hostNetwork`) | `192.0.2.10` |
| Collector ASN | the peer's **Local ASN** field | `65000` |
| Your router ASN | the peer's **Peer ASN** field | `64500` |
| MD5 secret | the peer's optional **MD5 password** field | *(omit if unset)* |

> **eBGP vs iBGP.** The simplest setup is **eBGP** — give the collector a private
> ASN (e.g. `65000`) different from your router's, and the router advertises its
> best paths automatically. If you want the collector to see **every** path (not
> just the best) or you run it inside your own AS, use **iBGP** and mark the
> collector a **route-reflector-client** so the router reflects its full RIB; add
> **add-path / additional-paths send** to expose non-best paths. Either way, enable
> **send-community** so the Routes grid can render your communities.

### Cisco IOS / IOS-XE

```
router bgp 64500
 neighbor 192.0.2.10 remote-as 65000
 neighbor 192.0.2.10 description SpatiumDDI-LookingGlass
 neighbor 192.0.2.10 password <md5-secret>          ! optional; must match the peer
 address-family ipv4 unicast
  neighbor 192.0.2.10 activate
  neighbor 192.0.2.10 send-community both            ! so communities show in the LG
  ! full-table visibility (optional): neighbor 192.0.2.10 additional-paths send
 exit-address-family
```

### Cisco IOS-XR

IOS-XR denies eBGP advertisement by default, so attach a pass route-policy outbound:

```
route-policy PASS
  pass
end-policy
!
router bgp 64500
 neighbor 192.0.2.10
  remote-as 65000
  description SpatiumDDI-LookingGlass
  password encrypted <md5-secret>                    ! optional
  address-family ipv4 unicast
   route-policy PASS out
   send-community-ebgp
```

### Juniper Junos

```
protocols {
    bgp {
        group spatiumddi-lg {
            type external;                            ## iBGP: set `type internal` + cluster
            local-as 64500;
            peer-as 65000;
            export send-table;                        ## advertise your routes to the collector
            neighbor 192.0.2.10 {
                description "SpatiumDDI Looking Glass (receive-only)";
                authentication-key "<md5-secret>";    ## optional
            }
        }
    }
}
policy-options {
    policy-statement send-table {
        term all { then accept; }                     ## scope to taste
    }
}
```

### Arista EOS

```
router bgp 64500
   neighbor 192.0.2.10 remote-as 65000
   neighbor 192.0.2.10 description SpatiumDDI-LookingGlass
   neighbor 192.0.2.10 password <md5-secret>          ! optional
   neighbor 192.0.2.10 send-community
   address-family ipv4
      neighbor 192.0.2.10 activate
```

### FRRouting (FRR / vtysh)

> **Modern FRR (≥ 7.4) enforces RFC 8212** (`bgp ebgp-requires-policy` is on by
> default), so an eBGP session advertises **nothing** without an *explicit
> outbound policy* — removing your `out` filter makes it send zero routes, not
> every route. To advertise your whole table, attach a **permit-all** prefix-list.
> Note the `le 32`: a bare `permit 0.0.0.0/0` matches only the default route;
> `0.0.0.0/0 le 32` matches a prefix of **any** length.

```
! Permit-all outbound so the collector sees your entire table (RFC 8212).
ip prefix-list LG-ALLOW-ALL seq 5 permit 0.0.0.0/0 le 32
!
router bgp 64500
 neighbor 192.0.2.10 remote-as 65000
 neighbor 192.0.2.10 description SpatiumDDI-LookingGlass
 neighbor 192.0.2.10 password <md5-secret>            ! optional
 address-family ipv4 unicast
  neighbor 192.0.2.10 activate
  neighbor 192.0.2.10 prefix-list LG-ALLOW-ALL out    ! advertise the whole RIB
  neighbor 192.0.2.10 send-community all
  ! iBGP full-table: neighbor 192.0.2.10 route-reflector-client
 exit-address-family
!
! IPv6 peers need their own catch-all under `address-family ipv6 unicast`:
!   ipv6 prefix-list LG-ALLOW-ALL6 seq 5 permit ::/0 le 128
!   neighbor 2001:db8::10 prefix-list LG-ALLOW-ALL6 out
```

After changing an outbound policy, re-advertise the existing table with
`clear bgp 192.0.2.10 soft out`. (The blunt alternative to the permit-all list
is `no bgp ebgp-requires-policy` under `router bgp` — it reverts to advertising
best paths with no explicit policy, but an allow-all list is the cleaner, more
intentional form.)

### BIRD 2.x

```
protocol bgp spatiumddi_lg {
    local as 64500;
    neighbor 192.0.2.10 as 65000;
    password "<md5-secret>";                          # optional
    ipv4 {
        import none;                                  # the collector never sends us routes
        export all;                                   # advertise our table to the collector
    };
}
```

Other platforms (Nokia SR OS, MikroTik RouterOS 7, VyOS, …) follow the same shape:
a normal BGP neighbor pointing at the collector IP/ASN, an outbound policy that
advertises your table, `send-community`, and an inbound firewall rule for TCP/179.

### Firewall (TCP/179)

The collector dials the router, so the **router side** must accept inbound TCP/179
from the collector's IP (allow both directions if you'd rather the router initiate).

```
! Cisco IOS extended ACL
ip access-list extended BGP-LG
 permit tcp host 192.0.2.10 any eq bgp
 permit tcp host 192.0.2.10 eq bgp any

! Cisco ASA
access-list OUTSIDE_IN extended permit tcp host 192.0.2.10 host <router-ip> eq bgp
```

```bash
# Linux firewall in the path — nftables
nft add rule inet filter input ip saddr 192.0.2.10 tcp dport 179 accept
# …or iptables
iptables -A INPUT -p tcp -s 192.0.2.10 --dport 179 -j ACCEPT
```

On the **SpatiumDDI appliance** side there is nothing to do: assigning the
`looking-glass` role opens TCP/179 automatically through the per-role nftables
drop-in (`spatium.io/role-looking-glass`). On a standalone Docker/K8s collector the
container uses host networking, so TCP/179 is governed by the host's own firewall.

### Verify

Once the router config + firewall are in place, *Network → Looking Glass → Sessions*
shows the peer transition to **Established** (green) within a few seconds, its
prefix counters climb, and the *Routes* tab fills with the prefixes the router
advertised — each origin ASN and community clickable back into SpatiumDDI.

## BMP: routers report their tables to the collector

A peering session shows one thing: what a router chooses to advertise to the
collector. **BMP** (BGP Monitoring Protocol,
[RFC 7854](https://www.rfc-editor.org/rfc/rfc7854.html), with Loc-RIB from
[RFC 9069](https://www.rfc-editor.org/rfc/rfc9069.html)) lets the router
report what each of *its* neighbours sent it, without any BGP session to the
collector. Both modes run side by side. BMP is off until you add a BMP router,
and it is part of the same `network.looking_glass` feature module.

The router connects to the collector and only the router talks, so this mode
cannot advertise anything.

### Add a router

*Network → Looking Glass → Sessions → Add BMP router* (or
`POST /api/v1/looking-glass/bmp-routers`):

| Field | Meaning |
|---|---|
| Source address | The address the router connects **from**. A connection from any other address is closed at once. One router per address on a collector, so two routers behind one NAT address cannot both report to it: each new connection replaces the other. |
| Tables to keep | `post_policy` and `loc_rib` by default. `pre_policy` adds everything received, rejected routes included, and about doubles the stored rows. |
| Path limit | Default 500,000, at most 2,000,000, counted over every neighbour and table of the router. A router that reports more is disconnected and refused for five minutes, or until you change its entry. Lowering the limit below what the router already holds closes its session at once. A full Internet table is about a million paths per neighbour per table, so raise it before you point an Internet edge router here. |

**BMP has no authentication and no encryption.** The source address allow
list is the only admission check, so keep the path between router and collector
on a management network, or inside IPsec.

The collector listens on **TCP/1790** (`BMP_PORT` on a standalone collector)
only while at least one BMP router is configured. Disabling the router or the
collector closes its sessions and withdraws its routes at once; turning the
feature module off closes the port too.

### Configure the router

FRRouting (start `bgpd` with `-M bmp`):

```
router bgp 65000
 bmp targets spatium
  bmp monitor ipv4 unicast pre-policy
  bmp monitor ipv4 unicast post-policy
  bmp monitor ipv4 unicast loc-rib
  bmp monitor ipv6 unicast post-policy
  bmp monitor ipv6 unicast loc-rib
  bmp connect 192.0.2.50 port 1790 min-retry 1000 max-retry 10000
 exit
```

Cisco IOS-XE:

```
router bgp 65000
 bmp server 1
  address 192.0.2.50 port-number 1790
  activate
 exit-bmp-server
 neighbor 198.51.100.1 bmp-activate all
```

Juniper Junos:

```
set routing-options bmp station spatium station-address 192.0.2.50
set routing-options bmp station spatium station-port 1790
set routing-options bmp station spatium connection-mode active
set routing-options bmp station spatium route-monitoring post-policy
set routing-options bmp station spatium route-monitoring loc-rib
```

Only the FRRouting form has been run against this collector. Check the others
against your platform's documentation; which tables a router can export
differs by vendor and release.

### What you see

- Each neighbour a router announces appears in **Sessions**, marked **BMP**.
  Its settings come from the router, so it cannot be edited. A down neighbour
  shows the reason the router gave.
- **Routes** shows every table except pre-policy unless you ask for it with the
  *Table* filter (`rib_view=pre_policy|post_policy|loc_rib|bgp|all` in the API).
- Pre-policy routes are what a neighbour *offered*, not what the router uses,
  so they are left out of reverse lookups, prefix reachability, counts and the
  `bgp_lg_*` alerts.
- Only IPv4 and IPv6 unicast are kept. Adj-RIB-Out, EVPN and VPN families are
  ignored.
- **FRRouting sends no Loc-RIB withdrawal when a neighbour goes down** (seen
  with 10.4.1; it does send one for an ordinary withdrawal). The `loc_rib` rows
  learned from that neighbour stay listed, and count as reachable, until the
  BMP session restarts (for example a restart of `bgpd`). The
  neighbour's own post-policy and pre-policy rows are withdrawn at once.

### Restarts and outages

| Event | What happens |
|---|---|
| A neighbour goes down | Its routes are withdrawn. |
| The BMP session drops | Neighbours show `unknown` and routes are kept for five minutes, then withdrawn. |
| The router reconnects | The new dump replaces the old table. Routes not sent again are withdrawn once the dump ends (End-of-RIB, or a minute without routes). |
| The control plane is away | The collector keeps the tables and sends the differences when it returns. The allow list comes from its cached configuration. |
| The collector stops | After its heartbeat is missed, its routers are treated as disconnected. |

Withdrawn BMP routes are deleted after seven days.

### Size

The collector holds every table in memory and writes changes to PostgreSQL in
batches, so plan for both: about one row per path per table kept. Keep
`pre_policy` off unless you need it, and raise the path limit only as far as
your routers need. A collector holds at most 2,000,000 paths across all
routers.

### Firewall (TCP/1790)

The **router** dials the collector. On the SpatiumDDI appliance the
`looking-glass` role opens TCP/1790 only to the configured router addresses,
and only while a BMP router is configured. On Docker or Kubernetes, allow it in
the host's own firewall.

## Relationship to two adjacent BGP surfaces (don't conflate)

- **[#527 BGP prefix-hijack monitoring](../OBSERVABILITY.md#91a-bgp-prefix-hijack-monitoring-527)**
  is the *public*-table companion: it polls RIPEstat / RIPE RIS Live for signals
  about SpatiumDDI-tracked prefixes as seen from the *global* Internet routing
  table. The Looking Glass is the *internal*-table view: it peers directly with
  the operator's own routers and shows what that specific router's Adj-RIB-In
  actually contains. They share no code — the hijack monitor never opens a BGP
  session; the Looking Glass never talks to RIPEstat.
- **The MetalLB VIP advertiser (BGP mode)** is a *separate* piece of work
  (issue #566 decision D1): lighting up `metallb.frrk8s.external=true` on
  `charts/spatiumddi-metallb/` so MetalLB can *advertise* the control-plane VIP
  (and optionally data-plane VIPs) to upstream routers via FRRouting (GPL v2).
  That is an **export** path (SpatiumDDI → router); the Looking Glass is an
  **import** path (router → SpatiumDDI) and requires none of the FRR/GPL-v2
  surface. The two features share only the UI concept of "a peer address + ASN"
  — zero code (the Sessions tab's Add-peer modal offers a one-directional,
  UI-only prefill button sourced from a configured MetalLB BGP peer, nothing
  more). Configured from Appliance → Network & Host (`MetalLBConfigCard`'s
  "BGP mode" disclosure) — see `backend/app/models/settings.py`'s
  `metallb_bgp_enabled` / `metallb_bgp_peers` / `metallb_bgp_advertisements`
  columns and `charts/spatiumddi-metallb/values.yaml`'s `bgp:` block and its top-level
  `frr-k8s:` block for the chart-level wiring. frr-k8s (v0.0.27) is that chart's
  own dependency rather than the 0.0.21 subchart inside MetalLB 0.15.3
  (#2245); it serves its metrics over native TLS, with no kube-rbac-proxy
  sidecar. Stays opt-in — both `frrk8s.external` and `bgp.enabled` default
  `false` until an operator configures a peer.

## Scope (Phase 1 + 2, this cut)

- Collector registration + peer session management (Sessions tab).
- RIB ingest with absence-reconcile (a route disappearing from a live snapshot is
  marked withdrawn, not deleted) and a zero-wire floor guard (an empty snapshot
  from a peer that was previously receiving routes is treated as a collector
  hiccup, not a genuine full withdrawal).
- Routes grid: searchable/filterable RIB browser with origin-ASN links, AS-path,
  community-catalog rendering, and RPKI status computed at ingest.

Also shipped, and not yet described in detail here: IPAM prefix-match linkage
(a chip on subnet and block rows, subnet / block panels and an IP lookup in the
address dialog; there is no space-level chip), the Query tab (`show route`,
`show route regexp`, `show route community`) with ping / traceroute from a
collector's vantage point, six `bgp_lg_*` alert rules (seeded disabled) and a
Dashboard health card.

Deferred: VPNv4/VPNv6 and multicast address-family support (the collector
accepts `ipv4-unicast` and `ipv6-unicast` only).
