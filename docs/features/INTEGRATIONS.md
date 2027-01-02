---
layout: default
title: Integrations
nav_order: 8
---

# Integrations

SpatiumDDI mirrors network state from external systems into IPAM (and optionally DNS) so operators don't have to double-enter inventory. Every integration is **read-only** — SpatiumDDI never writes back to the source system. This doc covers the shared pattern and the specific integrations available today.

---

## The shared shape

Every integration follows the same reconciler pattern:

1. **Per-integration enable toggle** on **Features & Integrations** (sidebar footer, Integrations tab). Turning the toggle on:
   - Lights up a sidebar nav item.
   - Starts a 30 s Celery beat sweep that iterates every registered target.
2. **Per-target rows** (one `KubernetesCluster` / `DockerHost` / future `*Target` per external system) bound to:
   - Exactly one **IPAM space** (required — mirrored CIDRs and addresses land here).
   - Optionally one **DNS server group** (for any DNS records the integration emits).
3. **Per-target `sync_interval_seconds`** gates the actual reconcile pass (minimum 30 s). A target configured for 5 minutes sees 10 beat ticks between passes.
4. **Sync Now** button per target fires the reconciler on demand, bypassing the interval gate.
5. **Provenance FK** on every mirrored row (`kubernetes_cluster_id`, `docker_host_id`, …) with `ON DELETE CASCADE` so removing a target sweeps every row it created.
6. **Status surfacing** — each target row carries `last_synced_at` + `last_sync_error`. Dashboard folds these into a green / amber / red dot on the Integrations panel.
7. **Legal host names** (#1459) — an address's hostname is copied from an upstream name (a UniFi client alias, a VM name, a Meraki client description). A name that is already a legal host name is kept as written. Anything else is folded before it reaches IPAM, so the record IPAM's DNS sync publishes is one the DNS servers accept: umlauts spelled out, accents and apostrophes dropped, other characters outside letters / digits / hyphens turned into `-`, lower-cased (`Sonos Büro` → `sonos-buero`). The upstream name is kept at the end of the address's description (`… — name: Sonos Büro`). Two devices with the same upstream name still get the same hostname.
8. **Stays inside its space** (#2577) — a reconciler reads, adopts, moves, dedupes and deletes `IPAddress` rows only inside its target's IP space (a Cloud endpoint's public space counts too). The same address in another space is a different host and is never touched, so pointing an integration at a second space that overlaps an operator's range is safe. Changing a target's IP space is supported: on the next sync, whatever the target owns outside its current space (addresses, subnets, blocks) is **released**, never moved. A pure mirror row the integration created and nobody touched is deleted, and the integration re-creates it in the new space; anything else (an adopted operator row, a row with an operator edit or audit entry, a subnet still holding other rows or a DHCP scope) is un-claimed in place: the integration's column is cleared and the row stays in its space with `user_modified_at` as it was. When the evidence is unclear the row is un-claimed, not deleted. The sync warnings say what was released. Every reconciler loads rows through `addresses_in_space` / `owned_addresses_in_space` / `owned_subnets_in_space` in `app/services/integration_ownership.py`, and `tests/test_integration_space_scoping.py` fails a reconciler address, subnet or block query that bypasses them. Builds before #2577 moved operator rows across spaces; see [Troubleshooting](../TROUBLESHOOTING.md#an-integration-took-ip-addresses-from-another-ip-space) to find and repair them.
9. **Smart parent-block detection** — when a mirrored CIDR is an RFC 1918 or CGNAT range (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`) and no live block of the target space holds it (the target's own blocks do not count), the reconciler auto-creates the canonical private supernet as an **unowned** top-level block. Unowned = no integration FK, so it survives removal of the integration and can be shared with manual allocations. A network that the sync leaves out gets none.

   **A private block takes in the top-level blocks inside its range** (#7324), as New Block does, since two blocks at the same level never overlap. The ones in the Trash as well, so that they can be restored. That happens right after the sync, or, when somebody is changing the space at that moment, after the next one. Each block that moved has an entry in the audit log. Nothing else about it changes: its subnets, addresses and settings stay as they were. A space that an earlier release left with a private block beside the blocks inside it is put right by the next sync in the same way. A block that somebody has made in the private block since, although another block has its range, goes under that one.

   - From then on those blocks are in the private block: **deleting it takes them, with their subnets, to the Trash as well.** They cannot go back to the top level while it is there. It is only a container, so leave it, and rename it if you like. No sync deletes it.
   - Resizing a block that is in it asks for `write` on the private block too, as for any block inside another.
   - No block moves where it would get new settings. So a private block that somebody has given settings of its own (DNS, DHCP, DDNS, VRF, ASN, do not probe, tags or custom fields) takes nothing in by itself. Set the parent block by hand if that is what you want.
10. **A vanished network keeps the operator's content** (#3532) — when an upstream network leaves the desired set, its mirrored subnet goes through one shared keep test (`subnet_operator_state` in `app/services/integration_ownership.py`, the same one a target delete uses). A subnet carrying anything of the operator's (a DHCP scope, live or in Trash; an address that is not a pure mirror row; tags or custom fields; a domain link; an OT zone, E911 binding or address set; an operator edit) is **un-claimed**, not deleted, and the sync warnings name it. A purely mirrored subnet is deleted as before. Either way the subnet gets a system audit row saying its source network is gone. Because the DHCP scope cascade goes with the subnet, deleting such a subnet used to destroy the scope, its pools and its reservations outright.
11. **What a person writes holds** (#6870) — a change of a mirrored address's host name, description, status, MAC or DUID made by a person stamps `user_modified_at`, however it is made: Edit address, Bulk edit, an address import or a NetBox / phpIPAM import with Overwrite, Populate from DNS, Mark as Orphan and its Restore, a DHCP reservation on the address. A sync then leaves those values alone, and releases the row instead of deleting it when its source goes. Tags and custom fields alone lock nothing. Releasing a reservation that took over a mirrored address hands it back to the mirror. If the source went while the address was reserved, the release also removes the description the mirror had written, unless a person has changed it. A reservation made before an upgrade to this behaviour holds its address from the next time the reservation, or its address row, is saved. A mirrored address that was locked and marked orphan (or reads `static_dhcp` from a firewall) before it was reserved reads `allocated` after the release, not free.
12. **Claiming an address that already has a row** (#6908) — a mirror that adopts an existing row (every integration but the firewall-family mirrors, which leave such a row alone) decides in `app/services/integration_claim.py` whether to lock it (`user_modified_at`, which keeps the sync from writing its host name, status, description and MAC):
    - A row that does not read `available` is locked.
    - An `available` row with no host name, description, MAC, DUID, DHCP reservation or lease — what a deleted reservation leaves — is **not** locked. The sync writes the host onto it, and it goes when the host does. Tags and custom fields alone do not lock either.
    - An `available` row that a person wrote is locked and keeps what was written, but takes the source's status, so it is not offered as free while a host is on it. The sync warnings and the audit log say so. It reads `available` again when the host leaves, unless a person has set its status since.
    - A row an earlier release claimed and left reading `available` is put right at the next sync, unless the audit log shows that a person set it to `available` while it was mirrored. An edit that does so records it in its audit entry (`set_available_while_mirrored`). The name and MAC that an earlier release left on the address of a deleted reservation make way for the host, unless somebody has written the address since.
    - A `static_dhcp` row whose reservation came before the host is held for the reservation. When the reservation is released, the row goes to the mirror; a description a person had put on it stays, under the source's status, and the row reads `available` with it once the host has left.

    A row that another integration owns is not claimed: the first mirror at an address keeps it. One makes way (#7008). The Cloud mirror knows a [secondary address of an AWS network card](#cloud-aws--azure--gcp) and not who has it, so where nobody has named or edited its row, the Kubernetes mirror takes it over when the cluster reports who has the address.

    When a host leaves, a row that was never locked is deleted. One exception: a row that already carried tags, custom fields, a role, an owner, a manager, a decommission date, an icon, or an OT, BACnet, DICOM, multicast or E911 record when it was claimed is kept instead, freed and left to no integration (an E911 binding is switched off). Deleting the integration keeps such a row too, and so does moving it to another IP space, both as it stands.
13. **A network that changes size stays one subnet** (#6830) — a mirror knows a network by its CIDR, so before it retires or creates anything it asks `follow_resized_networks` (same module). A network made **larger** is resized in place, exactly as **Tools → Resize** does, when its subnet holds something of the operator's: same subnet, same addresses, notes, tags and DHCP scope. The sync says so once, since name, VLAN and gateway then follow the source too (this also happens when the source dropped one network and added a larger one over its range: to a mirror the range is the network). A network made **smaller**, split or joined, or a resize that Tools would refuse, is **not** acted on: the old subnet is kept, the new one is not created, and the sync warns what differs and what to do, also when a subnet of yours is in the way beside the kept one. Addresses that fit no subnet are not mirrored until then. A new network that overlaps **only** subnets the integration does not own (made by hand, another integration's, or one released by an earlier version) is **created all the same**, and the sync warns once, naming both: an address may be offered twice until one of them is deleted or resized. These warnings are reconciler warnings on the Integrations dashboard. Nothing is resized on a pull that could not read all of the source, or to a Proxmox VNet range that is only guessed from guest addresses. Ranges the source itself nests inside each other are unaffected, and a subnet holding nothing of the operator's is replaced as before.
14. **A network whose subnet is in the Trash waits** (#6963): a Restore is refused while a live subnet has the same CIDR or overlaps it, so a sync makes no new subnet for a network whose subnet is in the Trash, whoever had made that one. It leaves the network out, its addresses included, and says so in the target's `last_sync_error` (for an OPNsense router in `last_sync_warning`). Restore the subnet under **Administration → Trash** and the next sync goes on in it. Delete it there for good and the next sync makes a new one, as it does when the Trash is emptied (30 days by default). Where the Trash is set to never be emptied, the network stays out until somebody acts. A network that overlaps such a subnet, or one in the Trash that the integration itself had made, waits too, for example when its size changed at the source meanwhile. It does not wait when a warning of rule 13 had asked for the delete, or when it is the new size of a live subnet of the integration. A subnet that cannot be restored, because a live one is in its place, keeps nothing out.

    **A new network waits for its block in the same way.** That is the case when the block it would go into is in the Trash with a subnet in it that can still be restored: the private block that an integration makes, the block of a VPC, or one made by hand. A new block in that range would stop the Restore of the block and of every subnet that went with it. The message names the block: restore it and the next sync makes the network there, or delete it there for good and the next sync makes a new one. A block with nothing in it to restore keeps nothing out, and a network with a live block around it does not wait. That holds for a private block too (rule 9): while the old one is in the Trash with a subnet to restore, no new one is made, and a network in a block made by hand needs none. Restore of the old one is refused while a block made by hand stands in its range at the top level, and the answer names that block. Delete the old one there for good then: the next sync makes a new one, with that block in it. A private block that comes later does not stop the Restore of a block in the Trash either, as it takes that one in too. As for any block, Restore refuses one at the top level while another block stands around it, such as a private block that has settings of its own. The answer names the block to move, resize or delete first, and the networks wait until then.

---

## Kubernetes

**Phase status**: 1a + 1b shipped. Phase 2 (external-dns webhook) deferred.

Per-cluster config (`KubernetesCluster` rows):

| Field | Notes |
|---|---|
| `api_server_url` | e.g. `https://1.2.3.4:6443` |
| `ca_bundle_pem` | Optional — system CA store used when empty (cloud-managed clusters) |
| `token` | Bearer token, Fernet-encrypted at rest |
| `pod_cidr` + `service_cidr` | Auto-detected from cluster state if omitted; operator-entered otherwise |
| `ipam_space_id` | Required |
| `dns_group_id` | Optional — zone matching for Ingress → DNS is disabled when null. Setting it to none, or to another group, takes the cluster's records out of the old group's zones at once, except those the new group has a zone for, which the next sync moves there. A zone taken to another group with Move zone keeps the cluster's records (#7611) |
| `mirror_pods` | Default off — pod IPs churn, CIDR-as-IPBlock is the value |

### Mirror semantics

- **Pod CIDR + Service CIDR** → one `IPBlock` each under the bound space.
- **Nodes** → `IPAddress` with `status="kubernetes-node"`, hostname = node name, IP = `InternalIP`.
- **Services** of type `LoadBalancer` with a populated VIP → `IPAddress` with `status="kubernetes-lb"`, hostname = `<svc>.<ns>`.
- **Service ClusterIPs** → `IPAddress` with `status="kubernetes-service"`, hostname = `<svc>.<ns>.svc.cluster.local`.
- **Ingresses** with `status.loadBalancer.ingress[0].ip` → A record per `rules[].host` in the longest-suffix-matching zone in the bound DNS group. `ingress[0].hostname` (cloud LBs) → CNAME. `auto_generated=True` + fixed 300 s TTL.
- **Pods** (opt-in) → `IPAddress` per pod with `status="kubernetes-pod"`, hostname = `<pod>.<ns>`. On EKS a pod has a secondary address of its node, for which the Cloud mirror has a row without a hostname. When the AWS account is mirrored into the same space, that row becomes the pod's. After the pod has ended, the next sync of the account makes a row of its own there again; until then the address reads as free.

**Delete semantics**: removed cluster objects immediately drop their mirror rows (not orphaned). Deleting the cluster itself removes purely mirrored rows; anything an operator added inside a mirrored block or subnet (addresses, DHCP scopes, reservations, edited rows) is kept and detached from the cluster (#2287).

### Setup

Admin page at `/kubernetes` ships a complete setup guide (expand the **Setup Guide** dropdown when creating or editing a cluster) with copy-paste YAML for:

- Namespace
- ServiceAccount
- ClusterRole (read-only — `nodes`, `services`, `namespaces`, `pods` in the core group; `ingresses`, `servicecidrs` in `networking.k8s.io`)
- ClusterRoleBinding
- Secret (token-typed ServiceAccount token)

Plus the exact `kubectl` commands to extract the bearer token + CA bundle. **Test Connection** probes `/version` + `/api/v1/nodes` and distinguishes 401 / 403 / TLS / network errors with human-readable messages.

---

## Docker

**Phase status**: 1a + 1b shipped. Phase 2 (rich per-host management surface — container actions, logs, shell, compose up/down) placeholder.

Per-host config (`DockerHost` rows):

| Field | Notes |
|---|---|
| `connection_type` | `unix` or `tcp` (SSH deferred) |
| `endpoint` | `/var/run/docker.sock` (unix) or `tcp://host:2376` (tcp+TLS) |
| `ca_bundle_pem` + `client_cert_pem` + `client_key_pem` | TCP+TLS only. Client key Fernet-encrypted at rest |
| `ipam_space_id` | Required |
| `dns_group_id` | Optional |
| `mirror_containers` | Default off |
| `include_default_networks` | Default false — skip `bridge` / `host` / `none` / `docker_gwbridge` / `ingress`, and the container addresses on them |
| `include_stopped_containers` | Default false. A stopped container is mirrored only at an address fixed by hand (`IPAMConfig`); the engine names no other |

Swarm overlay networks are **always skipped** regardless of the toggle — they're cluster-wide and mirroring them from every node would duplicate rows. Container addresses on them are skipped too.

### Mirror semantics

- **Networks** with a CIDR → `Subnet` (nested under the enclosing block, or the auto-created RFC 1918 / CGNAT supernet if none exists, rule 9 above).
- **Network gateway** → one `reserved`-status `IPAddress` per subnet, so the subnet looks like a normal LAN.
- **Containers** (opt-in) → `IPAddress` per `(container × mirrored network × address)`, IPv4 and IPv6, with `status="docker-container"`. Hostname comes from either:
  - `com.docker.compose.project` + `com.docker.compose.service` labels → `<project>.<service>`, or
  - Container name (when Compose labels are absent).

### Unix socket permissions

When using `connection_type=unix`, the api + worker containers need read access to the host's `/var/run/docker.sock`. Both `docker-compose.yml` and `docker-compose.dev.yml` ship commented-out `volumes` + `group_add` blocks on the api and worker services — uncomment them and set `DOCKER_GID` in your `.env` to match the host socket's group (`stat -c '%g' /var/run/docker.sock`).

---

## Proxmox VE

**Phase status**: 1a + 1b shipped. Phase 2 (per-VM management actions — start / stop / console / snapshot / migrate) deferred.

Per-endpoint config (`ProxmoxNode` rows):

| Field | Notes |
|---|---|
| `host` | Hostname or IP of **any** node in the cluster. PVE's REST API is homogeneous across members, so a single row covers a cluster. |
| `port` | Default `8006`. |
| `verify_tls` | Default `true`. Disable for self-signed labs, or paste the PVE CA bundle in the field below. |
| `ca_bundle_pem` | Optional. Trusted in addition to the system store when `verify_tls=true`. |
| `token_id` | Format `user@realm!tokenid` (e.g. `spatiumddi@pve!spatiumddi`). |
| `token_secret` | UUID printed by `pveum user token add`. Fernet-encrypted at rest. |
| `ipam_space_id` | Required. |
| `dns_group_id` | Optional. |
| `mirror_vms` | Default `true`. Turn off to mirror bridges only. |
| `mirror_lxc` | Default `true`. |
| `include_stopped` | Default `false`: the addresses of a stopped machine leave IPAM, and come back with it. See [A machine that was away](#a-machine-that-was-away). |
| `infer_vnet_subnets` | Default `false`. When on, infer SDN VNet CIDRs from guest NICs for VNets that have no declared subnet — exact from `static_cidr`, speculative /24 from runtime IPs. |

### Mirror semantics

- **SDN VNets** (`/cluster/sdn/vnets/{vnet}/subnets`) → `Subnet` named `vnet:<vnet>`, gateway from the VNet subnet declaration. Operator-declared intent, authoritative over bridges that happen to carry the same CIDR. PVE without SDN installed returns 501 or 404 — the reconciler treats that as "no SDN" and keeps going; no error on the endpoint row. Any other failure of an SDN question (403, 500, timeout), or a VNet that is hidden from the token, leaves it unknown: the subnets mirrored from it and their gateway rows are kept (see [What could not be read](#what-could-not-be-read-is-kept)).
- **VNet subnet inference** (opt-in via `infer_vnet_subnets`) — for VNets that exist but have no declared subnet, derive the CIDR from guests attached to the VNet. Priority: (1) exact `static_cidr` from `ipconfigN` / LXC `ip=`, gateway from `gw=`; (2) /24 guess around guest-agent runtime IPs, no gateway. The /24 path is speculative and logs a `proxmox_vnet_cidr_guessed` warning — declare subnets properly with `pvesh create /cluster/sdn/vnets/<vnet>/subnets --subnet <cidr> --gateway <ip> --type subnet` to replace guesses with exact values.
- **Bridges + VLAN interfaces with a CIDR** → `Subnet` under the enclosing operator block (or the auto-created RFC 1918 / CGNAT supernet if none exists, rule 9 above). Bridges without a CIDR (common L2-only VM bridges, *and* every VLAN the PVE host doesn't terminate) are skipped to avoid empty-subnet noise — use SDN for those, or add the subnet in IPAM manually.
- **Bridge gateway IP** → one `reserved` `IPAddress` per subnet.
- **VM NICs** → `IPAddress` with `status="proxmox-vm"`, MAC from `netN` config. Runtime IP from the QEMU guest-agent (`/nodes/{n}/qemu/{vmid}/agent/network-get-interfaces`) when the agent is enabled + running; falls back to `ipconfigN`; NIC dropped when nothing resolves. Every address the agent reports for the card is mirrored, those of VLAN interfaces and labelled addresses on it included, each with the machine's name and the card's MAC. Link-local + loopback filtered.
- **LXC NICs** → `IPAddress` with `status="proxmox-lxc"`, hostname = container hostname, MAC from `netN`. Runtime IP from `/nodes/{n}/lxc/{vmid}/interfaces`; falls back to the inline `ip=` on `netN`. As for VMs, every address of the card is mirrored.

### What could not be read is kept

A sync that could not read part of the cluster still succeeds and syncs the rest. What it could not read is unknown, not gone:

- **A running guest whose agent (VM) or `/interfaces` question (container) does not answer** keeps the addresses it reported last, with their DNS records, for as long as its network card stays in its configuration. A stopped or deleted guest, one whose **QEMU Guest Agent** option is turned off, or an agent that answers with other addresses, loses them as usual. An agent that is uninstalled while the option stays on never answers, so turn the option off to let the addresses go. An address that another guest reports is that guest's. A static `ipconfigN` address follows the configuration.
- **A node that is not online** keeps its own addresses and the networks of its own bridges, whatever **Include stopped** says. Its guests' addresses follow **Include stopped**. The other nodes are synced in full. A node that is removed from the cluster is no longer listed, so its rows go.
- **An SDN question that fails** (anything but 404 or 501) keeps the VNet subnets and their gateway rows. Proxmox does not refuse a token without `SDN.Audit` the VNet list, it leaves out the VNets the token may not see. So when a VNet mirrored before is not listed, the sync asks for the token's own permissions on it (`/access/permissions`), and removes it only if the token may still see it. If the token loses `SDN.Audit` for good, the rows stay until the role is restored or you delete them.

The sync's `proxmox.reconcile` audit entry lists what was not read under `warnings`.

### A machine that was away

With **Include stopped** off, the addresses of a stopped machine leave IPAM at the next sync, and so do those of the machines on a node that is offline. With it on, a stopped machine still loses the addresses that only its guest agent knows. The DNS records IPAM had published for such an address are withdrawn with it.

When the machine is back at the same address, with the same name and MAC, the sync publishes the records again that it had withdrawn (#7045), and only those: a name that nobody had published stays out of DNS. It does not publish them again when

- a record of that name was made in the meantime, or the address publishes into another zone by then,
- IPAM has another name for the address than the one that was withdrawn, for example because the machine was renamed in Proxmox and DNS still had its old name,
- another machine had the address in between, or
- the machine was away for more than 30 days.

The address then reads "out of sync", and **Sync DNS** publishes its name. An alias that somebody gave the address goes with it for good.

The audit log has both steps. `names_withdrawn` in the sync's `proxmox.reconcile` entry lists the names it took out of DNS. A `dns-sync` entry of the endpoint lists the names that were published again, and those that were refused when the machine was back, each with the reason. A name that is only forgotten is not listed: another machine or another name has the address by then, or 30 days are over.

### Setup — minimum-privilege token

The admin page ships a copy-paste guide. TL;DR on any PVE node:

```sh
pveum useradd spatiumddi@pve --comment "SpatiumDDI read-only"
pveum aclmod / -user spatiumddi@pve -role PVEAuditor
pveum user token add spatiumddi@pve spatiumddi --privsep=0
```

The last command prints the `full-tokenid` (`spatiumddi@pve!spatiumddi`) + `value` (UUID). Paste those into the admin form's **Token ID** and **Token Secret** fields; hit **Test Connection** to verify.

`PVEAuditor` grants read-only ACLs across datacentre + SDN resources — enough for the endpoints this integration calls (`/version`, `/cluster/status`, `/cluster/sdn/vnets*`, `/nodes/*/{qemu,lxc,network}`) plus the per-guest agent / interfaces calls.

### Discovery modal

The reconciler writes a `last_discovery` JSONB snapshot on every successful sync containing category counters and a per-guest diagnostic list. The admin page exposes a magnifier-icon button on each endpoint row that opens the **Discovery** modal:

- **Counter pills** at the top: VM totals vs. agent reporting / not responding / off, LXC reporting / no IP, SDN VNets resolved vs. unresolved, subnets mirrored, addresses skipped because no subnet encloses the IP.
- **Filter tabs** — `Issues (N)` (default), `All (N)`, and one tab per issue code (`Agent not responding`, `Agent off`, `No IP`, `No NIC`, `Static only`).
- **Search box** — name / vmid / node / bridge substring match.
- **Per-row table** with agent-state pills, mirrored IP count split (`Na/Ms` = `N` from agent, `M` from static), and an inline operator-facing **hint** like "install qemu-guest-agent inside the VM: `apt install qemu-guest-agent && systemctl enable --now qemu-guest-agent`" or "Enable the QEMU agent on this VM in Options → QEMU Guest Agent".

The button is disabled until the endpoint has been synced at least once (nothing to show). Snapshot freshness matches `last_synced_at`; click **Sync Now** on the row to refresh.

---

## Tailscale

**Phase status**: 1 shipped (read-only device mirror). Phase 2 (synthetic `<tailnet>.ts.net` DNS surface backed by the same poll, optionally rendering a BIND9 forwarder zone for `100.100.100.100`) is on the roadmap.

Per-tenant config (`TailscaleTenant` rows):

| Field | Notes |
|---|---|
| `tailnet` | Tailnet slug from <https://login.tailscale.com/admin/settings/general>, or `-` for the API key's default tailnet (works for solo accounts and any PAT issued without an explicit tailnet override). |
| `api_key` | Personal-access token (`tskey-api-…`). Generate at <https://login.tailscale.com/admin/settings/keys>. Fernet-encrypted at rest; tokens carry the issuing user's permissions but SpatiumDDI only ever reads. |
| `api_key_expires_at` | When the API access token expires; null means unknown. Read from Tailscale (see [Token expiry](#token-expiry)) or, failing that, typed into the form. |
| `ipam_space_id` | Required. The CGNAT IPv4 + IPv6 ULA blocks land here. |
| `dns_group_id` | Optional. Held for Phase 2 — unused today. |
| `cgnat_cidr` | Default `100.64.0.0/10` (Tailscale's standard CGNAT slice). Override only if your tailnet was provisioned with a custom slice. |
| `ipv6_cidr` | Default `fd7a:115c:a1e0::/48` (Tailscale's standard ULA prefix). |
| `skip_expired` | Default `true`. Skip devices whose Tailscale node-key has expired. The `0001-01-01T00:00:00Z` "never expires" sentinel is correctly treated as not-expired. |
| `sync_interval_seconds` | Default `60`. Floor `30`. Tailscale's documented rate limit is 100 req/min — 60 s default leaves plenty of headroom. |

### Mirror semantics

- **CGNAT IPv4 block + IPv6 ULA block** are auto-created under the bound space on first sync (one tenant-owned `IPBlock` each), with a single `Subnet` per block covering the whole slice. The tailnet is a flat overlay — no subdivision.
- **Devices** (`GET /api/v2/tailnet/{tn}/devices?fields=all`) → one `IPAddress` per `(device, address)` tuple under the matching subnet, with:
  - `status="tailscale-node"`, `hostname` = device FQDN (`<host>.<tailnet>.ts.net`).
  - `description` = `<os> <client_version> — <user>`.
  - `custom_fields` carry: `tailscale_id`, `tailscale_node_id`, `os`, `client_version`, `user`, `tags`, `authorized`, `last_seen`, `expires`, `key_expiry_disabled`, `update_available`, `advertised_routes`, `enabled_routes`. Empty / falsy fields are dropped to keep the JSON column compact.
- **MAC** is always null — Tailscale is an L3 overlay, no L2 addresses.
- **Tailnet domain** (`tailnet_domain` on the row) is auto-derived from the first device FQDN — no separate config field.

### Lock semantics

Same shape as Proxmox / Docker / Kubernetes:

- **Claim-on-existing**: pre-existing operator rows in the CGNAT block at desired Tailscale addresses get adopted (FK stamped), and locked (`user_modified_at`) as [rule 12](#the-shared-shape) says.
- **Skip-on-locked**: rows the operator has edited (`user_modified_at IS NOT NULL`) preserve their soft fields on every subsequent reconcile. The reconciler still updates `subnet_id` and the `custom_fields` JSON (since tailnet metadata like `last_seen` is most useful when fresh).
- **Un-claim-on-disappear**: locked rows whose upstream device is gone keep the operator's edits — the FK is released so the row appears as "manually managed", rather than being silently deleted.
- **Cross-integration safety**: rows already owned by Proxmox / Docker / Kubernetes are skipped with a warning rather than claimed.

### Setup

The admin page ships a copy-paste guide:

1. Open <https://login.tailscale.com/admin/settings/keys>, click **Generate API key…**.
2. Pick an expiry between 1 and 90 days. 90 is Tailscale's maximum; there are no non-expiring API access tokens.
3. Copy the printed value (`tskey-api-…`).
4. Open <https://login.tailscale.com/admin/settings/general> for the **Organization** slug — paste it into **Tailnet**, or leave the default `-` for solo / single-tailnet accounts.
5. Hit **Test Connection** to verify before save.

### Token expiry

Tailscale caps an API access token at 90 days, and an expired token turns every sync into an HTTP 401 ([#2138](https://github.com/spatiumnorth/spatiumddi/issues/2138)). SpatiumDDI records when the token expires and warns before it does.

- **Read from Tailscale.** An access token is `tskey-api-<keyId>-<secret>`, and Tailscale's keys endpoint `GET /api/v2/tailnet/{tailnet}/keys/{keyId}` returns that key's `expires`, using the same token. SpatiumDDI reads it on **Test Connection**, when a tenant is created or its key replaced, and once a day (`refresh_tailscale_token_expiry`, 04:40). The call goes to `api.tailscale.com` like the device poll and sends nothing but the token.
- **Operator fallback.** If the token isn't a `tskey-api-` token, or the keys endpoint refuses (for instance a token whose user can't read keys), the form's **Token expires on** date is used instead. It defaults to 90 days from today. A date read from Tailscale always replaces it, and a failed read never clears a stored one.
- **Alert.** The `secret_expiring` rule covers each enabled tenant as subject `tailscale_tenant:<id>`, with the rule's threshold and severity escalation, and fires **critical** when the last sync got HTTP 401, whatever date is recorded. The upgrade adds an enabled `secret_expiring` rule ("Credential expiring or rejected", 30 days) unless one already exists. It is added once, by the migration, so a deleted rule stays deleted.
- **Chip.** The Tailscale page, the IPAM-tab integrations panel and the Integrations dashboard tab show *Token expires in N days* (amber, red within 7), *Token expired* or *Token rejected*. On the Tailscale page it opens the tenant form, where entering a new key replaces the token and clears the 401.
- **MCP.** `list_tailscale_targets` returns `api_key_expires_at`, `api_key_expiry_source`, `credential_state` and `credential_days_left`.

Tailscale's OAuth clients, whose secrets don't expire, would avoid the rotation altogether; supporting them as an alternative auth mode is a possible follow-up.

### Phase 2 — synthetic tailnet DNS surface

Shipped as Option 2 from the original plan (synthetic `DNSZone` materialised by the reconciler, not a `TailscaleDNSReadOnlyDriver`). Activates automatically when the tenant has `dns_group_id` bound; skipped silently otherwise.

**What it does.** Every reconcile pass:

1. Derives the tailnet domain from the first device FQDN (already cached on `TailscaleTenant.tailnet_domain`).
2. Upserts a `DNSZone` named `<tailnet>.ts.net.` in the bound DNS group, FK-stamped with `tailscale_tenant_id` + `is_auto_generated=True`.
3. Diffs the desired record set (one A or AAAA per device address) against the existing synthesised records — keyed on `(label, record_type, value)`. Adds new, deletes orphaned. No-ops when the device list is unchanged.
4. Stamps each record with `auto_generated=True` + `tailscale_tenant_id`. TTL = 300 s.

**Read-only enforcement.** API write paths (`PUT /zones/{id}`, `DELETE /zones/{id}`, record CRUD) return **422** with an explanatory message when `tailscale_tenant_id IS NOT NULL` on the target row. UI shows a cyan **Tailscale (read-only)** badge near the zone title and disables the Edit / Delete / Add Record buttons. The per-record lock badge differentiates `Tailscale` vs `IPAM` based on which integration owns the row.

**Releasing the zone** ([#7395](https://github.com/spatiumnorth/spatiumddi/issues/7395)). Unbinding the DNS group on the tenant, or choosing another one, releases the zone when the tenant is saved: the zone and its records stay, with their names, and lose their owner, so they can be edited and deleted like any other. Nothing syncs them any more; delete the zone if the names are not wanted. A change of the tailnet's domain releases the old zone the same way at the next sync, once no machine is under it. A zone an earlier version left locked is released by the next sync, or by saving the tenant. Binding the same group again does **not** take a released zone back: it counts as an operator's zone, so delete it first to have it synthesised again. Deleting the tenant removes the zone it still feeds. While no device has a name, the sync takes the old names out of the zone.

**Conflict with operator zones.** If an operator has manually created `<tailnet>.ts.net` in the same group, the reconciler refuses to claim it (which would silently overwrite operator records every sync). The conflict is recorded as a `summary.warnings` entry visible in the audit log; the operator-managed zone is left untouched, and the IPAM mirror still runs to completion. To unblock Phase 2, the operator deletes their manual zone (or rebinds the tenant to a different DNS group).

**Filtering.** Devices skipped by the IPAM mirror (expired keys, no FQDN, foreign-tailnet FQDN) are also skipped here, so the DNS view stays consistent with the IPAM view.

**Bonus.** Records land in real `DNSRecord` rows — the existing BIND9 render path picks them up automatically. Non-Tailscale LAN clients can resolve `<host>.<tailnet>.ts.net` through SpatiumDDI's BIND9 with no forwarder plumbing.

### What's not done

- **Per-tenant zone-name override.** Auto-derived from the device FQDN today. Adding a `synthetic_zone_name` column would cover operators with custom split-DNS arrangements (e.g. publishing under `tailnet.internal`).
- **Subnet-router routes (`enabled_routes`) as first-class IPBlock rows** — currently surface only in `custom_fields`. Promoting them is straightforward but waits for an operator request.
- **Per-device management surface** (rename / expire / authorize / delete via the admin API write side) — outside scope of the read-only mirror; Phase 3 territory if it ever lands.

---

## NetBird (#603)

**Phase status**: 1 shipped (read-only peer mirror) + 2 shipped (synthetic mesh-domain DNS surface). Gated behind the `integrations.netbird` feature module (**default off** — Features & Integrations).

NetBird is the Tailscale-shaped sibling — a managed WireGuard mesh overlay with a real REST management API, but self-hostable. One `NetbirdInstance` row per NetBird deployment (a management server + a personal-access token). Unlike Tailscale's fixed `api.tailscale.com` host, the management URL is operator-supplied, and NetBird peers carry a **single IPv4 overlay address** (no IPv6 ULA), so there is one overlay CIDR — not the CGNAT + ULA pair Tailscale mirrors.

Per-instance config (`NetbirdInstance` rows):

| Field | Notes |
|---|---|
| `api_url` | Management-server base URL. Cloud is `https://api.netbird.io`; a self-hosted install is the dashboard / management host (the API is served under `/api` on the same host — a trailing `/api` is stripped so either form works). Operator-supplied, so the **Test Connection** probe runs it through the advisory SSRF guard (`app.core.ssrf`) at the API boundary, as every operator-URL integration does. |
| `verify_tls` | Default `true`. Turn off for a self-hosted install behind a private-CA / self-signed cert. |
| `api_key` | Personal-access token (`nbp_…`), minted under **Settings → Users** in the NetBird dashboard. Fernet-encrypted at rest and **never returned** by the API — responses only carry an `api_key_present` boolean. Auth header is `Authorization: Token <key>` (NetBird's scheme — `Token`, not `Bearer`). SpatiumDDI only ever reads. |
| `ipam_space_id` | Required. The overlay block + subnet land here. |
| `dns_group_id` | Optional. Binding a group activates the Phase 2 synthetic zone; leave unset to run the IPAM mirror only. |
| `network_cidr` | Default `100.64.0.0/10` (NetBird allocates peer addresses from CGNAT space). Override if your management server is configured with a custom slice. Mirrored as **one flat subnet** — the mesh is a routed overlay, not a subdivided LAN. |
| `skip_expired` | Default `true`. Skips a peer only when the instance opts in **and** the peer actually has login-expiration enabled **and** it has expired — long-lived setup-key / service peers commonly disable expiration entirely. |
| `sync_interval_seconds` | Default `60`, floor `30`. Swept by `sweep_netbird_instances` on the shared 30 s beat tick, with per-instance interval gating. |

### Mirror semantics

- **Overlay block + subnet** are auto-created under the bound space on first sync (one instance-owned `IPBlock` + one `Subnet` covering the whole `network_cidr`). Routed-overlay semantics — no broadcast, every host address usable.
- **Peers** (`GET /api/peers` — one round-trip, no pagination) → one `IPAddress` per peer overlay `ip`, with:
  - `status="netbird-peer"`, `hostname` = the peer's FQDN from `dns_label` (falling back to the short `hostname` / `name` while a peer is still onboarding).
  - `description` = `<os> <version>`.
  - `custom_fields` carry: `netbird_id`, `os`, `version`, `hostname`, `dns_label`, `groups`, `connected`, `last_seen`, `login_expired`, `ssh_enabled`, `approval_required`, `user_id`. Empty / falsy fields are dropped to keep the JSON column compact.
- **MAC** is always null — NetBird is an L3 overlay, no L2 addresses.
- **Mesh DNS domain** (`dns_domain` on the row) is auto-derived from the first peer's `dns_label` FQDN (e.g. `server-1.netbird.cloud` → `netbird.cloud`) — no separate config field.

### Lock semantics

Same ownership shape as Proxmox / Tailscale / UniFi:

- **Claim-on-existing**: pre-existing operator rows at desired peer addresses are adopted (FK stamped), and locked (`user_modified_at`) as [rule 12](#the-shared-shape) says.
- **Skip-on-locked**: locked rows keep their soft fields on every subsequent pass. The reconciler still corrects the factual `subnet_id`.
- **Un-claim-on-disappear**: a locked row whose upstream peer is gone keeps the operator's edits — the FK is **released**, not the row deleted, so it appears as "manually managed". Unlocked rows are deleted.
- **Cross-integration safety**: rows already owned by any sibling integration are skipped with a warning rather than claimed.

**⚠️ NetBird and Tailscale share the same default CGNAT range** (`100.64.0.0/10`), so a peer and a tailnet device can legitimately land on the same address. Each reconciler therefore refuses to claim rows owned by the other (the guard was added symmetrically to the Tailscale reconciler in the same change). If you run both mirrors, bind them to **different IPAM spaces** — or expect one to win the address and the other to log an `owned by another integration; not claiming` warning.

### Setup

1. In the NetBird dashboard open **Settings → Users**, pick an account admin (or a service user with read access), and create a **personal-access token**. Copy the printed value (`nbp_…`).
2. Paste the management URL into **API URL** — `https://api.netbird.io` for NetBird Cloud, or your self-hosted management host.
3. Bind an **IPAM space** (required) and, optionally, a **DNS server group** to light up Phase 2.
4. Hit **Test Connection** (`POST /netbird/instances/test`) — it verifies reachability + auth and reports the derived mesh domain + peer count before save.

A `401` means the token is invalid or revoked; a `403` means the token's user can't list peers; a `404` usually means the management URL isn't the API base.

### Phase 2 — synthetic mesh DNS surface

Same shape as Tailscale's Phase 2: a synthetic `DNSZone` materialised by the reconciler (not a driver). Activates automatically when the instance has `dns_group_id` bound; **skipped silently otherwise**.

**What it does.** Every reconcile pass:

1. Derives the mesh domain from the first peer's `dns_label` FQDN (cached on `NetbirdInstance.dns_domain`).
2. Upserts a `DNSZone` named `<domain>.` in the bound DNS group, FK-stamped with `netbird_instance_id` + `is_auto_generated=True`.
3. Diffs the desired record set — one **A** record per peer (NetBird peers are IPv4-only, so no AAAA) — against the existing synthesised records, keyed on `(label, record_type, value)`. Adds new, deletes orphaned.
4. Stamps each record with `auto_generated=True` + `netbird_instance_id`. TTL = 300 s.

**Read-only enforcement.** DNS API write paths return **422** when `netbird_instance_id IS NOT NULL` on the target zone or record, with a message pointing the operator at unbinding the DNS group to release the zone.

**Releasing the zone** ([#7395](https://github.com/spatiumnorth/spatiumddi/issues/7395)). Unbinding the DNS group on the instance, or choosing another one, releases the zone when the instance is saved: the zone and its records stay, with their names, and lose their owner, so they can be edited and deleted like any other. Nothing syncs them any more; delete the zone if the names are not wanted. A change of the mesh's domain releases the old zone the same way at the next sync, once no machine is under it. A zone an earlier version left locked is released by the next sync, or by saving the instance. Binding the same group again does **not** take a released zone back: it counts as an operator's zone, so delete it first to have it synthesised again. Deleting the instance removes the zone it still feeds. While no peer has a name, the sync takes the old names out of the zone.

**Conflict with operator zones.** A pre-existing **operator-managed** zone of the same name in the bound group is **not** claimed — claiming it would silently overwrite operator records every sync. The collision is reported as a `summary.warnings` entry (visible in the `netbird.reconcile` audit row), the operator's zone is left untouched, and the IPAM mirror still runs to completion. Delete / rename the manual zone (or rebind the instance to a different group) to unblock Phase 2.

**Filtering.** Peers skipped by the IPAM mirror (expired logins, no FQDN, an FQDN outside the derived domain) are skipped here too, so the DNS view stays consistent with the IPAM view.

### Operator Copilot

`list_netbird_targets` (module-gated on `integrations.netbird`) lists configured instances — name, description, enabled flag, bound IPAM space, sync interval, `last_synced_at`. API tokens never appear in the response.

---

## VMware vSphere (#4740)

Gated by the `integrations.vsphere` feature module (default off). One `VSphereTarget` row per vCenter Server, polled read-only over the vSphere Automation REST API. SpatiumDDI never writes to vCenter.

| Field | Notes |
|---|---|
| `host` / `port` | vCenter host without scheme, default port `443`. The operator-configured address is the only endpoint contacted ([Privacy](../PRIVACY.md)). |
| `verify_tls` | Default `true`. Untick only for a self-signed lab vCenter, or paste the CA in `ca_bundle_pem`. |
| `username` / `password` | A read-only account (the built-in **Read-only** role, propagated from the vCenter root). The password is Fernet-encrypted at rest and never returned. |
| `ipam_space_id` | Required. |
| `mirror_vms` / `mirror_hosts` | Default `true`. |
| `sync_interval_seconds` | Default `120`, minimum `30`. |

Each pass opens a session (`POST /api/session`, HTTP Basic), reads `GET /api/vcenter/host`, `GET /api/vcenter/vm` and, for every powered-on VM, `GET /api/vcenter/vm/{vm}/guest/networking/interfaces` (bounded concurrency, at most 4000 guest calls), then closes the session (`DELETE /api/session`). Timeouts are 20 s per request.

### Mirror semantics

- **VM guest addresses** → `IPAddress` with `status="vsphere-vm"`, hostname = the VM name (folded to a legal host name), MAC from VMware Tools. Only `PREFERRED` global / private addresses of powered-on VMs; link-local, loopback, tentative and deprecated addresses are skipped.
- **ESXi hosts** → `IPAddress` with `status="vsphere-host"` for a host whose vCenter inventory name is an IP literal (the REST API reports no management address otherwise).
- **No subnets or blocks are created.** vCenter reports a guest's prefix length but no network plan, so an address lands in the subnet that already encloses it in the target's IP space; one with no enclosing subnet is counted as `skipped_no_subnet` and listed in Discovery. Create the subnet in IPAM and the next pass mirrors it.
- **Guest IPs need VMware Tools.** A powered-on VM whose Tools is not running has NICs but no guest data. That is *unknown, not empty*: its existing rows are kept untouched and it is listed in Discovery as `tools_not_running`. A powered-off VM is not mirrored; its rows go like any other vanished source.
- **Incomplete reads delete nothing.** A guest call that failed, a wrong-shape answer, or a VM list at vCenter's 4000-row cap (the list is not paged and does not say it was cut) skips the address pass, so nothing is absence-deleted over a hiccup.
- **Same ownership rules as Proxmox:** an operator row at a mirrored address is claimed, and locked (`user_modified_at`) as [rule 12](#the-shared-shape) says; a row another integration owns is never claimed; a vanished source deletes its mirror row unless the operator edited it, in which case the row is released (FK cleared) and kept; rows are only read and written inside the target's own IP space.
- **Trash.** A target whose IP space is in Trash syncs nothing. A subnet in Trash is invisible to the sync: nothing is written into it, and after restore the next pass resumes against it.
- **Delete** hands operator-made rows back first (#2287), like every integration.

### Discovery

The reconciler stores a per-VM snapshot (`last_discovery`) on each successful pass; the Eye button on the target row opens it: counters, then each VM with its power state, addresses and an issue code (`tools_not_running`, `no_ip`, `no_nic`, `no_subnet`, `powered_off`, `unreadable`) with a hint.

### Setup

1. Create a service user (for example `svc-spatium@vsphere.local`).
2. On the vCenter root object add a permission for it with the **Read-only** role and *Propagate to children*.
3. Add the vCenter on the vSphere page, hit **Test Connection**, then bind an IPAM space.

### Operator Copilot

`list_vsphere_targets` (module-gated, read-only, no secrets).

---

## UniFi Network Application

**Phase status**: read-only mirror shipped. Gated behind the `integrations.unifi` feature module (**default off** — Features & Integrations).

One `UnifiController` row per UniFi Network controller. A controller can be a **local** console (direct HTTPS to `https://<host>:<port>/proxy/network/...`) or a **cloud-hosted** console reached through `api.ui.com` and the cloud-connector path. The reconciler picks the transport from `mode` and constructs the same logical paths underneath.

Per-controller config (`UnifiController` rows):

| Field | Notes |
|---|---|
| `mode` | `local` or `cloud`. Local talks directly to the controller; cloud wraps every call in the `api.ui.com` connector path. |
| `host` + `port` | Controller hostname / IP + port (default `443`). Used for `mode=local`. |
| `cloud_host_id` | Console host id from the Site Manager URL (`unifi.ui.com/consoles/<host_id>/…`). Used for `mode=cloud`. |
| `verify_tls` | Default `true`. Disable for self-signed local consoles, or paste the controller CA in the field below. |
| `ca_bundle_pem` | Optional. Trusted in addition to the system store when `verify_tls=true`. |
| `auth_kind` | `api_key` (modern UniFi OS ≥ 4.x; `X-API-Key` header — required for `mode=cloud`) or `user_password` (legacy local controllers; cookie + CSRF login). |
| `api_key` | Fernet-encrypted at rest. |
| `username` + `password` | Fernet-encrypted at rest. Only used for `auth_kind=user_password`, `mode=local`. |
| `ipam_space_id` | Required. |
| `dns_group_id` | Optional. |
| `mirror_networks` | Default `true`. Off mirrors nothing useful — a controller without subnets is the whole point. |
| `mirror_clients` | Default `true`. Active (connected) clients → IPAM addresses. |
| `mirror_fixed_ips` | Default `true`. DHCP fixed-IP reservations → `reserved` rows. |
| `site_allowlist` | `[]` = mirror every site. A non-empty list narrows by site short-name or human description. |
| `network_allowlist` | Per-site VLAN allowlist `{"<site>": [10, 20]}` — keeps guest SSIDs out of IPAM without disabling whole sites. A site missing from the map mirrors all its networks. |
| `include_wired` / `include_wireless` | Default `true` each. Gate which connected clients mirror. |
| `include_vpn` | Default `false` — VPN clients (L2TP / OpenVPN / WireGuard / Teleport) are usually managed elsewhere and would churn as stale rows. |
| `sync_interval_seconds` | Default `60`. The reconciler clamps `mode=cloud` to a 60 s floor so it doesn't hammer the rate-limited `api.ui.com`. |

> SpatiumDDI reads UniFi's **legacy controller API** (`/proxy/network/api/...`) as the rich-data source — the public Integration API deliberately omits MAC, hostname, `network_id`, OUI, fixed IP, DHCP scope, etc., none of which can be synthesised. Both APIs ride the same TLS connection, so this is a per-call routing choice, not a separate auth/transport.

### Mirror semantics

- **Networks** (`rest/networkconf`) with an IPAM-relevant `purpose` (`corporate` / `guest` / `remote-user-vpn`) and a parseable `ip_subnet` → one `Subnet` per network, gateway from the network's declared subnet. `wan`, `vpn`, and `site-vpn` networks are skipped (no L3 LAN to mirror). The same CIDR seen on two sites keeps the first one — narrow `site_allowlist` if you run overlapping IP plans across sites.
- **VLAN tags** → the reconciler creates one `Router` per controller (`vendor="Ubiquiti"`, `model="UniFi Network Controller"`) plus one `VLAN` row per 802.1Q tag, and stamps each tagged subnet's `vlan_ref_id` + `vlan_id` so the IPAM page's VLAN column lights up automatically. Untagged networks mirror as subnets with no VLAN linkage.
- **Active clients** (`stat/sta`) → `IPAddress` with `status="unifi-client"`, hostname from the client name / hostname, MAC carried through, description noting wired / wireless / guest / OUI.
- **DHCP fixed-IP reservations** (`rest/user`) → `IPAddress` with `status="reserved"`.
- **Smart parent block**: a mirrored CIDR with no enclosing operator block gets the canonical RFC 1918 / CGNAT supernet auto-created as an unowned top-level block (shared by all integrations), which takes in the top-level blocks inside it (rule 9 above).

### Lock semantics

Same ownership shape as Proxmox / Tailscale / Cloud: pre-existing operator rows at a desired address are adopted (FK stamped, locked as [rule 12](#the-shared-shape) says); rows owned by another integration — or another UniFi controller — are skipped with a warning rather than claimed; locked rows whose upstream client disappears release the FK (appear as "manually managed") instead of being deleted. The reconciler always corrects the factual `subnet_id` and VLAN linkage (a network property, not an operator preference). A per-site fetch failure (e.g. a `429` from the rate-limited `stat/sta` call) aborts the whole pass rather than mass-deleting that site's rows.

### Setup

The admin page at `/unifi` ships a copy-paste guide (expand **Setup guide** when creating a controller). On a local UniFi OS console, generate the key under the controller's **Settings → Integrations → Create API Key** (the key displays once). For cloud-hosted consoles (UniFi Site Manager), generate the key at `unifi.ui.com → Settings → API` and capture the console host id from the URL bar into **Cloud host id**. **Test Connection** (`POST /controllers/test`) probes `self/sites` + the integration `info` endpoint, reports the controller version + site count, and distinguishes 401 / 403 / 404 / TLS / network errors with human-readable messages.

### Discovery modal

The reconciler writes a `last_discovery` JSONB snapshot on every successful sync — a per-site rollup (`site_total`, `network_total` / `network_mirrored`, `client_total` / `client_mirrored`, `addresses_skipped_no_subnet`) plus a per-site row list (networks / mirrored / clients per site). Same magnifier-icon-button shape as the Proxmox Discovery modal; disabled until the controller has synced at least once.

---

## Cloud (AWS / Azure / GCP)

**Phase status**: Part A shipped (read-only infrastructure mirror). Cloud DNS — the agentless authoritative-DNS driver family for Cloudflare / Route 53 / Azure DNS / Google Cloud DNS — is **Part B** and is *not* part of this integration; it ships through the Add DNS server flow instead (see [DNS.md](DNS.md) and [DNS_DRIVERS.md](../drivers/DNS_DRIVERS.md)).

Gated behind the `integrations.cloud` feature module (**default off** — Features & Integrations). One `CloudEndpoint` row per cloud account / subscription set / project set. AWS, Azure, and GCP are wired today; the model reserves the token-only providers (Hetzner / DigitalOcean / Linode / Vultr) for a future phase without a schema change.

Per-endpoint config (`CloudEndpoint` rows):

| Field | Notes |
|---|---|
| `provider` | `aws` \| `azure` \| `gcp`. Immutable after create (re-create to switch). |
| `credentials` | Provider-specific secret dict, Fernet-encrypted at rest. AWS: `{access_key_id, secret_access_key}`. Azure: `{tenant_id, client_id, client_secret}`. GCP: `{service_account_json}` (the whole key file as a string). |
| `provider_config` | Non-secret routing scope, shown in the UI without a decrypt. Azure: `{subscription_ids: [...]}` (required). GCP: `{project_ids: [...]}` (required). AWS: `{}` — AWS scopes by `regions`. |
| `regions` | Region / location allow-list. Empty = all regions the account can see. AWS fans out one client per region (empty → `ec2:DescribeRegions` discovers every opted-in region); Azure / GCP filter the flat resource list. |
| `ipam_space_id` | **Required.** Private VPC/VNet networks + their subnets + instance NICs land under this space (one `IPBlock` per VPC CIDR, `Subnet` rows beneath). |
| `public_space_id` | Optional. A separate space for `cloud-public` / `cloud-lb` IPs. NULL keeps them in `ipam_space_id`. |
| `dns_group_id` | Optional. Held for future cloud-DNS surfacing; unused by the infra mirror today. |
| `mirror_load_balancers` | Default `true`. Mirror load-balancer frontend IPs as `cloud-lb` rows. |
| `mirror_stopped_instances` | Default `false` — instances the provider reports as not running are left out. On keeps stopped / deallocated instances too (capacity-planning views). |
| `sync_interval_seconds` | Default `300`. Floor `60`. Cloud APIs are slower + rate-limited, so the cadence is deliberately longer than the 30 s shared default. Swept by `sweep_cloud_endpoints` on a 30 s beat tick. |

### Mirror semantics

- **VPCs / VNets** → one `IPBlock` per address-space CIDR under the bound space, named `<provider>:<network>` (the CIDR suffix is appended only when a network declares more than one CIDR). When an operator (or other-integration) block already encloses the CIDR, the reconciler nests beneath it rather than creating a same-CIDR duplicate.
- **GCP networks carry no CIDR of their own** — a GCP VPC is a global CIDR-less container and the addressing lives entirely on its (regional) subnetworks. For those the reconciler creates one block per distinct subnet CIDR, and the subnet nests directly inside its same-CIDR block. No supernet is speculatively invented.
- **Subnets** → one `Subnet` each, enclosed by the network's block. Cloud subnets are routed overlays: they are created with `kubernetes_semantics=True` so the IPAM tree suppresses the LAN-specific network / broadcast / gateway placeholder rows (same as Kubernetes pod-CIDR / Tailnet subnets). The gateway defaults to the first usable host (`x.x.x.1`) unless the provider reports one.
- **Instance NICs** → `IPAddress` with `status="cloud-instance"`, hostname = instance name, MAC from the NIC when the provider exposes it (AWS / Azure do; GCP does not). A NIC's public IP, if present, also yields a `cloud-public` row.
- **Secondary private addresses** (AWS) → a `cloud-instance` row each, without a hostname, because IPAM publishes a DNS name for every row that has one: on EKS these are the addresses of the pods. The description names the instance and says `secondary address`. Give such a row a hostname of your own and the sync keeps it. Where nobody has edited the row, a Kubernetes cluster in the same space that mirrors its pods puts the pod's name on it. The Ansible inventory (`GET /api/v1/ansible/inventory`) leaves such an address out until somebody names or describes it, because its instance is listed already. An Elastic IP on a secondary address keeps its own name, and its description says which instance it is attached to. Azure lists every IP configuration of a NIC under the VM's name. IPv6 addresses, the prefixes that EKS can delegate to an AWS NIC and the alias ranges of a GCP NIC are not mirrored.
- **Power state not told** (Azure): Azure tells the power states of a subscription's VMs in an answer of its own. When it does not tell one (too many requests, a role that may not read it, an answer without it), the VM is mirrored like a running one and nothing is deleted. Its row keeps the state that was last told; a new row says `(power state not known)`. A question that Azure refuses is shown under **Last sync**, unless `mirror_stopped_instances` is on. A stopped VM can come in during such a sync; it leaves with the next one that is told its state. AWS and GCP report the state with the instance itself.
- **Standalone public / Elastic / external IPs** → `IPAddress` with `status="cloud-public"`.
- **Load-balancer frontends** (when `mirror_load_balancers`) → `IPAddress` with `status="cloud-lb"`. AWS NLBs expose static frontend IPs; AWS ALBs + classic ELBs are DNS-name-only (their public IPs float) so they are skipped with a warning.
- **Public + LB IPs are usually out-of-band /32s.** A `cloud-public` / `cloud-lb` row only materialises when an enclosing **mirrored** subnet exists (in `public_space_id` when set, else `ipam_space_id`). IPs that fall outside every mirrored subnet are counted under `skipped_no_subnet` — a documented limitation, not an error.

### Lock semantics

Same ownership shape as Proxmox / Tailscale: pre-existing operator rows at a desired address are claimed (FK stamped, locked as [rule 12](#the-shared-shape) says); rows owned by another integration are skipped with a warning; locked rows whose upstream resource disappears release the FK (appear as "manually managed") instead of being deleted; an operator subnet at an exact-CIDR match is reused untouched (`subnets_matched`). The reconciler always corrects the factual `subnet_id`.

### Setup — least-privilege credentials

The admin page at `/cloud` ships a per-provider copy-paste guide. **Test Connection** (`POST /endpoints/test`) does a cheap auth + reachability probe — AWS resolves the account via `sts:GetCallerIdentity` + counts VPCs in one region; Azure lists VNets in the first subscription; GCP lists networks in the first project — and surfaces a clean message on failure rather than a raw SDK traceback.

**AWS** — create an IAM user with programmatic access and attach the three AWS-managed read-only policies:

```
AmazonVPCReadOnlyAccess
AmazonEC2ReadOnlyAccess
ElasticLoadBalancingReadOnly
```

Paste the access key id + secret access key into the form. Leave **Regions** blank to walk every opted-in region, or pin a subset.

**Azure** — create a read-only service principal scoped to the subscription(s):

```sh
az ad sp create-for-rbac --name spatiumddi-readonly --role Reader \
  --scopes /subscriptions/<subscription-id>
```

Paste the printed `tenant` / `appId` / `password` into **Tenant ID** / **Client ID** / **Client secret**, and the subscription id(s) into **Subscription IDs** (required — Azure scopes by subscription).

**GCP** — create a service account, grant it `roles/compute.viewer`, and download a JSON key:

```sh
gcloud iam service-accounts create spatiumddi-readonly
gcloud projects add-iam-policy-binding <project-id> \
  --member="serviceAccount:spatiumddi-readonly@<project-id>.iam.gserviceaccount.com" \
  --role="roles/compute.viewer"
gcloud iam service-accounts keys create key.json \
  --iam-account=spatiumddi-readonly@<project-id>.iam.gserviceaccount.com
```

Paste the whole `key.json` contents into **Service account JSON** and the project id(s) into **Project IDs** (required).

### Last discovery

The reconciler writes a `last_discovery` JSONB snapshot on every successful sync — category counters (networks / subnets / public IPs / load balancers totals, instances running / state unknown / mirrored / no-subnet / no-NIC) plus a per-instance diagnostic list categorising each instance as `mirrored`, `no_subnet` (its private IP isn't enclosed by any mirrored subnet — check the VPC subnet was discovered in this region), or `no_nic`. The Cloud page has no window for it: read it in the answer of the API, as `last_discovery` of the endpoint in `GET /api/v1/cloud/endpoints`.

### Delete semantics

Mirror rows provenance via the `cloud_endpoint_id` FK on `IPBlock` / `Subnet` / `IPAddress` with `ON DELETE CASCADE`, so deleting the endpoint sweeps every materialised row atomically. Endpoint-owned blocks that no longer back any subnet are dropped on each reconcile.

### Non-goals

- **Read-only.** SpatiumDDI never writes back to the cloud — no instance / network / DNS mutation, no tagging.
- **Cloudflare is not a Part A provider.** It has no VPC / instance concept; it appears only as a Part B cloud-DNS driver.
- **No per-resource management surface** (start / stop / console) — outside the read-only-mirror scope.

---

## OPNsense

**Phase status**: read-only mirror shipped. Gated behind the `integrations.opnsense` feature module (**default off** — Features & Integrations).

One `OPNsenseRouter` row points SpatiumDDI at a single OPNsense firewall's REST API. The reconciler mirrors the firewall's interface CIDRs (LAN / OPT* / VLANs) as IPAM subnets and its DHCPv4 leases + static reservations (optionally the ARP table) as IP addresses.

Per-firewall config (`OPNsenseRouter` rows):

| Field | Notes |
|---|---|
| `host` + `port` | Firewall hostname / IP (no scheme) + port (default `443`). The client builds `https://{host}:{port}/api/...`. |
| `verify_tls` | Default `true`. Disable for self-signed lab boxes, or paste the CA below. |
| `ca_bundle_pem` | Optional. Trusted in addition to the system store when `verify_tls=true`. |
| `api_key` | The HTTP Basic-auth **username**. Stored in plaintext (like Proxmox's `token_id` — it's not the secret). |
| `api_secret` | The HTTP Basic-auth **password**. Fernet-encrypted at rest. |
| `ipam_space_id` | Required. |
| `dns_group_id` | Optional. |
| `mirror_dhcp_leases` | Default `true`. DHCPv4 leases → `dhcp` rows. |
| `mirror_static_mappings` | Default `true`. Static DHCP reservations → `reserved` rows. |
| `mirror_arp` | Default `false` — the ARP table is noisier (every device the firewall has seen on the wire). |
| `sync_interval_seconds` | Default `60`, floor `30`. Swept by `sweep_opnsense_routers` on a 30 s beat tick. |

OPNsense API keys are minted per-user under **System → Access → Users → API keys**; auth is always HTTP Basic with the key as username and the secret as password.

### Mirror semantics

- **Interfaces are real LANs.** Unlike Kubernetes pod CIDRs (routed overlays with no broadcast), OPNsense LAN / OPT* / VLAN interfaces are genuine subnets: the firewall's interface IP is the gateway and the broadcast is real. So subnets are created with normal LAN semantics (gateway reserved, network + broadcast excluded from usable hosts). Interface config comes from `interfaces/overview/export`, which carries the logical identifier, the operator's description and the VLAN tag in one payload; `diagnostics/interface/getInterfaceConfig` is the fallback on firmware that lacks it, and `interfaces/vlan_settings/get` still supplies VLAN labels on that path. Interfaces that are administratively disabled, or whose address is DHCP-assigned, are skipped — they don't describe a subnet this IPAM should own. Only the primary address per family is mirrored; secondaries and VIPs are ignored.
- **Interface gateway IP** → one `reserved` `IPAddress` per subnet under the firewall's identity.
- **DHCPv4 leases** → `IPAddress` with `status="dhcp"` + `auto_from_lease=True` (Kea-shape parity), description noting the lease state. Sourced from every DHCP backend present (see below).
- **Static reservations** → `IPAddress` with `status="reserved"`. Added before leases so an IP that has both prefers the richer reservation description.
- **ARP table** (`diagnostics/interface/getArp`, opt-in) → `IPAddress` with `status="opnsense-arp"`, lowest priority.
- **Smart parent block**: a mirrored CIDR with no enclosing operator block gets the canonical RFC 1918 / CGNAT supernet auto-created as an unowned top-level block (shared by all integrations), which takes in the top-level blocks inside it (rule 9 above).

### DHCP backends

OPNsense has shipped three DHCPv4 servers across the supported firmware range, and which one answers depends on both the version and what the operator configured. ISC `dhcpd` was deprecated through 24.x / 25.1 and **moved out of core to a plugin in 25.7** ([opnsense/core#9155](https://github.com/opnsense/core/issues/9155)), with Dnsmasq becoming the wizard default and Kea the advanced option.

| Backend | Leases | Reservations | Present on |
|---|---|---|---|
| **Kea** | `kea/leases4/search` | `kea/dhcpv4/searchReservation` | 24.x+ when enabled |
| **Dnsmasq** | `dnsmasq/leases/search` | `dnsmasq/settings/searchHost` (rows with a MAC) | 25.7+ default |
| **ISC** (legacy) | `dhcpv4/leases/searchLease` | `dhcpv4/settings/getReservation` | core ≤25.1; 25.7+ only with the plugin |

SpatiumDDI queries **all three every pass and unions the results** rather than making the operator pick — 25.7+ can genuinely run Kea and Dnsmasq side by side on different interfaces. A backend that 404s is simply absent and contributes nothing; a 5xx or timeout still aborts the pass, so a transient failure can never be mistaken for an empty lease table.

A Dnsmasq "host" doubles as a static DNS entry, so only rows carrying a MAC are mirrored as reservations. Kea reports lease state numerically (`0` = active); it is normalised to the same vocabulary the ISC path produces.

> **Why this is called out at such length.** Until [#797](https://github.com/spatiumnorth/spatiumddi/issues/797) this integration queried the ISC endpoints *only*. On any 25.7+ firewall they 404, the client treated that as an empty table, and the sync reported success with zero leases on every pass — indefinitely, and with nothing in the UI to suggest anything was wrong.

### When a sync succeeds but mirrors nothing

`last_sync_warning` records non-fatal findings from the last pass and surfaces as an amber line beside the sync time (red `last_sync_error` still means the pass failed outright). It fires when:

- **No DHCP backend responded** — Kea, Dnsmasq and ISC are all absent, disabled, or not permitted. Nothing can mirror while this is true.
- **A backend refused the API user (403)** — the backend exists but the credentials lack its privilege. Different remedy: grant the privilege rather than change firmware.
- **No addressed interfaces were found** — every mirrored address needs an enclosing subnet, so zero interfaces zeroes the whole mirror downstream.
- **A subnet or address is owned by another integration** and was therefore not claimed.

A backend that answered and had nothing to report is a genuine zero and does **not** warn — otherwise the signal would fire on every quiet firewall and be trained away as noise.

Separately, a non-empty interface payload that parses to zero interfaces is treated as a **degraded read** and fails the pass rather than reporting an empty mirror. That combination means the response shape isn't the one this client parses, which is exactly how #797 stayed invisible.

### Lock semantics

Same ownership shape as the other integrations: pre-existing operator rows at a desired address are adopted (FK stamped, locked as [rule 12](#the-shared-shape) says); rows owned by another OPNsense firewall or another integration are skipped with a warning; locked rows whose upstream entry disappears release the FK (appear as "manually managed") instead of being deleted. An operator subnet at an exact-CIDR match is reused untouched (`subnets_matched`); a router-owned subnet that still has non-OPNsense addresses or other operator content (a DHCP scope, …) on it is un-claimed rather than cascade-deleted. The reconciler always corrects the factual `subnet_id`.

### Setup — read-only API key

The admin page at `/opnsense` ships a copy-paste guide (expand **Setup guide**). In the OPNsense web UI:

1. Create a dedicated read-only user (**System → Access → Users → +**), e.g. `spatiumddi` with no shell access.
2. Grant it read access — the built-in **GUI – All pages (read only)** privilege is simplest, or scope it for least privilege (table below).
3. Edit the user → **API keys → +** to generate a key / secret pair. OPNsense downloads an `apikey.txt` with `key=` and `secret=` lines.

**Least-privilege scoping.** Grant the pages matching what you're mirroring:

| Mirrors | Privileges needed |
|---|---|
| Interfaces → subnets | Interfaces: Overview, Interfaces: VLAN, Diagnostics: Interface |
| DHCP leases + reservations (Kea) | Services: Kea DHCP, **plus Kea's own lease privileges** |
| DHCP leases + reservations (Dnsmasq) | Services: Dnsmasq DNS/DHCP |
| DHCP leases + reservations (ISC, legacy) | Services: DHCPv4 |
| ARP table (opt-in) | Diagnostics: ARP Table |

The Kea lease and service endpoints carry **separate ACL entries** from the Kea settings pages ([opnsense/core#7770](https://github.com/opnsense/core/issues/7770)), so a user granted only the Kea page still gets 403 on the leases. SpatiumDDI does not fail the pass for this — the interface mirror keeps working — but it raises a `last_sync_warning` naming the backend, because the alternative is leases that silently never appear.

Paste `key` into **API Key** and `secret` into **API Secret**. **Test Connection** (`POST /routers/test`) verifies HTTPS reachability + auth + firmware version before save.

---

## Palo Alto PAN-OS / Panorama (#605)

One `PANOSFirewall` row points SpatiumDDI at a single managed **scope**: a standalone NGFW (one `vsys`, default `vsys1`) or a Panorama **device-group** (`is_panorama=True` + `device_group`). Feature module `integrations.paloalto`, default-OFF. Two integration shapes ride the one row — a read-only mirror (this section) and opt-in Dynamic Address Group enforcement (folded into [Active block sync](#active-block-sync--write-back-enforcement-601) below).

Palo Alto is the reference vendor for the enterprise-firewall family because its API is the best of the family and its **Dynamic Address Group** model is a near-perfect fit for SpatiumDDI's desired-state enforcement design.

Per-scope config (`PANOSFirewall` rows): connection (`host` / `port` / `verify_tls` / optional `ca_bundle_pem` / REST `api_version`, default `10.1`), a Fernet-encrypted read-scoped `api_key`, the Panorama/vsys scoping, the bound `ipam_space_id` (+ optional `dns_group_id`), four mirror toggles, and `sync_interval_seconds` (default 60, 30 s floor, swept on the 30 s beat tick). The client speaks the **REST API** (`/restapi/v{ver}/Objects/Addresses`, `/AddressGroups`, `/Policies/NatRules`, header `X-PAN-KEY`) for objects/NAT and the legacy **XML API** (`type=keygen` / `type=op` / `type=user-id`) for key minting, op-commands (system info, interface IPs, DHCP leases), and DAG tag registration. Credentials are never put in a URL: both APIs take the key in the `X-PAN-KEY` header (documented for the XML API from PAN-OS 9.1), and `keygen` is a POST with the user name and password in its body.

### Mirror semantics

- **Address objects + groups → `firewall_endpoint_object` mirror rows** (the "shadow IPAM" store). Named to *not* collide with the appliance's own fleet-nftables `FirewallPolicy` / `FirewallRule` / `FirewallAlias` (#285). Each row carries provenance (`panos_firewall_id`, `ON DELETE CASCADE`), the object `kind` (host / network / range / fqdn / group), its verbatim `value`, tags, and — where the value resolves to a known IPAM CIDR/IP — an optional link to the live `ip_address` / `subnet` row. **Drift report** (`GET /paloalto/firewalls/{id}/drift`): objects that resolve to a CIDR/IP but link no IPAM row, and in-space subnets that no firewall object covers. Every uncovered subnet is counted; its range is listed only to a caller who may `read` that subnet.
- **NAT rules → `nat_mapping` rows** stamped with `panos_firewall_id` provenance (making the previously manual-entry-only NAT table a live data source). DNAT / port-forward → `internal_ip` = translated dst, `external_ip` = original dst; source-NAT → `internal_ip` = original source, `external_ip` = translated source. Mirror-owned rows sweep on target delete and never collide with operator-entered rows.
- **Zones + interfaces → IPAM subnets** (opt-in, `mirror_interfaces`): interface CIDRs from `show interface all` become PAN-owned subnets under an auto-created wrapper block, gateway = the interface IP, zone in the description.
- **DHCP leases → IPAM addresses** (opt-in, `mirror_dhcp_leases`, when the firewall is a DHCP server): `status="dhcp"` + `auto_from_lease=True`, Kea-shape parity.

### Lock semantics

Same ownership shape as the other integrations: pre-existing operator rows at a desired address are adopted (FK stamped, `user_modified_at` set); rows owned by another integration are skipped with a warning (`panos_firewall_id` is threaded through every reconciler's sibling-ownership guard); operator subnets at an exact-CIDR match are reused untouched; a PAN-owned subnet that still has non-PAN addresses or other operator content (a DHCP scope, …) on it is un-claimed rather than cascade-deleted.

### Setup

The admin page at `/paloalto` collects the connection + scope. Provide either a pre-minted API key (**Device → Setup → Management → API key**, or a custom admin role scoped to XML/REST read) **or** admin username + password — **Test Connection** (`POST /paloalto/firewalls/test`) then mints the key via `type=keygen` and returns it for the create form to store. Least privilege: an admin role with read on Objects + Policies + Operational commands is enough for the mirror; DAG enforcement needs a separate User-ID-capable key (below).

---

## The shared firewall-mirror engine (#606)

The address-object / NAT / interface-subnet / DHCP-lease mirror is identical across every firewall vendor — only the *owner* (which provenance FK carries the vendor id) differs. `backend/app/services/firewall_mirror.py` holds that logic once, parameterized by a `FirewallOwner` (`paloalto` / `fortinet` / `meraki`). Each vendor reconciler fetches from its own client, maps the wire shapes into neutral `MirrorObject` / `MirrorNat` / `MirrorSubnet` / `MirrorAddress` dataclasses, and calls `apply_objects` / `apply_nat` / `apply_subnets` / `apply_addresses`. The #605 PAN-OS reconciler was migrated onto this engine (its test suite pins the behaviour). The `firewall_endpoint_object` store carries all three vendors via mutually-exclusive owner FKs with a `num_nonnulls(...) = 1` CHECK, and `INTEGRATION_OWNERSHIP_FKS` centralises the sibling-ownership guard set so no mirror claims another vendor's rows.

---

## Fortinet FortiGate (#606)

One `FortinetFirewall` row points SpatiumDDI at a single FortiGate **VDOM** (default `root`), driven over the **FortiOS REST API** (`/api/v2/cmdb/...` + `/api/v2/monitor/...`, `Authorization: Bearer <token>`, every request carrying `?vdom=`). Feature module `integrations.fortinet`, default-OFF. This vendor is **read-only mirror only** on this row — FortiGate enforcement is the credential-free threat-feed path (see [Firewall block-list feeds](#firewall-block-list-feeds-606) below), not a write-back.

Per-firewall config: connection (`host` / `port` / `verify_tls` / optional `ca_bundle_pem` / `vdom`), a Fernet-encrypted read-scoped `api_token` (a FortiGate REST-API-admin bearer token), the bound `ipam_space_id` (+ optional `dns_group_id`), four mirror toggles, and `sync_interval_seconds` (default 60, 30 s floor). Reads share the [shared firewall-mirror engine](#the-shared-firewall-mirror-engine-606).

### Mirror semantics

- **Address objects + groups → `firewall_endpoint_object`** (`/api/v2/cmdb/firewall/address` + `/addrgrp`). `ipmask` → host or network, `iprange` → range, `fqdn` → fqdn, group → member-name list; `tagging` flattened into the object's tags. Same "shadow IPAM" store + two-way **drift report** (`GET /fortinet/firewalls/{id}/drift`) as Palo Alto.
- **VIPs (destination NAT) → `nat_mapping`** (`/api/v2/cmdb/firewall/vip`): `external_ip` = the VIP `extip`, `internal_ip` = the mapped IP.
- **Interface CIDRs → IPAM subnets** (opt-in, `mirror_interfaces`) and **DHCP leases → IPAM addresses** (opt-in, `mirror_dhcp_leases`), same ownership/lock semantics as the other mirrors.

### Setup

Create a REST API admin on the FortiGate (**System → Administrators → Create New → REST API Admin**) with a read-only profile scoped to the relevant VDOM, copy its API token, and paste it on the `/fortinet` admin page. **Test Connection** (`POST /fortinet/firewalls/test`) probes `/api/v2/monitor/system/status`.

---

## Cisco Meraki MX (#606)

One `MerakiOrg` row points SpatiumDDI at a single Meraki **organization**, driven over the cloud **Dashboard API** (`https://api.meraki.com/api/v1`, `Authorization: Bearer <key>`) — nothing on-prem to reach. Feature module `integrations.meraki`, default-OFF. Two shapes ride the one row — a read-only mirror (this section) and opt-in per-client Blocked enforcement (folded into [Active block sync](#active-block-sync--write-back-enforcement-601)).

Per-org config: `base_url` (regional shard override), the `org_id`, a Fernet-encrypted read-scoped `api_key`, an optional `network_ids` allow-list (empty = every appliance network), the bound `ipam_space_id` (+ optional `dns_group_id`), five mirror toggles, and `sync_interval_seconds` (default **300** — the Dashboard API is rate-limited; the client honours `429` + `Retry-After`). The reconciler accumulates every network's desired state before converging the [shared engine](#the-shared-firewall-mirror-engine-606) once per kind (a per-network apply would delete the other networks' rows).

### Mirror semantics

- **Appliance VLANs → IPAM subnets** (`/networks/{id}/appliance/vlans`): each VLAN `subnet` → an owned subnet under an auto-created wrapper block, gateway = the MX applianceIp. Networks with VLANs disabled fall back gracefully (the `400` "VLANs are not enabled" is treated as an empty list).
- **DHCP fixed-IP reservations → IPAM addresses** (the high-value signal): each VLAN's `fixedIpAssignments` → a `reserved` IP row keyed by MAC.
- **Org policy objects / groups → `firewall_endpoint_object`** (`/organizations/{id}/policyObjects` + `/groups`): `cidr`/`ip`/`fqdn` mapped to the shared kinds; category carried as a tag. Same drift report (`GET /meraki/orgs/{id}/drift`).
- **MX 1:1 NAT + port-forward → `nat_mapping`** (`oneToOneNatRules` + `portForwardingRules`).
- **Network clients → IPAM addresses** (opt-in, `mirror_clients`, noisy): `status="dhcp"`.

### Setup

Generate a Dashboard API key (**Organization → Settings → Dashboard API access**, or a per-user key), find the organization id (`getOrganizations`), and paste both on the `/meraki` admin page. **Test Connection** (`POST /meraki/orgs/test`) confirms the org + counts its appliance networks. Enforcement needs a *separate* write-scoped key (below).

---

## Active block sync — write-back enforcement (#601)

> **This is the deliberate exception to the read-only-mirror rule above.** Every other integration in this doc is a one-way `source → IPAM` pull. Active block sync is the opposite direction — `decision → source`, a push reconciler. It exists to close the half-open detect→block loop: rogue-DHCP detection (#370) and new-device watch (#459) can *see* a hostile device, and the DHCP MAC blocklist can starve it of a lease, but a device that **self-assigns a static IP walks right past a DHCP block**. Active block sync pushes a real block at the natural enforcement point instead.

It is off by default and layered behind several independent gates so it can never fire by accident:

1. **Feature module `security.block_sync`** (default-OFF) gates the entire surface (REST router, MCP tools, sidebar entry). Enabling it exposes the UI but **arms nothing**.
2. **Per-target enforcement master switch** (`block_sync_enabled`, default-OFF) on each OPNsense router / UniFi controller / Palo Alto firewall — independent of both the mirror's `enabled` flag and the `integrations.opnsense` / `integrations.unifi` / `integrations.paloalto` modules. The read-only mirror is never touched; enforcement is a separate armed capability on the same row.
3. **Distinct write-scoped credentials.** The read mirror uses a read-only API user; enforcement needs a Firewall-privileged OPNsense user / a UniFi admin key / a PAN-OS User-ID-capable key. Stored Fernet-encrypted, never returned (password-confirm reveal, audited — mirrors the agent-bootstrap-key reveal).
4. **RBAC `manage_block_sync`** on every endpoint (Network Editor builtin role; superadmin bypasses). Palo Alto DAG enforcement additionally requires **`manage_firewall_enforcement`** to arm.
5. **Preview + confirm + full audit** on every push — `POST /block-sync/blocks/preview` (and `?preview` on reconcile) returns the exact per-target add/remove diff without writing.
6. **Two-person approval** — creating/arming a block routes through the approval workflow (#62) as `admin:manage_block_sync` when a policy matches.
7. **Deleting a target is refused while it is armed (#2291).** A delete would drop the record of what was pushed while the device keeps enforcing it (PAN-OS tags are registered with no timeout; UniFi MACs stay quarantined; Meraki clients stay `Blocked`). **Disarm first** — that lifts every pushed block — then delete. If the lift has not finished or failed (device unreachable) the target still has push rows and delete is refused with a 409 until they are lifted; `?force=true` deletes anyway and leaves cleanup on the device to you. `force` never overrides an armed target.

### Desired-state model

`network_block` is the SpatiumDDI-owned block set: one row per blocked value (`kind` = `ip` | `mac`), with `reason`, `source` (`manual` / `new_device` / `rogue_dhcp`), `enabled`, and an optional `expires_at` for auto-lift. `network_block_push` tracks per-(block, target) convergence (`push_status` = pending / pushed / removing / error + `last_error`). The reconciler is **target-driven and idempotent** (NN#9): for each armed target it ensures every applicable enabled block is present on the device and lifts every push whose block was disabled / expired / deleted. Convergence is **non-destructive** — SpatiumDDI only removes values it added (tracked via push rows); it never touches alias members / blocked clients it doesn't own. A 60 s beat sweep plus an immediate on-create/lift enqueue keep the device converged.

**A block is lifted from where it was put** ([#6990](https://github.com/spatiumnorth/spatiumddi/issues/6990)). `network_block_push.places` keeps the alias, the tag or the UniFi site that the value went into, or the Meraki network and client. An expiry, a lift and a disarm take it out of there, whatever the target is set to by then. When you change the alias, tag or site of an armed target, the next pass puts every block in force into the new one first and then takes it out of the old one. The preview of a reconcile lists these as `<value> (<old alias>)`. An OPNsense alias that was renamed on the firewall takes its addresses along: when the firewall has no alias of the old name any more and the address is in the new one, it is lifted there. An alias, a site or a network that is not there any more counts as lifted, and so does a client that UniFi does not know. A Meraki network that does not find the client is something else: the policy can still be set there. So the block stays on the page with an error that points to the Meraki dashboard, until the network finds the client again or is deleted. Anything else that the device refuses stays on the page as an error, with the name of the place, and every pass tries again. A disarm ends at the first call that the device does not answer, and the target says "disarm-lift failed: ...": once the device is back, arm the target and disarm it again. One limit: UniFi and Meraki cannot be asked which clients are blocked. So when a worker is stopped right after it blocked a client there, and before it wrote that down, the client stays blocked if its block ends, or the site is changed, before the next pass.

A block that was pushed before the upgrade to a release with this record counts as put where its target pointed at the time of the upgrade. If you changed an alias, tag or site before that, check the old one on the device. For Meraki the network is not known: such a block is lifted in every network that knows the client, and when no network has seen the client for 31 days it stays on the page with an error, because only the Meraki dashboard can lift it then. SpatiumDDI does not see what is changed there, so the error stays until a network knows the client again.

**An entry that was there before stays** ([#6991](https://github.com/spatiumnorth/spatiumddi/issues/6991)). An address that is in the alias, or carries the tag, when its block is first pushed belongs to the administrator of the firewall. SpatiumDDI does not send it, and an expiry, a lift or a disarm leaves it there. The Lift dialog names the targets where the address stays blocked for that reason. When the entry goes from the firewall while the block is in force, the next pass puts the address back, and from then on it is SpatiumDDI's. While an OPNsense firewall has no alias of the name that is set, SpatiumDDI blocks nothing new and writes nothing down, and the target says "the firewall has no alias ...". So a mistyped name loses nothing, and an alias can be renamed on the firewall and on the target in any order. A block that ends in that time is lifted from the alias it was put in, when the firewall has that one. When it has not, the block waits until the name is right. Six limits: a block from before the upgrade cannot tell, and is lifted as before. An entry that is made by hand while SpatiumDDI's own is in the alias leaves no trace there, so it goes with the lift. An OPNsense alias that was deleted looks like one that was renamed: an address of SpatiumDDI's that was in it counts as SpatiumDDI's in the alias that is set now. An alias that was renamed on the firewall to a name that is not set on the target keeps SpatiumDDI's addresses: a disarm in that state says that the firewall has no alias of the old name. An entry that SpatiumDDI made and has no record of counts as the administrator's: in an alias that was cloned on the firewall, after the integration was deleted by force and added again, after an older backup of SpatiumDDI was restored, or when a worker of the version before put it there while the upgrade ran. And SpatiumDDI does not read which clients are blocked in UniFi and Meraki, so a lift there always unblocks the client.

### OPNsense — firewall table-alias membership

IP-kind blocks push to an operator-**pre-created** OPNsense table alias (e.g. `spatiumddi_blocked`) that the operator references from one block rule. SpatiumDDI only ever mutates alias membership: `POST /api/firewall/alias_util/add|delete/{alias}` then `POST /api/firewall/alias/reconfigure`. It reads what the alias lists, and when that is empty it asks for the alias itself (`GET /api/firewall/alias/getAliasUUID/{alias}` and `getItem/{uuid}`, under the same right as the reconfigure): a name that the firewall does not have lists as empty too. No rule CRUD, no rule-ordering state. **Setup:** create a user with Firewall-alias privileges, mint an API key/secret, create the block rule + alias by hand, then arm the target with the alias name + write creds.

### UniFi — L2 client quarantine

MAC-kind blocks push a device quarantine via the legacy controller command `POST /proxy/network/api/s/{site}/cmd/stamgr` `{"cmd": "block-sta", "mac": …}` / `unblock-sta` — the same call the UniFi UI issues (the public Integration v1 API does not expose client-block, so the legacy path + captured `X-CSRF-Token` / `X-API-Key` is mandatory). This is an L2 quarantine at the AP/switch, great for "quarantine this device"; subnet/CIDR firewall rules (`rest/firewallrule`) are out of scope for v1.

### Palo Alto PAN-OS — Dynamic Address Group tag register (#605)

The enterprise-grade, **commit-free** tier of the same enforcement theme. IP-kind blocks push an `IP → tag` registration via the PAN-OS **User-ID API** (`type=user-id`, `<uid-message><payload><register>…`), with `timeout='0'` for a persistent registration and **no policy commit**. The operator pre-creates a **Dynamic Address Group** whose match is `'<block_tag_name>'` (default `spatiumddi-quarantine`); the DAG picks up the registered IP near-instantly and any security rule referencing the DAG enforces it. Convergence reads current on-device state (`show object registered-ip tag <t>`) so SpatiumDDI adds only what's missing and unregisters only what it owns (never diffing against a bad-empty set, NN#5). SpatiumDDI's classification flags (`pci_scope` / `internet_facing`) and free-form tags map naturally onto DAG tags.

Extra guardrails on top of the shared block-sync gates: enforcement targets a **standalone firewall vsys** (User-ID registration is not a Panorama operation — arming a Panorama target 422s); it needs a **distinct User-ID-capable write key** (Fernet-encrypted, never returned, password-confirm reveal); and arming it requires the dedicated **`manage_firewall_enforcement`** permission *in addition to* `manage_block_sync` (an off-prem, broad-blast-radius write). **Setup:** create an admin role / API key with User-ID write on the target vsys, pre-create the DAG referencing the tag, then arm the target from **Block sync → Targets** with the tag name + write key.

### Cisco Meraki — per-client Blocked device policy (#606)

A `meraki` block-sync target consumes **`mac`**-kind blocks (alongside UniFi). A device policy holds in one network, so the reconciler sets the client to the built-in **`Blocked`** device policy in every appliance network of the org that has seen the MAC in the last 31 days ([#6992](https://github.com/spatiumnorth/spatiumddi/issues/6992)), via the Dashboard API (`updateNetworkClientPolicy`) — the cloud applies it immediately, **no on-prem deploy**. Lifting a block restores the client to `Normal` in each network where it was blocked, also when the client has not been seen there for a while. Like UniFi there's no cheap "list blocked" read, so convergence is push-row driven with a periodic re-assert, which also blocks the client in a network that it has turned up in since, within the hour. A network that refuses the policy, or that could not be asked for its clients, is named in the error of the push and tried again by every sweep; the other networks keep the block meanwhile. A MAC not currently seen in any network records a soft error and retries next sweep. Needs a **distinct write-scoped Dashboard key** + the `manage_firewall_enforcement` permission (same guardrails as PAN-OS). Phase 1 wires the built-in `Blocked` policy; a custom named group policy (which needs `groupPolicyId` resolution) is a follow-up.

### One-click from detection

The New Devices review-queue **Block** action grows an "also quarantine upstream" option: when the module is on, the caller holds `manage_block_sync`, and a UniFi target is armed, blocking a MAC there *also* creates a `network_block` (source=`new_device`) — routed through the same approval gate. Rogue-DHCP responders can be blocked by IP the same way through the dedicated surface (source=`rogue_dhcp`) — an armed OPNsense alias or Palo Alto DAG enforces it at the firewall.

### Non-goals (v1)

Full firewall rule authoring / reordering (OPNsense alias membership + PAN-OS DAG tags only, never security-rule CRUD or any commit); UniFi subnet/CIDR firewall rules (L2 MAC quarantine only); any write-back other than block/unblock/tag-register; pfSense enforcement (folds in once the pfSense mirror #32 lands, same shape).

---

## Firewall block-list feeds (#606)

The **feed inversion** — the credential-free enforcement path. Instead of SpatiumDDI holding write credentials and pushing to the device (the #601 model above), the device polls a SpatiumDDI-hosted URL and applies whatever it returns. Feature module `security.firewall_feeds`, which ships **disabled** ([#1069](https://github.com/spatiumnorth/spatiumddi/issues/1069)) — it is an enforcement surface, and it pairs with Active block sync, which has always been off. Even enabled, no feed serves anything until an operator creates one.

A `FirewallFeed` row exposes `GET /api/v1/firewall-feeds/feeds/{id}/blocklist.txt` — an **unauthenticated** (session-less) endpoint authed purely by a per-feed token (`?token=` or `Authorization: Bearer`). It renders the active `NetworkBlock` set of the feed's kind (`ip` today) as plain text, one IP/CIDR per line — the same desired-state intent the #601 push reconcilers converge, fed by rogue-DHCP (#370), new-device watch (#459), and manual entries. The token is Fernet-encrypted at rest, shown once on create, revealed again through a password-confirmed endpoint, and rotatable (invalidating the old URL). Each poll stamps `last_polled_at` / `last_polled_ip` / `poll_count` so operators can confirm a firewall is actually consuming the feed.

**Subscribers:** a **Fortinet FortiGate** *External Threat Feed* (Security Fabric → External Connectors → Threat Feeds → IP Address) points at the feed URL — no write creds on the FortiGate at all. **Cisco FTD/FMC** *Security Intelligence* network feeds and **Check Point** IOC feeds follow the same shape (Phase 2). Managed from the **Security → Firewall Feeds** page; three superadmin-safe MCP reads and `list_firewall_feeds`.

### F5 BIG-IP formats (#5154)

The same poll URL serves a BIG-IP two extra file shapes, chosen with `?format=` (default `txt`, the plain list above). The Firewall Feeds page's URL dialogs carry a format picker that builds the URL and says where to paste it. Both render the same active `NetworkBlock` set, IPv4 before IPv6 in numeric order, one entry per line, LF line endings, and an **empty file when nothing is blocked**.

| `?format=` | Content-Type | Line | BIG-IP object |
|---|---|---|---|
| `f5-afm` | `text/csv` | `10.0.0.0,8,bl,` / `2001:db8::5,128,bl,` | AFM IP Intelligence feed list |
| `f5-datagroup` | `text/plain` | `network 10.0.0.0/8,` / `host 192.0.2.7,` | LTM external data group, `type ip` |

`f5-afm` accepts an optional `?category=NAME` (1-64 of `A-Z a-z 0-9 _ -`; anything else is a 422), written into the fourth column. Without it the column is blank and the feed's `default-blacklist-category` on the BIG-IP applies. A value that is not an IP or CIDR is dropped from both F5 renderings instead of reaching the BIG-IP, whose parsers reject a whole file on one bad line.

**AFM feed list.** The category must exist on the BIG-IP first (Security > Network Firewall > IP Intelligence > Blacklist Categories). Then point a feed list at the URL (Security > Network Firewall > IP Intelligence > Feed Lists, or tmsh):

```
tmsh create security ip-intelligence feed-list spatium feeds add { spatium_blocks { default-blacklist-category spatium_blocks poll { url "https://spatium.example.com/api/v1/firewall-feeds/feeds/<id>/blocklist.txt?token=<token>&format=f5-afm" } } }
```

Reference the category from a firewall rule's source `ipi-category`. The BIG-IP polls on the feed's `poll-interval`. An empty feed removes the entries on the next poll; it does not touch the category or the rules that use it.

**LTM external data group.** A data group file is imported, not polled, so fetch it and re-import on your own schedule (cron, or an iCall script) with `tmsh modify sys file data-group`:

```
curl -fsS -o /var/tmp/spatium_blocks.class "https://spatium.example.com/api/v1/firewall-feeds/feeds/<id>/blocklist.txt?token=<token>&format=f5-datagroup"
tmsh create sys file data-group spatium_blocks_file type ip source-path file:/var/tmp/spatium_blocks.class
tmsh create ltm data-group external spatium_blocks external-file-name spatium_blocks_file type ip
```

Later refreshes: `tmsh modify sys file data-group spatium_blocks_file source-path file:/var/tmp/spatium_blocks.class`. Use it in an iRule with `[class match [IP::client_addr] equals spatium_blocks]`. Do not import an empty file into a data group that an iRule depends on without testing on your TMOS version: guard the cron script with `[ -s file ]` to keep the last good list when the feed is empty.

---

## Dashboard surface

When **any** integration toggle is on, the dashboard renders an **Integrations panel** below the service health strip with:

- One column per enabled integration (Kubernetes / Docker / Proxmox / Tailscale / NetBird / UniFi / Cloud / OPNsense / Palo Alto / Fortinet / Meraki), header linking to the full admin page.
- Per-row: status dot (green = synced recently, amber = stalled > 3× sync interval, red = `last_sync_error`, gray = disabled or never synced), name, endpoint, node / container count, humanized last-synced age.
- `last_sync_error` is exposed as the row tooltip so operators can triage without leaving the dashboard.

---

## Roadmap — additional integrations

Tier 1 status (tracked in [CLAUDE.md §Integration roadmap](https://github.com/spatiumnorth/spatiumddi/blob/main/CLAUDE.md)): **UniFi Network Application**, **OPNsense** and **NetBird** have shipped as read-only mirrors (gated by the `integrations.unifi` / `integrations.opnsense` / `integrations.netbird` feature modules); **pfSense** remains. All target the same homelab / SMB audience and fit the Kubernetes/Docker/Proxmox/Tailscale reconciler shape. See CLAUDE.md for per-integration scope notes.

The **enterprise-firewall family** has since shipped on the same reconciler shape — **Palo Alto PAN-OS / Panorama** (#605) plus **Fortinet FortiGate** and **Cisco Meraki MX** (#606, Phase 1), each with its own section above. Check Point and Cisco FTD / FMC are the remaining Phase 2 vendors.

**VMware vSphere** (#4740) has shipped on the same shape through the vSphere Automation REST API (vCenter 7.0 Update 2 or later; no SOAP, no `pyVmomi`), see [VMware vSphere](#vmware-vsphere-4740) below.

Tier 2 (narrower): MikroTik RouterOS 7, Incus / LXD, HashiCorp Nomad, NetBox one-shot import.

Tier 3 (cloud VPC family): AWS / Azure / GCP **shipped** (see [Cloud](#cloud-aws--azure--gcp) above). The token-only providers (Hetzner / DigitalOcean / Linode / Vultr) are reserved in the `CloudEndpoint` provider enum for a future phase.

**Explicit non-goals**: SNMP polling (tracked as a separate IPAM discovery line item), WireGuard raw config (no API).
