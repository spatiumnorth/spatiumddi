---
layout: default
title: Troubleshooting
---

# Troubleshooting

Recovery recipes for common incidents. Pages that cover a specific
feature (e.g. `docs/features/DHCP.md`) generally describe the *expected*
behaviour; this page covers what to do when something goes wrong.

---

## Recovering from an accidentally deleted DNS or DHCP server

**Symptom** — You deleted a managed DNS (`bind9`) or DHCP (`kea`) server
from the SpatiumDDI UI (or via the REST API) and it turned out to be one
of the real, running service containers rather than a stale row.

**What happened**

Deleting a server from the GUI takes the `dns_server` or `dhcp_server`
row out of the control plane database. A worker finishes that, and the
server is listed as **Removing…** until then. It does **not** touch the running
agent container. The agent still holds its cached JWT and agent-id on
disk under `/var/lib/spatium-dns-agent/` or
`/var/lib/spatium-dhcp-agent/` (cache layout is documented in
`CLAUDE.md` cross-cutting pattern #3).

**What the agent does automatically**

The agent will self-heal on its next poll. When the control plane
receives a request authenticated with a JWT that references a server row
that no longer exists it responds with **404**; the agent treats 401 *or*
404 as "bootstrap is invalid" and re-registers via its pre-shared key
(`DNS_AGENT_KEY` / `DHCP_AGENT_KEY`). A fresh server row appears in the
GUI within a heartbeat cycle (~30 s by default). A DHCP server is back
beside its old row; a DNS server once the old row is gone, which takes
minutes when it has a large query log.

**When the auto-recovery is enough** — just wait. No manual steps. This
holds only while agent approval is off (the default); see the approval
bullet below.

**When you need to intervene**

- *Agent approval is on* (`DNS_REQUIRE_AGENT_APPROVAL=true` /
  `DHCP_REQUIRE_AGENT_APPROVAL=true` on the control plane). The agent
  re-registers, but the new row comes back **pending approval** and
  the agent gets no config (its config poll answers
  `pending_approval`) until an operator approves it. Until then the
  control plane also stores nothing it reports (leases, logs, zone
  state); the agent keeps it and sends it after the approval. The DHCP
  leases already listed stay, with their IPAM rows and DNS records, even
  past their expiry, so a server that is never approved keeps them until
  you approve or delete it ([DHCP, leases of a waiting
  server](features/DHCP.md#leases-of-a-server-waiting-for-approval)).
  For DHCP use
  **Approve** on the server in the DHCP page (or
  `POST /api/v1/dhcp/servers/{id}/approve`). The DNS console has no Approve
  button, so approve a DNS server through the API:
  `POST /api/v1/dns/groups/{group_id}/servers/{server_id}/approve`.

- *The pre-shared key was rotated on the server.* The agent's bootstrap
  request will be rejected. The agent needs the new key in its
  environment, and how that gets there depends on the deployment:

  - **Docker Compose.** Set the new value in `.env` (`DNS_AGENT_KEY` /
    `DHCP_AGENT_KEY`, the same values the api container has) and
    **recreate** the agent. `docker compose restart` reuses the
    environment the container was created with, so it would keep the old
    key:

    ```bash
    docker compose up -d dns-bind9
    # or
    docker compose up -d dhcp-kea
    ```

    On the DHCP container the variable is `SPATIUM_AGENT_KEY`; the
    compose file fills it from the host's `DHCP_AGENT_KEY`.
  - **Standalone agent files** (`docker-compose.agent-dhcp.yml`): the host
    variable is `SPATIUM_AGENT_KEY` itself; set it and run
    `docker compose -f docker-compose.agent-dhcp.yml up -d`.
  - **Appliance.** The supervisor delivers the agent keys with the role
    assignment; there is no key to edit on the host. The control plane's
    keys are the source; after changing them, the supervisor hands the
    new values to the service containers on its next role assignment.
  - **Kubernetes (Helm).** Update `dnsAgents.agentKey` /
    `dhcpAgents.agentKey` (the `value`, or the Secret named by
    `existingSecret`, keys `DNS_AGENT_KEY` / `SPATIUM_AGENT_KEY`), then
    `helm upgrade` the release and restart the agent pods so they read it.

- *Auto-recovery appears stuck.* Force a clean re-bootstrap by wiping
  the cached credentials and restarting the container. The config cache
  is kept (so service keeps serving from last-known-good while the
  bootstrap runs) — only the identity files are removed:

  ```bash
  docker compose exec dns-bind9 sh -c \
      'rm -f /var/lib/spatium-dns-agent/agent_token.jwt \
             /var/lib/spatium-dns-agent/agent-id'
  docker compose restart dns-bind9
  ```

  Substitute `dhcp-kea` and `/var/lib/spatium-dhcp-agent/` for the DHCP
  side. You do **not** need to recreate the container — removing the two
  identity files is enough.
  The agent then has a new identity: the control plane lets it register
  once the old one has been silent for a minute, and the agent retries by
  itself until then (a `409` in its log for up to about 90 seconds).

- *You want to start over from scratch.* Destroy the container and its
  volumes. This also clears the local config cache, so the agent will
  only come back online once the control plane is reachable.

  ```bash
  docker compose rm -sf dns-bind9
  docker volume rm spatiumddi_dns_bind9_state spatiumddi_dns_bind9_cache
  docker compose --profile dns up -d dns-bind9
  ```

**What doesn't come back automatically**

The re-bootstrapped server row inherits the agent's environment
variables (`SERVER_NAME`, `AGENT_GROUP`, `AGENT_ROLES` for the DNS
agent; `SPATIUM_SERVER_NAME` and its siblings for the DHCP agent), **not** any
settings that had been edited in the GUI. Notes, credentials for Path B
drivers, per-server overrides, or TSIG keys that were rotated via the
UI all need to be re-applied on the new row.

Zones and records attached to a DNS server group, and DHCP scopes /
pools attached via `subnet_id`, are *not* lost — they live on the group
and subnet rows, not on the individual server. Deleting + recreating the
server just re-attaches the running agent to the same group config
(once approved, if agent approval is on).

---

## DHCP server (Kea) doesn't respond to DISCOVER

**Symptom** — A client on the same L2 segment as the Kea server gets no
lease. Wireshark on the client shows the `DHCPDISCOVER` going out as a
broadcast, but no `DHCPOFFER` comes back. Static-IP connectivity between
the client and the server works fine, and the Kea service shows a green
**`healthy`** chip in the Fleet → Service health panel.

**Key point first** — the `healthy` chip only means the Kea *process is
up*. It does **not** mean Kea will answer for your client's subnet. There
are exactly two ways a DISCOVER ends in silence on an otherwise-healthy
server:

- **(A) The DISCOVER never reaches the Kea socket** — the broadcast is
  dropped before Kea sees it (host firewall, or the container isn't on
  the host NIC).
- **(B) Kea hears it but drops it** — no configured `subnet4` matches the
  interface the packet arrived on, or the matched subnet has no usable
  pool. Kea logs this and moves on; nothing goes on the wire.

For a first-time setup, **(B) is by far the most common.**

### No leases after a power cut or a late link

Kea skips an interface that has no link when it loads its configuration. Its
log says `the interface <name> is not running` (or `is down`). Releases before
1.1.1 never open that socket later: once the link is up, restart the DHCP pod
or container (on an appliance, `sudo k3s kubectl delete pod -n <ns> <kea-pod>`;
with compose, `docker compose restart dhcp-kea`). From 1.1.1 the agent has Kea
open it, about 10 seconds after the link is back.

### Split (A) from (B) in two minutes

Run these on the appliance host (SSH as `admin`, or F1-login at the
console):

```bash
# 1. Does the broadcast actually arrive on the host NIC?
sudo tcpdump -ni any -v 'port 67 or port 68'
#    …then release/renew DHCP on the client.

# 2. Watch Kea react in real time (k3s appliance):
sudo k3s kubectl get pods -A | grep kea          # find pod + namespace
sudo k3s kubectl logs -n <ns> <kea-pod> -f
#    …on docker-compose installs: docker compose logs -f dhcp-kea
```

Read the result:

| tcpdump shows DISCOVER | Kea log | Conclusion |
|---|---|---|
| yes | logs DISCOVER, no OFFER (often `DHCP4_SUBNET_SELECTION_FAILED` / "no subnet selected") | **(B)** — subnet/scope mismatch. Most common. |
| yes | logs nothing | **(A)** — the packet reaches the host but not the Kea socket: the group is in **Relay-only (udp)** socket mode, or the firewall is dropping it. |
| no  | — | The broadcast isn't reaching the appliance VM at all (vSwitch port-group / VLAN). |

### Fixing (B) — scope/subnet mismatch (most common)

Kea selects a subnet for a broadcast (non-relayed) client by matching the
**receiving interface's own IP** against the configured `subnet4` ranges.
So if the appliance's NIC on that segment is `192.168.0.x/24` but your
DHCP scope was created for a different network, Kea silently ignores the
DISCOVER. Verify, in order:

- Run `ip -4 addr` on the appliance and note its IP on the client-facing
  interface.
- In the UI, confirm a **DHCP scope exists whose subnet CIDR contains
  that address**.
- The scope is **active** — inactive scopes are dropped from the agent's
  config bundle entirely.
- The scope is **IPv4** and has at least one **dynamic pool range** — a
  scope with no pool has nothing to offer.
- The scope is attached to the **same DHCP server group** as this Kea
  server. SpatiumDDI's DHCP model is group-centric (scopes / pools /
  statics live on the server group); only **active IPv4 scopes attached
  to that group** render into Kea's `subnet4`. If none qualify, Kea
  renders `subnet4: []` and answers nobody.

Confirm what Kea actually received by reading the agent's last-rendered
config (this is the source of truth for what the running Kea is using):

```bash
# k3s appliance:
sudo k3s kubectl exec -n <ns> <kea-pod> -- \
    cat /var/lib/spatium-dhcp-agent/rendered/kea-dhcp4.json | grep -A4 subnet4
# docker-compose:
docker compose exec dhcp-kea \
    cat /var/lib/spatium-dhcp-agent/rendered/kea-dhcp4.json | grep -A4 subnet4
```

An empty `"subnet4": []` confirms (B): no active IPv4 scope is reaching
the agent. Activate the scope / attach it to the right group / add a
pool, then the bundle ETag shifts and the agent re-renders within a
heartbeat. (The DHCP Activity tab on the **Logs** page surfaces the same
Kea log lines if you'd rather stay in the UI.)

### Fixing (A) — packet reaches the host but not Kea

Two causes; check the socket mode first.

**Socket mode (#365).** A directly-attached client can only be heard when
Kea's Dhcp4 daemon uses **raw** (AF_PACKET) sockets — UDP sockets are
relay-only and silently miss the broadcast. The DHCP **server group**
carries a *Client reachability* setting that controls this:

- **Directly attached / mixed** → `dhcp-socket-type: raw` (the default
  since #365). Hears broadcast DISCOVERs *and* relayed traffic.
- **Relay-only** → `dhcp-socket-type: udp`. Cannot receive direct L2
  broadcasts.

If the server is on the same LAN as its clients, the group must be
**Directly attached** (DHCP → the server group → Edit → *Client
reachability*). Confirm what's actually rendered:

```bash
# k3s appliance:
sudo k3s kubectl exec -n <ns> <kea-pod> -- \
    cat /var/lib/spatium-dhcp-agent/rendered/kea-dhcp4.json | grep socket-type
# docker-compose:
docker compose exec dhcp-kea \
    cat /var/lib/spatium-dhcp-agent/rendered/kea-dhcp4.json | grep socket-type
```

`"dhcp-socket-type": "udp"` on a direct-attached LAN is the problem —
switch the group to *Directly attached*; the agent re-renders within a
heartbeat. (Raw sockets need the `NET_RAW` capability, which the
appliance DaemonSet and the shipped compose files grant.)

> Installs predating #365 hardcoded `udp` and had no knob — that was the
> original bug. Upgraded installs default to `direct` (raw), so this is
> only a live cause if the group was deliberately set to Relay-only.

**Firewall.** UDP sockets are also subject to the host's nftables INPUT
chain (raw sockets bypass it). The DHCP role opens UDP **67 + 68**, and
**547** for DHCPv6 (#1139). DHCPv6 has no raw-socket mode, so every v6
packet goes through this chain. Confirm the rules are present and
haven't drifted:

```bash
sudo nft list chain inet filter input | grep -E 'dport (67|68|547)'
```

You should see `udp dport 67 accept`, `udp dport 68 accept` and
`udp dport 547 accept`. If they're missing, the per-role firewall didn't
apply. Re-saving the DHCP role assignment in **Fleet** re-renders the
drop-in.

**Relayed DHCPv6 gets no answer.** A relay sends its Relay-Forward to the
server's *global* IPv6 address, and kea-dhcp6 needs a unicast socket on
that address (#1140). The agent adds one for every stable global address
on the host. Confirm the socket exists:

```bash
ss -ulpn6 | grep 547
```

You should see the global address, not only `fe80::…%iface` and
`ff02::1:2`. If it's missing, check that the address is on the host and not
temporary, deprecated or still tentative (`ip -6 addr`). The agent re-reads
the addresses on every sync loop, about every 30 s, and logs
`dhcp6_unicast_addresses_changed` when it re-renders.

### Networking sanity check

On the k3s appliance the Kea DaemonSet runs with `hostNetwork: true` so
it sees broadcasts on the host NIC directly. On docker-compose the DHCP
container must use **host networking** (`DHCP_NETWORK_MODE=host`, the
default for supervisor-managed appliances) — a bridged/NAT network will
not receive the L2 broadcast. If tcpdump on the host shows the DISCOVER
but `kubectl exec … -- ip addr` / `docker compose exec dhcp-kea ip addr`
shows the container is *not* on the host's interfaces, the container is
on the wrong network.

---

## The DHCP container keeps restarting over a damaged lease file

A power cut can leave zero bytes in a file Kea was writing. Kea refuses to
start when the first line of a lease file it reads is not the CSV header.

**What the container does by itself.** Before every start of a daemon it
checks `kea-leases4.csv` (or `6`; with `KEA_LEASE_FILE` set, that file and
the DHCPv6 one beside it, such as `dhcp.csv` and `dhcp-v6.csv`) and the files Kea reads beside it (`.2`,
`.1`, `.completed`, `.pid`). A lease file whose header Kea would refuse is
kept as `<name>.damaged-<time>` (at most three per file) and rewritten from
its whole rows. A file with a good header is not rewritten. The container log
has `kea_lease_file_repaired` with the rows kept and dropped, and the audit log
has `dhcp.agent.lease_file_repaired` for the server.

A live file that does not end in a newline, which is how a power cut's zero
bytes leave it, gets one (`kea_lease_file_line_ended`). Without it Kea wrote
its next lease on the same line and discarded it at the following start. Kea
keeps reporting the line of zeros as a discarded row until the next lease-file
cleanup, which is expected.

Kea itself never syncs these files. The DHCP agent does it (every 5 seconds,
and at once after a lease-file cleanup), and keeps the last synced `.2` and
live file under `<name>.kept`, so a power cut takes the last few seconds of
leases rather than every lease. `kea_lease_file_restored` at a start means a
cut took a cleanup's result and the kept files were put back. See
[Lease files and power cuts](features/DHCP.md#4f-lease-files-and-power-cuts-6347).
`kea_lease_file_sync_failed` in the container log means it cannot: check the
disk under `/var/lib/kea`.

**What can be lost.** Rows that stood in the damaged part are gone, unless an
older copy (`.2`, `.1`) holds the lease. Clients keep their address and get it
back when they renew, but until then Kea can offer it to another client. After
a repair that kept few rows, or after `kea_lease_file_empty`, watch for address
conflicts until the lease time has passed once. A static reservation is not
affected: it comes from the configuration, not from the lease file.

**If it still restarts.** The server shows as not serving (`kea_crash_loop` as
the daemon reason, and the `agent_daemon_degraded` alert after five minutes).
Read Kea's own error in the container log. To get a lease file out of the way
by hand, stop the container and rename the file on its volume; the next start
reads what is left:

```bash
# Docker Compose (the volume is <project>_dhcp_kea_leases)
docker compose stop dhcp-kea
docker run --rm -v <project>_dhcp_kea_leases:/l alpine mv /l/kea-leases4.csv /l/kea-leases4.csv.bad
docker compose start dhcp-kea
```

On the appliance the directory is
`/var/lib/spatiumddi/agents/dhcp-kea/leases` on the node. To bring rows back
from a `.damaged-…` copy, stop the container first and append the rows (not
the damaged lines) under the header of the live file.

## Resetting the admin password

**Symptom:** no superadmin can sign in: a lost password or second factor, a
locked or disabled account, a removed superadmin right, a deleted `admin`.
(While another superadmin can sign in, use the **Users** page instead.)

One command in the api image makes one **local** superadmin able to sign in
again. It needs a shell on the host or access to the cluster, and the database.
The api itself may be down.

**Docker Compose**, in a terminal (it asks for the new password twice, without
showing it):

```bash
docker compose exec api python -m app.core.recover_admin --username admin
```

**Docker Compose without a terminal** (a script, a pipe). `-T` is required, or
`exec` stops with *cannot attach stdin to a TTY-enabled container*:

```bash
docker compose exec -T api python -m app.core.recover_admin --username admin --generate-password
# or give the password on standard input:
docker compose exec -T api python -m app.core.recover_admin --username admin --password-stdin < password.txt
```

With `-T`, Ctrl-C ends only your side: the command goes on in the container
and may still repair the account. Running it again does no harm.

If the api container is not running, use
`docker compose run --rm api python -m app.core.recover_admin …` instead of
`exec`.

**Appliance**, on the console or over SSH:

```bash
sudo k3s kubectl -n spatium exec -it deploy/spatium-control-spatiumddi-api -c api -- \
  python -m app.core.recover_admin --username admin
```

**Kubernetes / Helm.** The Deployment is `<release>-spatiumddi-api` (only
`<release>-api` when the release name contains `spatiumddi`):

```bash
kubectl -n <namespace> exec -it deploy/<release>-spatiumddi-api -c api -- \
  python -m app.core.recover_admin --username admin
```

**When no api pod runs**, on the appliance or on Kubernetes, use the worker's
pod, which has the same image: `deploy/spatium-control-spatiumddi-worker` on the
appliance, `deploy/<release>-spatiumddi-worker` elsewhere, both without `-c api`.

What it does to the account, in one step:

- sets the new password, which must be changed at the next sign-in. The
  password policy applies; the password history is not consulted, as for a
  reset on the Users page;
- enables the account, makes it superadmin, lifts the lockout and the sign-in
  throttle for the name;
- removes the second factor and the recovery codes, also when they can no
  longer be decrypted;
- ends the account's open sessions. Its API tokens are kept, and work again once
  you have changed the new password at the sign-in; until then they answer 403.
  They are revoked if you add `--revoke-api-tokens`, or if the account was
  disabled;
- writes a `user.recovered` row to the audit log.

Other cases:

- **Which account?** Run the command without `--username` to list the local
  superadmins. Names are compared as the sign-in form compares them, letter
  case and spaces included.
- **No such account** (`admin` was deleted, or renamed): add `--create`, and
  `--email` if you want one.
- **A directory account** (LDAP, OIDC, SAML, RADIUS, TACACS+) is refused.
  Repair it in the directory, or make a separate local superadmin with
  `--username <new name> --create`.
- **The database is unreachable, or its schema does not match the image:** the
  command says so and changes nothing. Start PostgreSQL, or run the
  migrations, first.

### Resetting a second factor on the host

For an account whose authenticator is lost, or whose stored second factor can
no longer be read, when no other superadmin can sign in to use *Reset second
factor* on the Users page. It removes the authenticator and the recovery codes;
the password is unchanged. Replace `admin` with the account's user name. On an
appliance, use
`sudo k3s kubectl -n spatium exec -i deploy/spatium-control-spatiumddi-api -- python -`
in place of `docker compose exec -T api python -`.

```bash
docker compose exec -T api python - <<'EOF'
import asyncio
from sqlalchemy import select
import app.models  # noqa: F401
from app.db import AsyncSessionLocal
from app.models.auth import User
from app.services.mfa import reset_second_factor
async def reset():
    async with AsyncSessionLocal() as db:
        user = (await db.execute(select(User).where(User.username == "admin"))).scalar_one()
        reset_second_factor(user)
        await db.commit()
        print("second factor removed for", user.username)
asyncio.run(reset())
EOF
```

---

## Subnet delete is refused

**Symptom** — A **permanent** subnet delete
(`DELETE /api/v1/ipam/subnets/{id}?permanent=true`) returns `409 Conflict`
with a body like *"Subnet is not empty: N allocated IP addresses,
M DHCP scopes. Delete the contents first, or retry with force=true to
cascade."*

This is deliberate. A non-empty permanent delete used to cascade silently
and wipe IPAM rows + DHCP scopes out from under running services. Note the
**default** `DELETE /api/v1/ipam/subnets/{id}` (no `permanent`) is now a
*soft*-delete — it never refuses, and the subnet (and its DHCP scopes)
stays restorable from `/admin/trash`. The non-empty check only guards the
permanent (hard) delete path, which refuses unless you either:

- Remove the contents first (unassign every non-system IP, detach any
  DHCP scopes), then retry; or
- Opt into the cascade by appending `?force=true` to the request. The
  same pre-delete cleanup still runs — agentless Windows DHCP gets a
  WinRM remove-scope, agent-based Kea gets its bundle ETag bumped — so
  no lease is orphaned on a running server.

Two refusals are not cleared by either of those:

- **Only a superadmin can delete permanently.** Anyone else gets `403`,
  whatever the subnet holds.
- **An E911 location binding blocks the delete, `force` or not.** If a
  binding points at the subnet, or at any address in it, the delete is
  refused with its own `409` that `?force=true` never skips. Remove the
  binding first (Network, E911, Bindings), then retry.

System placeholder rows (the `.0` network and `.255` broadcast, and the reserved
"Gateway" row while it is still untouched) and
DHCP-lease mirrored rows (`auto_from_lease=True`) do **not** count as
blockers — they're cleaned up automatically on delete.

---

## An IP address is owned by two integrations

**Symptom** — An address that two integrations both see (a host that is a
UniFi client *and* an OPNsense DHCP lease, a VM's LAN IP seen by Proxmox and
UniFi, a macvlan container seen by Docker and UniFi) stopped updating: its
hostname or MAC is stale, or it stayed in IPAM after the host went away.

Before #1135 an integration mirror could claim an address another
integration already owned. The claim also set `user_modified_at`, which
marks a row as edited by hand, so from then on neither integration updated
it, neither deleted it when the host disappeared, and deleting either
integration's target deleted the row. New claims are now refused with the
warning *"owned by another integration; not claiming"*, but rows claimed
before the upgrade stay as they are. They aren't cleaned up automatically,
because a claim's `user_modified_at` can't be told apart from a real
operator edit, and clearing it would let an integration overwrite edits
someone made by hand.

**Find them** (any `psql` session on the SpatiumDDI database; on Docker
Compose, `docker compose exec -T postgres psql -U spatiumddi spatiumddi`):

```sql
SELECT a.id, a.address, a.hostname, a.user_modified_at,
       concat_ws(', ',
         CASE WHEN a.kubernetes_cluster_id IS NOT NULL THEN 'kubernetes' END,
         CASE WHEN a.docker_host_id IS NOT NULL THEN 'docker' END,
         CASE WHEN a.proxmox_node_id IS NOT NULL THEN 'proxmox' END,
         CASE WHEN a.tailscale_tenant_id IS NOT NULL THEN 'tailscale' END,
         CASE WHEN a.unifi_controller_id IS NOT NULL THEN 'unifi' END,
         CASE WHEN a.cloud_endpoint_id IS NOT NULL THEN 'cloud' END,
         CASE WHEN a.opnsense_router_id IS NOT NULL THEN 'opnsense' END,
         CASE WHEN a.netbird_instance_id IS NOT NULL THEN 'netbird' END,
         CASE WHEN a.panos_firewall_id IS NOT NULL THEN 'paloalto' END,
         CASE WHEN a.fortinet_firewall_id IS NOT NULL THEN 'fortinet' END,
         CASE WHEN a.meraki_org_id IS NOT NULL THEN 'meraki' END
       ) AS owned_by
FROM ip_address a
WHERE num_nonnulls(
        a.kubernetes_cluster_id, a.docker_host_id, a.proxmox_node_id,
        a.tailscale_tenant_id, a.unifi_controller_id, a.cloud_endpoint_id,
        a.opnsense_router_id, a.netbird_instance_id, a.panos_firewall_id,
        a.fortinet_firewall_id, a.meraki_org_id) >= 2
ORDER BY a.address;
```

**Fix one** — Decide which integration should own the address: usually the
one that hands it out, such as the DHCP server for a LAN lease. Clear the
other integration's column. If nobody has edited the row by hand, clear
`user_modified_at` as well, so the remaining integration keeps it current
again:

```sql
-- e.g. keep OPNsense, drop the UniFi claim
UPDATE ip_address
SET unifi_controller_id = NULL, user_modified_at = NULL
WHERE id = '<id from the query>';
```

Leave `user_modified_at` alone if someone did edit the row, or their
hostname, description and MAC will be overwritten on the next sync. Edits
made in SQL bypass the audit log.

---

## An integration took IP addresses from another IP space

**Symptom** — Hand-allocated addresses disappeared from one IP space after
an integration (UniFi, Docker, Kubernetes, Proxmox, Tailscale, NetBird or
Cloud) was pointed at a *different* space covering the same range. Trying
to allocate a missing address again says it is already allocated, and the
address shows up in the integration's space instead. A Sync DNS on the
original subnet may also offer to delete many DNS records.

**What happened** — Before #2577 those seven reconcilers looked existing
addresses up across **every** IP space instead of only their own. When an
integration saw an address that an operator had allocated in another space,
it adopted that row: it set the integration's ownership column, stamped
`user_modified_at`, and moved the row into the integration's own space.
The row's DNS records moved with it. Later passes could delete the row
outright (a duplicate in the target subnet, or the host leaving the
integration's view), and deleting the integration's target or its space
deleted every row it had taken. A deleted row leaves its auto-generated DNS
records behind with no address, which is what Sync DNS then offers to
delete.

Upgrading stops it: every reconciler now only reads, adopts, moves, dedupes
and deletes rows inside its target's own space. Nothing already moved is put
back automatically, because the row's original subnet was never recorded,
and a wrong guess would move it a second time.

One kind of damage does repair itself. An operator row the old build
claimed but never managed to move still sits in its home space carrying the
integration's column. On the first sync after the upgrade the integration
**releases** everything it owns outside its own space: it clears its column
on such a row and leaves the row where it is, `user_modified_at` included.
It only ever deletes a row it can show is a pure mirror row of its own
(created after the integration, never edited or audited by a person, no
DHCP reservation, no other owner); when in doubt it un-claims. The same
release is what happens when you change an integration's IP space on
purpose. The sync warnings say what was released.

**Before anything else** — Upgrade first, so the integration stops moving
rows while you repair them. If the integration is still pointed at an
overlapping space, leave it running: it no longer touches the other space.
Do **not** commit DNS deletions from Sync DNS on an affected subnet until
the rows are back; those records are what you will be restoring.

### Find the rows it moved

As a superadmin, call the read-only report:

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://<spatiumddi>/api/v1/ipam/integration-space-audit" | jq .
```

or ask the Operator Copilot to run `find_cross_space_integration_adoptions`.
Each row lists the address, the integration and target that own it now, the
subnet and space it sits in now, and:

- `evidence` — why it is suspected. `operator_create_audit` means someone
  created it through IPAM (`created_by` names them).
  `created_before_target` means the row is older than the integration
  target, which an integration-created row can't be.
  `outside_target_space` means it carries the integration's column but sits
  outside the integration's space; the integration's next sync releases it
  (see above), so these only show up until then.
  `dhcp_reservation_in_other_space` means a DHCP reservation linked to the
  row belongs to a scope in another space: it was made there.
  `predates_its_space_subnets` means the row is older than every subnet of
  its current space that contains it, while a subnet in another space that
  contains it is older than the row. A row can't be created before its
  subnet, so it was moved in. (A subnet split in its own space can produce
  this too, so it is evidence, not proof.)
- `likely_cross_space` — the row has operator-origin evidence AND one of
  the last two pieces of evidence that it lived in another space. These are
  the rows to repair.
- `needs_review` — the row has operator-origin evidence and some subnet in
  another space contains its address, but nothing shows it ever lived
  there. That is exactly what an ordinary adoption in the integration's
  **own** space looks like whenever the range also exists in another space,
  so do not move these on the report's word: confirm with whoever owns the
  address first. A row the old build stole after the integration was set
  up, and without a DHCP reservation, also lands here — which is why they
  are listed at all.
- `home_candidates` — the subnets in other spaces that contain the address,
  and `address_free`, whether nothing holds that address there now. The
  one with `address_free: true` in the space the address went missing from
  is almost always where the row came from.

`?include_same_space=true` also lists operator rows an integration adopted
inside its own space whose address exists in no other space. That is
normal, documented adoption, not this bug. `truncated: true` means more
rows matched than `limit` returned; raise `limit` (up to 5000).

### Put a row back

For each `likely_cross_space` row — and each `needs_review` row its owner
confirms came from another space — confirm the home subnet with whoever
owns the address, then move it back and release the integration's claim.
Use the column for the integration the report names (`unifi_controller_id`,
`docker_host_id`, `kubernetes_cluster_id`, `proxmox_node_id`,
`tailscale_tenant_id`, `netbird_instance_id`, `cloud_endpoint_id`):

```sql
BEGIN;
UPDATE ip_address
SET subnet_id = '<home_candidates[].subnet_id>',
    unifi_controller_id = NULL
WHERE id = '<ip_address_id>';
COMMIT;
```

Keep `user_modified_at` as it is: the row holds an operator's hostname,
description and MAC, and clearing it would let some later integration
overwrite them. If the `UPDATE` fails on `uq_ip_address_subnet_address`,
something now holds the address in the home subnet; decide which of the two
to keep before going further. Subnet and block utilization counters correct
themselves within the hour (the `recount_ipam_utilization` sweep). Edits
made in SQL bypass the audit log, so note what you changed.

Once the row is back, the integration creates its own row for the address
in its own space on its next sync. Then run **Sync DNS** on the home subnet
and confirm the address's records are reported in sync.

### Rows that were already deleted

The report can only find rows that still exist. A row the integration
deleted, or that went with a deleted integration target or space, is gone,
but its IPAM create audit row is not. This lists addresses created through
IPAM that no longer exist and were not deleted through IPAM:

```sql
SELECT c.timestamp, c.user_display_name, c.resource_display AS address,
       c.new_value
FROM audit_log c
WHERE c.resource_type = 'ip_address' AND c.action = 'create'
  AND c.resource_display NOT LIKE 'profile\_scan %'
  AND NOT EXISTS (SELECT 1 FROM ip_address a WHERE a.id::text = c.resource_id)
  AND NOT EXISTS (SELECT 1 FROM audit_log d
                  WHERE d.resource_type = 'ip_address' AND d.action = 'delete'
                    AND d.resource_id = c.resource_id)
ORDER BY c.timestamp;
```

This also lists rows removed by deleting their subnet, block or space,
which writes no per-address audit row, so read it next to what you know was
deleted on purpose. `new_value` carries what was typed at creation
(hostname, description, status, MAC); later edits are in `update` rows for
the same `resource_id`. Re-create the ones you want through IPAM. Their
orphaned DNS records stay where they are until Sync DNS on the subnet
reports them, so re-create the address before committing any deletions.

---

## A Postgres standby is `lost` and never rejoins (CNPG)

With no WAL archive, WAL lives only in each instance's `pg_wal`. The Cluster caps
what a replication slot may hold back (`max_slot_wal_keep_size: 3GB`, #2317), so
a standby that falls further behind than that loses its slot (`wal_status =
lost`) and can never catch up by streaming. A former primary whose `pg_rewind`
needs WAL that is gone loops the same way. CNPG retries both for ever, and the
cluster-health database row reads `degraded` (`readyInstances` below `instances`).
A rolling upgrade is refused for as long: `database_copies` in its pre-flight list
names the copy (#7069).

A copy can also be stuck while its slot reads `reserved` and its pod is Ready:
after all nodes were down, two copies may each have been promoted to the same
timeline number at different points (#7044). The cluster-health row then names
the copy as `not streaming`, and its log repeats `invalid resource manager ID`
or `invalid record length` at one position. To confirm it, compare the history
file of the highest number in that copy's `pg_wal` with the primary's file of
the same name; different switch points mean the copy can never follow. The same
switch points do not prove that it can: two copies that were promoted from the
very same position hold identical files. A copy that stays `not streaming` with
such a loop is rebuilt by hand:

```bash
kubectl -n spatium exec <cluster>-<n> -c postgres -- ls /var/lib/postgresql/data/pgdata/pg_wal
kubectl -n spatium exec <cluster>-<n> -c postgres -- cat /var/lib/postgresql/data/pgdata/pg_wal/<timeline>.history
kubectl -n spatium get cluster <cluster> -o jsonpath='{.status.currentPrimary}'
# then the same cat on that pod
```

On the appliance the seed supervisor re-clones such a copy by itself once it has
looped for 10 minutes (see APPLIANCE.md, "WAL retention and stuck instances").
If it has not, or elsewhere, rebuild that one instance from the primary. Only the
copy that is named, never the primary:

```bash
# <n> is the stuck instance's number, not the primary's. Delete its PVC, then
# its pod. --wait=false, because the claim is only removed once the pod that
# uses it is gone.
kubectl -n spatium delete pvc <cluster>-<n> --wait=false
kubectl -n spatium delete pod <cluster>-<n>
```

Where CNPG's kubectl plugin is installed (it is not on the appliance), this does
the same. kubectl takes no option before the name of a plugin, so the namespace
stands at the end:

```bash
kubectl cnpg destroy <cluster> <n> -n <namespace>
```

CNPG joins a fresh copy from the primary. Do one instance at a time and wait for it
to be Ready.

## The database does not come back on a node that reboots while another one is lost (CNPG)

A control-plane node is gone and the other two work on. Then one of them reboots,
as in an upgrade. It comes back without its copy of the database, and once the
second one has rebooted too there is no database at all: the web UI loads and
sign-in answers 502 or 503.

No node has to be lost for it. A demote that failed after its reset (#6399) leaves
the member's old Node in the cluster, `NotReady`, with a database pod on it. The
seed then holds the only copy that runs, and one reboot of the seed is enough.

CloudNativePG starts no copy while one of the database's pods is on its way out or
waits for a node. The pod on a lost node is one of the two for as long as the node
is away:

```bash
kubectl get nodes                             # one node NotReady
kubectl -n spatium get pods -o wide -l cnpg.io/cluster=spatium-control-spatiumddi-postgresql
# Terminating on that node, or Pending without a node, and a live node has no pod
kubectl -n spatium get cluster spatium-control-spatiumddi-postgresql \
  -o jsonpath='{.status.currentPrimary}{" / "}{.status.phase}{"\n"}'
# Waiting for the instances to become active
```

On an appliance the supervisor sees to this by itself (#6562). Once the node has
been `NotReady` for five minutes and a live node waits for its copy, it sets the
lost copy aside (`supervisor.postgres.lost_copy_set_aside`), and the others start.
No copy is deleted. When the node has been back for a minute, the copy starts again
on its own volume (`supervisor.postgres.copy_taken_back`) and catches up. One that was
still being made when its node was lost was never finished: its volume claim is deleted
then, and the operator makes the copy anew (`supervisor.postgres.half_made_copy_deleted`).

To do the same by hand, on an older release or on your own Kubernetes:

```bash
N=spatium-control-spatiumddi-postgresql-<n>   # the copy on the lost node
kubectl -n spatium annotate pvc $N --overwrite \
  cnpg.io/pvcStatus=detached spatiumddi.org/set-aside=ready
kubectl -n spatium patch pod $N --type=merge -p '{"metadata":{"ownerReferences":null}}'
# Only if that pod reads Pending, without a node: delete it instead.
```

And once the node is back and that pod is gone:

```bash
kubectl -n spatium annotate pvc $N --overwrite \
  cnpg.io/pvcStatus=ready spatiumddi.org/set-aside-
```

If `cnpg.io/pvcStatus` on that claim read `initializing` at the start, the copy was still
being made. Delete the Job `$N-join` as well then. Once the node is back and no pod uses
the claim, delete the claim instead of marking it `ready`.

- **Do not remove the pod by force and leave it at that.** The operator makes it
  again, it waits for the lost node, and the copies with a higher number than its
  own still do not start.
- **Do not delete the volume claim.** The operator then makes a new copy, and
  starts no other one until a node is free for it.
- **Not while the lost copy is the primary** (the name in front of the phase
  above). As long as another copy runs, the operator makes that one the primary by
  itself, in about a minute and a half. If none runs, bring the lost node back: its
  copy is the one with all the data. The supervisor leaves this to you and says so
  (`supervisor.postgres.live_copy_waits`, with the reason in `error`; it logs the
  same event once when the Kubernetes API does not answer).
- **When the node does not come back**, use **Replace** in Fleet. The replacement gets
  a copy of its own, and the lost copy's volume claim goes then. Until the replacement
  is there, the console says that the copy is not made yet, and the other nodes can be
  rebooted. **On a version before 1.1.2 reboot or upgrade none of them** before
  the database row has all its copies (3 of 3 on three nodes): the new copy is then
  made on the node that reboots (#6609). See the next section.

### A node has two copies of the database

The database row on **Cluster → Overview** reads 2/3, and below it stands for example:

> spatium-control-spatiumddi-postgresql-3 (member-1) is kept aside: its node runs
> spatium-control-spatiumddi-postgresql-2.

The `postgres_instance_unhealthy` alert says the same.

**How it comes to this (#6609).** After a **Replace** the operator makes a new copy of
the database. Before 1.1.2 it did so on the next live node that rebooted, if the
replacement had no copy by then. That node has a copy already, and runs only one of the
two. The other one keeps the data of the moment when it last ran, or was made. After
another reboot it could start in place of the first one, and if no copy ran elsewhere
then, it became the primary: everything written since was gone.

**What the supervisor does.** It keeps the copy that waits aside: that one is not started
any more, so a node that reboots gets the copy back that ran there last. It deletes
nothing, because only the data shows which of the two is newer. Until you have decided,
no new copy is made, also when the replacement is there.

**1. Look whether something is missing.** The audit log in the console has to go on
without a hole from the **Replace** until now, with the promotion of the replacement in
it if there was one.

**2. Nothing is missing:** the copy that is kept aside is not needed. Delete its claim,
once a node without a copy is there. Until then it does no harm: if a replacement is
still to come, let it join first.

```bash
P=spatium-control-spatiumddi-postgresql
kubectl -n spatium delete pvc $P-3   # the one that the console names
```

The operator makes a new copy on the node that has none.

**3. Something is missing,** or Fleet shows the replacement as `left` while its node is
in the cluster: the database runs on old data, and the copy that is kept aside has what
is missing, up to the last reboot of its node. Do not delete it, and do not reboot, demote
or replace that node. That copy can be made the primary again. What was written since the loss is not in
it, and goes into a file first. The database, and with it sign-in, is away for about half
a minute:

```bash
NEW=$P-3      # the one that is kept aside
OLD=$P-2      # the one that runs on the same node
THIRD=$P-1    # the one on the other node: it went back to the old data as well

# What was written since the loss, into a file that only root can read: it is the
# whole database, password hashes and stored credentials included.
( umask 077; kubectl -n spatium exec $OLD -c postgres -- \
    pg_dump -U postgres -Fc spatiumddi > /var/tmp/since-the-loss.dump )

# The operator waits, NEW takes the place of the two others, the operator goes on.
kubectl -n spatium annotate cluster.postgresql.cnpg.io $P --overwrite cnpg.io/reconciliationLoop=disabled
kubectl -n spatium annotate pvc $OLD $THIRD --overwrite cnpg.io/pvcStatus=detached
kubectl -n spatium annotate pvc $NEW --overwrite cnpg.io/pvcStatus=ready spatiumddi.org/stays-aside-
kubectl -n spatium patch cluster.postgresql.cnpg.io $P --subresource=status --type=merge \
  -p "{\"status\":{\"currentPrimary\":\"$NEW\",\"targetPrimary\":\"$NEW\"}}"
kubectl -n spatium delete job $OLD-join --ignore-not-found
kubectl -n spatium delete pod $OLD $THIRD
kubectl -n spatium annotate cluster.postgresql.cnpg.io $P cnpg.io/reconciliationLoop-

# Look, before anything is deleted: does it run, and is the newer data there?
kubectl -n spatium get pod $NEW
kubectl -n spatium exec $NEW -c postgres -- psql -U postgres -d spatiumddi -c 'select max(timestamp) from audit_log'

# Only then: the other two are made anew from it, one after the other.
kubectl -n spatium delete pvc $OLD $THIRD
```

Delete `/var/tmp/since-the-loss.dump` as soon as you have what you need from it.

**On a version before 1.1.2** nothing is set aside: one of the two pods stays `Pending`,
also once every node is Ready. Reboot no control-plane node then, **and do not upgrade
yet**: an upgrade reboots every one of them, and the supervisor that keeps the copy aside
only comes with the seed's reboot. We have seen the old data come back at just that one.
Delete no volume, and do what the supervisor would do, before you go on with 1:

```bash
kubectl get pv -o custom-columns='COPY:.spec.claimRef.name,NODE:.spec.nodeAffinity.required.nodeSelectorTerms[0].matchExpressions[0].values[0]' | grep postgresql
# two copies on one node
kubectl -n spatium get pods -o wide -l cnpg.io/cluster=spatium-control-spatiumddi-postgresql

N=spatium-control-spatiumddi-postgresql-<n>   # the one of those two that reads Pending
kubectl -n spatium delete job $N-join --ignore-not-found
kubectl -n spatium annotate pvc $N --overwrite cnpg.io/pvcStatus=detached
kubectl -n spatium delete pod $N
```

---

## The database stays down while a `join` Job is unfinished (CNPG)

On a multi-node control plane the whole application can stop answering and not
come back by itself. It was seen while nodes were being promoted on an
overloaded host: a node read `NotReady` for a while, the primary's pod was
evicted, and the operator never created it again.

CloudNativePG creates no pod while any Job of the cluster is unfinished. A new
replica is built by a `join` Job that copies from the primary, so when the
primary's pod goes away before the Job is done, each waits for the other: the Job
for something to copy from, the operator for the Job. It looks like this:

```bash
kubectl -n spatium get pods -l cnpg.io/cluster=spatium-control-spatiumddi-postgresql -o wide
# no primary pod (or one that reads Evicted), only a ...-join-... pod: Pending, CreateContainerError,
# ImagePullBackOff, or Running and logging "DB not available, will retry"
kubectl -n spatium get cluster spatium-control-spatiumddi-postgresql \
  -o jsonpath='{.status.currentPrimary}{" / "}{.status.phase}{"\n"}'
kubectl -n spatium get jobs -l cnpg.io/cluster=spatium-control-spatiumddi-postgresql
# the ...-join Job shows Running (or Failed), 0/1
```

On an appliance the supervisor repairs this by itself, in two steps:

1. Once the primary has had no pod for five minutes and the join cannot finish
   without it, it deletes the Job, and logs
   `supervisor.heartbeat.postgres_primary_blocked_repaired`. No volume is
   touched. The operator then creates the primary on its own volume.
2. The half-made volume claim of the joining instance stays. Once the primary
   has been Ready for five more minutes with that claim still unfinished, the
   supervisor deletes it
   (`supervisor.heartbeat.postgres_half_made_claim_deleted`), and the operator
   builds the replica again.

To do the same by hand, or on your own Kubernetes, delete the Job first:

```bash
# <n> is the joining instance's number, the one in the Job's name.
kubectl -n spatium delete job spatium-control-spatiumddi-postgresql-<n>-join
```

Wait until the primary is Running and Ready. Only then, if the replica is not
rebuilt, remove its unfinished claim:

```bash
kubectl -n spatium get pvc -l cnpg.io/instanceName=spatium-control-spatiumddi-postgresql-<n> \
  -o custom-columns=NAME:.metadata.name,STATUS:.metadata.annotations.cnpg\\.io/pvcStatus
# only if it reads "initializing" (an unfinished copy), and never the primary's:
kubectl -n spatium delete pvc spatium-control-spatiumddi-postgresql-<n>
```

A volume claim that reads `ready` holds data: leave it alone.

---

## The database stays short of a replica after a node left or was replaced (CNPG)

A node can leave the cluster, or die and be replaced, while the database is still
being copied to it: promoted a minute ago and demoted again, for example. Its
volume claim is then removed with it. If the `join` Job that made the copy stays
behind, the database gets no replica from then on, also after the nodes are back,
and the application works on with fewer copies than there are control-plane nodes.
The Cluster page reads `degraded` with `+1 job` beside the database, which looks
like a copy on its way. There are two forms:

- **The Job is not finished.** Its pod waits for that claim for good, and
  CloudNativePG builds no other replica while a Job is unfinished.
- **The Job is finished.** CloudNativePG removes finished Jobs only once every
  replica is up. Until then it takes such a Job for the next copy of the same
  replica, makes a new, empty volume and starts the replica on it. That replica
  restarts over and over.

```bash
kubectl -n spatium get cluster spatium-control-spatiumddi-postgresql \
  -o jsonpath='{.status.readyInstances}{" of "}{.spec.instances}{" / "}{.status.phase}{"\n"}'
# 1 of 3 / Creating a new replica, for longer than the minutes a copy takes
kubectl -n spatium get jobs,pvc,pods -l cnpg.io/cluster=spatium-control-spatiumddi-postgresql
# not finished: a ...-<n>-join Job that is not Complete, and no volume claim named ...-<n>
# finished: a ...-<n>-join Job that is Complete and OLDER than the claim ...-<n>, and the
# pod ...-<n> in CrashLoopBackOff
```

On an appliance the supervisor removes a replica's Jobs together with its claim
(`supervisor.heartbeat.postgres_storage_reclaimed_jobs`). It also looks for ones that
an older version left behind. A finished one goes when it is seen
(`supervisor.heartbeat.postgres_finished_job_deleted`), an unfinished one once its claim
has been missing for two minutes while the primary is Ready
(`supervisor.heartbeat.postgres_claimless_job_deleted`). When nodes are coming back at
that moment, the one that takes this over waits its own two minutes first, so it can
take about five. No volume is touched. The operator then builds the replicas that are
missing, one after the other.

To do the same by hand, or on your own Kubernetes, delete **every** `join` Job that has
no claim, in this order: the finished ones first, then the unfinished one. Deleting only
the unfinished one leads into the second form when a finished one is still there.

```bash
kubectl -n spatium get cluster   # the PRIMARY column: never touch that instance
# <n> is the number in the Job's name. Only when `get pvc` shows no claim ...-<n>:
# a Job that still has its claim may be copying.
kubectl -n spatium delete job spatium-control-spatiumddi-postgresql-<n>-join
```

If a replica restarts on an empty volume already (its `join` Job is Complete and older
than its claim), delete its Job, its claim and its pod together. This is for a replica
that never held data, and never for the primary:

```bash
N=spatium-control-spatiumddi-postgresql-<n>
kubectl -n spatium delete job/$N-join pvc/$N pod/$N --wait=false
```

The operator copies the database to a new volume. With a small database all three
copies were there again a little over two minutes later.

---

## A restore fails with `out of shared memory`

A full restore takes a lock on every table, index and constraint and keeps them until it is done: about 10,000. PostgreSQL has room for a fixed number, which grows with `max_locks_per_transaction` and `max_connections`. When it runs out, the restore ends with `out of shared memory` and the hint `You might need to increase max_locks_per_transaction`. Nothing was applied then; the data is as before ([#7648](https://github.com/spatiumnorth/spatiumddi/issues/7648)).

The Compose files and the chart's own single PostgreSQL set `max_locks_per_transaction=256`, and the appliance has room through its `max_connections`. On a PostgreSQL you run yourself, set it as a superuser of the server:

```sql
ALTER SYSTEM SET max_locks_per_transaction = 256;
```

Then restart PostgreSQL (a reload is not enough) and restore again. On a server with standbys, raise it on the standbys first. A managed database has the setting in its parameter group or server parameters. It costs about 9 MB of memory at 100 connections.

## `/health/platform` says `celery-beat` is unhealthy

**Read the component name as a symptom, not a diagnosis.** Beat only
*schedules* `app.tasks.heartbeat.beat_tick`; a **worker** executes it and
writes the `spatium:beat:heartbeat` key the check reads. So a red
`celery-beat` means *no tick landed*, which has two very different causes —
and `celery-workers` cannot be used to rule the second one out, because
`inspect ping` is answered by the worker's MainProcess and stays green
while every prefork slot is blocked (see `docs/OBSERVABILITY.md` § Platform
health).

Split them in about a minute:

Deployment and namespace names depend on how the chart was installed. The
Helm chart names them `FULLNAME-beat` / `FULLNAME-worker`, where `FULLNAME` is
the release name if it contains `spatiumddi`, else `RELEASE-spatiumddi`.

| Deployment | Beat | Worker | Namespace |
|---|---|---|---|
| Appliance (release `spatium-control`) | `spatium-control-spatiumddi-beat` | `spatium-control-spatiumddi-worker` | `spatium` |
| Helm, as in `docs/deployment/KUBERNETES.md` (release `ddi`) | `ddi-spatiumddi-beat` | `ddi-spatiumddi-worker` | `spatiumddi` |
| Helm, any other release `R` in namespace `N` | `R-spatiumddi-beat` | `R-spatiumddi-worker` | `N` |
| Raw manifests (`k8s/base/`) | `beat` | `worker` | `spatiumddi` |
| Docker Compose | service `beat` | service `worker` | n/a |

The commands below use the appliance's names; substitute yours. On the
appliance host run them as `sudo k3s kubectl ...`.

```bash
# 1. Is beat scheduling? Look for the send line, once per 30 s.
kubectl -n spatium logs deploy/spatium-control-spatiumddi-beat --tail=20 | grep 'Sending due task'
docker compose logs --tail=20 beat | grep 'Sending due task'      # compose

# 2. Is a worker executing it? Look for the matching succeeded line.
kubectl -n spatium logs deploy/spatium-control-spatiumddi-worker --tail=50 | grep beat_tick
docker compose logs --tail=50 worker | grep beat_tick             # compose

# 3. Can the pool run anything at all? active == concurrency means it can't.
kubectl -n spatium exec deploy/spatium-control-spatiumddi-worker -- \
  celery -A app.celery_app inspect active --timeout 5
docker compose exec worker \
  celery -A app.celery_app inspect active --timeout 5             # compose
```

| What you see | Where the fault is |
|---|---|
| No "Sending due task" | Beat really is stopped — check the pod / its `wait-for-migrate` init container |
| Sending, but no `beat_tick` succeeded | The worker is not consuming — check the pool (step 3) and the broker |
| `active` count equals `--concurrency` | The pool is wedged; every scheduled job across the platform has stopped, not just the heartbeat |

**The case #925 was filed for** is the third row, after a slot upgrade on a
multi-node control plane. `REDIS_URL` lists sentinels by their per-pod
headless DNS names (deliberately — a client must reach every sentinel
mid-failover), and those names keep resolving through the 20-40 s a
rebooting node takes to be marked NotReady. A connect to one of them with
no timeout blocks indefinitely — measured still blocked at 60 s — and a
tick is enqueued every 30 s regardless, so a 4-slot pool is gone in about
two minutes and never comes back. Every Redis client now gets a default
connect timeout (`app/core/redis_client.py`) and the heartbeat task carries
`soft_time_limit` / `time_limit`, both under its own 30 s interval, so a
tick fails and frees its slot instead of holding it. (`expires` is
deliberately absent — Celery stamps it from the *publisher's* clock and the
*worker* compares it, so on a skewed pair it would revoke every tick and
make this symptom permanent.)

A `warn` reading `last tick Ns in the future (clock skew)` means the node
that ran the tick and the node serving this endpoint disagree about the
time — check NTP on both rather than looking at Celery.

---

## An upgrade never leaves the old release: new pods stay `Pending`

Appliance only (#6516). After an upgrade the api, the worker and the web UI go
on running the old release, and each has one new pod that no node takes:

```bash
kubectl -n spatium get pods -o wide | grep -E 'api|worker|frontend'
kubectl get nodes
```

The control plane asks for more copies than it has nodes: a member is lost for
good, or the backup of a larger control plane was restored onto fewer nodes. No
node takes two copies of a kind, so the copy without a node used up the one that
may be missing while a rollout replaces the others.

- **A member is lost.** Bring it back, or use **Replace** on its row in
  **Appliance → Fleet** and let the replacement join. The waiting copy then has
  a node, and the rollout goes on by itself.
- **The backup of a larger control plane on one node.** Upgrade the node from its
  own row in **Fleet** to a release with the fix. It counts the nodes when the
  upgrade starts and does without the copies that have none, so the control plane
  comes free by itself. The database may still ask for the missing copies; see
  [an install already stuck this way](deployment/APPLIANCE.md#install-stuck-on-missing-nodes).

A release with the fix finishes the rollout in both cases, without the lost
member too, once its node has been `NotReady` for five minutes.

With one node, Redis can stand in its own way too: after a reboot the second
copy may take the node before the first, and the first one holds the data the
others follow. The supervisor gives the first one its node back
(`supervisor.redis.first_copy_gets_its_node` in its log). No volume is touched.

---

## Redis stays at two of three copies after a Replace

Appliance only (#6719). Every node is `Ready` and the replacement has long joined, but
the `redis` row on **Cluster → Overview** reads 2/3, and one copy waits for a node:

```bash
kubectl -n spatium get pods -o wide -l app.kubernetes.io/component=redis
# one of the three is Pending, and one node has none
```

**How it comes to this.** A node runs one copy, and a copy's volume stays on the node
where it was made. After a **Replace** the lost member's copy waits for a node without
one. The other member is that for a few seconds when it reboots before the replacement
is in. Then the volumes of two copies are on it. It runs one of them, and the other one
can go to no other node.

Redis works with two copies. But if the node with the master is lost then, the one copy
that is left can not become the master, and no background job runs until that node is
back.

**What the supervisor does.** Once a node without a copy has been `Ready` for a minute, it
asks the Sentinels of the copies that run which one is the master. When most of them name
one of these copies, it deletes the volume claim of the copy that waits
(`supervisor.redis.waiting_copy_gets_a_free_node` in its log). The copy gets a new one,
starts on that node and fetches the data from the master. While no node is free it changes
nothing.

**When Redis has a password** (`redis.auth.enabled`), its Sentinels want it too. The
supervisor takes it from the Secret that the copies take it from:
`spatium-control-spatiumddi-redis`, or your own (`redis.auth.existingSecret`). When a Sentinel
refuses to answer all the same, the volume stays, and the log has
`supervisor.redis.sentinels_refuse` with what each Sentinel said. That says nothing about the
master, Redis may well have one. The supervisor asks again every half minute and goes on by
itself once this is mended:

| The log says | What to do |
|---|---|
| `the supervisor may not read the Secret` | The right to read it comes with the control plane's chart (the role `spatium-control-spatiumddi-redis-supervisor`, from 1.1.2 on), and during an upgrade that can be some minutes behind the supervisor. If it stays away, that chart was refused: [HelmChart CRs](deployment/APPLIANCE.md#helmchart-crs) says how to see why |
| `there is no Secret`, or `has no redis-password` | Put the Secret back, with the password under the key `redis-password`. Without it no copy can start again either |
| `has another password` | It was changed while these copies ran. Put the old one back until all copies run |

**When the copy that waits was the master itself,** the others first have to choose another
one, which takes from some seconds to a few minutes. Until then its volume stays
(`supervisor.redis.no_master_yet`): on a new one it would have nothing to give them, and
would wait for a master as well. The supervisor asks again every half minute.

After 10 minutes without a master it logs `supervisor.redis.no_master_chosen`. Do not wait
longer then. See [the next section](#redis-has-no-master-or-a-copy-stays-in-init).

**On a release before the fix,** do the same by hand, with the replacement `Ready`. First ask
which copy is the master:

```bash
kubectl -n spatium exec spatium-control-spatiumddi-redis-0 -c sentinel -- \
  redis-cli -p 26379 sentinel get-master-addr-by-name mymaster
```

With a password on Redis the answer is `NOAUTH`. Add `-a <password>` to `redis-cli` then. The
Secret above has it:

```bash
kubectl -n spatium get secret spatium-control-spatiumddi-redis \
  -o jsonpath='{.data.redis-password}' | base64 -d
```

If that names a copy that runs, give the one that is `Pending` a new volume. Never do this for
`redis-0`:

```bash
N=spatium-control-spatiumddi-redis-2     # the one that is Pending
kubectl -n spatium delete pvc data-$N --wait=false
kubectl -n spatium delete pod $N
```

---

## Redis has no master, or a copy stays in `Init`

With Redis on Sentinel (the appliance, the chart with `redis.kind: sentinel`, and the manifest
`k8s/ha/redis-sentinel.yaml`). No background job runs, and `/health/ready` names `redis`.

The names in the commands are the appliance's. With the manifest the namespace is `spatiumddi`, the
copies are `redis-0` to `redis-2`, and Redis has a password.

A copy that starts asks the Sentinels which one is the master. Three kinds of copies wait then, in
`Init:0/1`:

- One that the Sentinels name as the master, on an empty volume (#6861). It never starts as the
  master while a copy with data answers, because the others would copy its nothing.
- One that finds the master silent (#6858). With data it waits for a minute at most, and with an
  empty volume as long as a copy with data answers.
- One that the Sentinels name as the master, with its data, while they are about to choose another
  one (#6935, #6941). That takes 30 seconds at most, and less than a minute when one of them stood
  still just before (#7153). It would be a second master otherwise.

Most of the time the Sentinels choose another master within seconds. When they do not, the copy
that waits asks them to: the first kind after ten seconds, the second after 40. The third kind does
not ask, and starts as the master when its time is up. After a power cut from which the node of
`redis-0` does not come back, the other two have a master about two minutes after they started.

**When a node is lost, it can take almost a minute (#6941).** Two Sentinels are left then, and both
have to agree. Now and then they begin at the same moment, and each votes for itself. The log of
their pods has `-failover-abort-not-elected`, and when they try again
(`Next failover delay: I will not start a failover before ...`). That is 40 seconds after the first
try, and there is nothing to do. Before 1.1.2 it was two minutes, or a multiple of that. You need
not wait for it. Take one of the two copies that still run, not the one on the lost node. When you
ask its Sentinel to, it makes another copy the master at once, and answers `OK`. With a Redis
password, add `-a <password>`:

```bash
COPY=spatium-control-spatiumddi-redis-0     # one that still runs
kubectl -n spatium logs $COPY -c sentinel --tail=20
kubectl -n spatium exec $COPY -c sentinel -- redis-cli -p 26379 sentinel failover mymaster
```

The log of a copy that waits in `Init` says what for, and what the others have:

```bash
kubectl -n spatium logs spatium-control-spatiumddi-redis-2 -c render-config
# ... waits: it would be the master (the sentinels name it), but its volume is empty.
# The others: ...-redis-0 data, link down; ...-redis-1 data, link down
```

**When it lasts for more than three minutes,** the Sentinels that run can not choose. They know
no other copy, because the master went in the few seconds between the start of their pods and
their own, for instance when its node failed again while all of them were starting after a power
cut. Or they were restarted alone, long after the master went, and leave out every copy that has
been without one for much longer than they have. Take a copy that has data and whose pod runs.
Tell its Sentinel of it, restart both containers, and ask for the failover:

```bash
COPY=spatium-control-spatiumddi-redis-1
kubectl -n spatium exec $COPY -c sentinel -- sh -c '
  name=$(awk "/announce-ip/ { print \$3 }" /data/sentinel.conf | tr -d \")
  grep -q "known-replica mymaster $name " /data/sentinel.conf ||
    echo "sentinel known-replica mymaster $name 6379" >> /data/sentinel.conf
  kill 1'
kubectl -n spatium exec $COPY -c redis -- sh -c 'kill 1'
sleep 20
kubectl -n spatium exec $COPY -c sentinel -- redis-cli -p 26379 sentinel failover mymaster
```

The containers start again within seconds, with the same data, and the last command answers `OK`.
(`INPROG` is good too: a copy that waits in `Init` has asked before you.) With a Redis password,
the last command needs `-a <password>`. The others follow this copy.

Do not delete the pod or the volume of a copy that has data while another one waits in `Init` or
is away: the StatefulSet makes a copy again only when all copies before it run.

---

## Redis has two masters

With Redis on Sentinel (the appliance, the chart with `redis.kind: sentinel`, and the manifest
`k8s/ha/redis-sentinel.yaml`). Some background jobs never run, or run twice, and all Redis pods are
`Running` and `Ready`.

With the manifest of a release before 1.1.2 it is like that for ten seconds and more whenever
`redis-0` comes back after a failover, because it starts as the master every time (#6981). Apply the
one of your release over it, see
[`k8s/README.md`](https://github.com/spatiumnorth/spatiumddi/blob/main/k8s/README.md#redis-ha--sentinel-k8s).

A restart of all Redis pods could end like that before #6935, a `kubectl rollout restart` for
instance, and a rollback to a release before it still can. The Sentinels had chosen another master
while the pod of the old one restarted, and were restarted themselves before the new ones had heard
of it. Setting a password on a release before 1.1.2 could end like that as well (#7110). Ask each
Sentinel which copy is the master (with a Redis password, add `-a <password>`):

```bash
for i in 0 1 2; do
  kubectl -n spatium exec spatium-control-spatiumddi-redis-$i -c sentinel -- \
    redis-cli -p 26379 sentinel get-master-addr-by-name mymaster
done
```

When they do not all name the same copy, delete the pod of the one that stands alone, `redis-1` for
instance:

```bash
kubectl -n spatium delete pod spatium-control-spatiumddi-redis-1
```

The new pod asks the two others which copy is the master, and follows that one. What was written to
another master in the meantime is gone.

---

## A copy of Redis follows another copy

With Redis on Sentinel (the appliance, the chart with `redis.kind: sentinel`, and the manifest
`k8s/ha/redis-sentinel.yaml`), after a password was set, changed or taken away while it ran on a
release before 1.1.2 (#7110, #7123). All Redis pods are `Running` and `Ready`, and all Sentinels
name the same master. But the master has one copy instead of two, and the other one follows that
copy. While the one in the middle is away, the master has no copy at all, and the Sentinels cannot
make another one the master (`NOGOODSLAVE`).

Ask each copy whom it follows (without `-a <password>` when Redis has none):

```bash
for i in 0 1 2; do
  kubectl -n spatium exec spatium-control-spatiumddi-redis-$i -c redis -- \
    redis-cli -a <password> info replication | grep -E '^(role|master_host|connected_slaves)'
done
```

Delete the pod of the copy whose `master_host` is not the master, `redis-2` for instance, and only
that one:

```bash
kubectl -n spatium delete pod spatium-control-spatiumddi-redis-2
```

The new pod asks the Sentinels which copy is the master, and follows that one. An upgrade mends it
as well, because it restarts every copy.

What was written to Redis during that restart can be lost too, also when all copies look right
afterwards. If a job that was started in those minutes has not run, start it again. And after a
password was set there could be [two masters](#redis-has-two-masters).

---

## Restarting the appliance's firewall

Appliance only. `systemctl reload nftables` reads `/etc/nftables.conf` and its drop-ins again, and
is what you normally want. `systemctl restart nftables` is also safe for the cluster: a stop or a
restart removes only the appliance's own table, `inet filter`, and leaves the Kubernetes rules in
place (#6210). `systemctl stop nftables` therefore leaves the node without its inbound filter until
the unit is started again, the node reboots, or a change to the appliance firewall loads
`/etc/nftables.conf` again. Do not run `nft flush ruleset` on a node: that removes the Kubernetes
rules too, and pods lose the network until kube-proxy and flannel write them again.

---

## A setting reaches the other nodes but not this one

Appliance only. Tracked in [#6610](https://github.com/spatiumnorth/spatiumddi/issues/6610).

**Symptom.** The timezone, NTP, SNMP, SSH or another host setting is changed. The other nodes take it, one node keeps the old value, and its row in Fleet reads `applying`. On that node a path unit has failed:

```bash
systemctl list-units --type=path --state=failed
```

**Cause.** systemd starts the host actions from files that it watches with `.path` units. A failed one sees no file until the next boot. It fails when an action ends and root has no inotify instance left: `journalctl -b` then has `Failed to allocate inotify fd: Too many open files`. Linux allows 128 of them, and a node of a three-node cluster can hold all of them at rest. `kubectl logs -f` on that node breaks off with `failed to create fsnotify watcher` for the same reason.

Since [#6610](https://github.com/spatiumnorth/spatiumddi/issues/6610)'s fix a node allows 8192, and a failed path unit is started again, within a minute, when a change waits for it.

**Recovery on a release without the fix.** As root on that node:

```bash
# 1. More instances, until the next reboot.
sysctl -w fs.inotify.max_user_instances=8192

# 2. Start each unit from the list above again.
systemctl start <name>.path
```

The change that waits arrives within half a minute. On a release before 1.1.1, start `<name>.service` as well.

---

## Appliance `/var` fills while k3s keeps restarting

Appliance only. Tracked in [#5948](https://github.com/spatiumnorth/spatiumddi/issues/5948).

**Symptom.** k3s restarts again and again (`systemctl show -p NRestarts k3s`), most often during a first boot on slow or contended storage (`journalctl -u k3s` shows `leaderelection lost` and slow `fdatasync` warnings). `/var` fills, and kubelet evicts the control plane.

**Cause.** An image import or unpack takes a temporary containerd lease and releases it when it ends. One that k3s's exit cuts off leaves the lease, and containerd keeps what it had written until the lease expires, 24 hours later. Releases with #5948's fix remove those leases at every k3s start (`journalctl -u spatium-k3s-leases`), so a restart cannot stack another copy. Fix what makes k3s restart as well.

**Recovery** on a release without the fix. Run as root, with k3s up and no import running (the first command prints nothing):

```bash
# 1. Is k3s still importing? A baked tarball held open means yes: wait.
ls -l /proc/[0-9]*/fd 2>/dev/null | grep 'tar\.zst'

# 2. Remove the temporary leases only, and collect what they held. A lease
#    with no gc.expire label belongs to a running pod's sandbox: keep it.
k3s ctr -n k8s.io leases ls | awk '/containerd\.io\/gc\.expire=/ {print $1}' \
    | xargs -r -n1 k3s ctr -n k8s.io leases rm --sync

df -h /var
```

---

## Appliance `/var` fills with old copies of the database

Appliance only. Tracked in [#6564](https://github.com/spatiumnorth/spatiumddi/issues/6564).

**Symptom.** A control-plane node that was demoted and promoted again, or replaced and promoted again, has less room on `/var` each time, by about the size of the database.

**Cause.** The node gets a new copy of the database in a new folder, and nothing deletes the old one: when the node left, the volume provisioner had no node to delete it on. Releases with #6564's fix keep the newest old folder, and delete an older one by themselves 14 days after they found a newer one. There, `spatiumddi-volume-prune --dry-run` names the folder that stays and the ones that go, with the days each has left, or says why it deletes nothing. The days are in `/var/lib/spatiumddi/volume-prune.json`.

**If data is missing on your install**, look at the old folders before the 14 days are over: each one of the database is a whole copy of it, from the day the node left. To keep one for longer, give it another name (`mv <folder> <folder>.keep`). Only a folder with the name of a volume is ever deleted.

**Recovery** on a release without the fix, or when you need the space before the 14 days are over. Run as root on that node, while it is a member, no join or leave is under way, and the Cluster page shows the database healthy with a copy on this node:

```bash
# 1. The folders on this node that no volume of the cluster names. It prints
#    nothing when the cluster does not answer or lists no volumes.
pvs=$(k3s kubectl get pv -o name) && [ -n "$pvs" ] &&
    for d in /var/lib/rancher/k3s/storage/pvc-*_spatium_*; do
        pv=${d##*/}; pv=${pv%%_*}
        echo "$pvs" | grep -qx "persistentvolume/$pv" || du -sh --time "$d"
    done

# 2. Keep the newest of each kind (the dry run names it) and delete the older
#    ones, one at a time and by their full names. A database folder of a few
#    kilobytes is a copy that was never finished: it is not the one to keep,
#    and neither is an empty folder of another kind.
rm -rf /var/lib/rancher/k3s/storage/pvc-<uid>_spatium_<claim>
```

---

## Pods stuck in `ErrImageNeverPull` after a slot rollback

Appliance only. Tracked in [#3169](https://github.com/spatiumnorth/spatiumddi/issues/3169).

**Symptom.** After rolling an appliance back to its previous slot (`spatium-upgrade-slot rollback` / `set-default`, or Appliance → Fleet → Appliances), the `spatium-supervisor` and the DNS / DHCP agent pods on that node (and the control plane, on a control-plane node) sit in `ErrImageNeverPull` at the old tag. `kubectl get pods -A` shows them; `kubectl describe pod` names an image that `k3s crictl images` does not list.

**Cause.** k3s imports image tarballs from one directory on the shared `/var` (`/var/lib/rancher/k3s/agent/images`), not from the running slot. A slot upgrade copies the *new* slot's tarballs into it, and k3s's import cache (`.cache.json`, keyed on path, size and mtime) records them as imported. After a rollback the old slot's k3s therefore imports nothing, and every SpatiumDDI pod is `imagePullPolicy: Never`, so it only starts if containerd still holds the old images. A cluster join, promote or demote made on the newer slot, or kubelet image GC, removes them. The old slot's own tarballs are still on its root filesystem, but at the same path, so the `/var` mount hides them.

Since [#3169](https://github.com/spatiumnorth/spatiumddi/issues/3169)'s fix, `spatium-upgrade-slot rollback`, `set-default` to the other slot and `set-next-boot` to the other slot copy the target slot's tarballs into that directory with a fresh mtime before they switch, so the running k3s imports them before the reboot. This recipe is still needed when that copy could not run: the slot-switch log (`/var/log/spatiumddi/slot-upgrade.log`, or the console's output) then carries `WARNING: could not re-copy … baked images`. The usual reason is a slot laid down by an installer that predates the fix (see *When this does not apply* below). A node that fell back to its previous slot on its own, after a trial boot that failed, also never ran the copy.

**Recovery.** Run as root on the affected node, on the slot you rolled back to:

```bash
# 1. Reach the running slot's own /var directory, which the /var mount hides.
#    A plain (non-recursive) bind mount of / does not carry the /var mount.
mkdir -p /run/slotroot && mount --bind / /run/slotroot
ls /run/slotroot/var/lib/rancher/k3s/agent/images/*.tar.zst   # must list files; see below if empty

# 2. Copy them into the live directory. No -p: the copies need a NEW mtime.
cp /run/slotroot/var/lib/rancher/k3s/agent/images/*.tar.zst \
   /var/lib/rancher/k3s/agent/images/

# 3. Reset k3s's import cache. A file with the same size and an older mtime
#    than its cache entry is skipped, so without this an equal-size tarball
#    would not be re-imported.
echo '{}' > /var/lib/rancher/k3s/agent/images/.cache.json

umount /run/slotroot
systemctl restart k3s
```

Wait 2-3 minutes: k3s re-imports the whole set at start. Then verify:

```bash
k3s crictl images | grep <old tag>      # the tag the pods were asking for
kubectl get pods -A                     # pods leave ErrImageNeverPull
```

**When this does not apply.** Step 1's `ls` must list tarballs. A slot written by a slot upgrade carries its images in its own filesystem. A slot laid down by an installer from before [#3169](https://github.com/spatiumnorth/spatiumddi/issues/3169)'s fix does not: it mounted `/var` before it copied the live root, so the tarballs landed on `/var` and the slot's own `/var` directory is empty. Newer installers also place them on the slot's own filesystem. If the `ls` is empty, do not copy anything from the *other* slot's partition: those are the wrong version's images. Instead, get that release's slot image, boot the other slot, and apply the image to the inactive slot with `spatium-upgrade-slot`, which writes a root filesystem that does carry them, then switch back. The same recipe does not help a node whose pods are already pulling at the *current* slot's tag; this is only for images that belong to the slot that is running.

## A node without a supervisor after an upgrade

Appliance only. Tracked in [#6607](https://github.com/spatiumnorth/spatiumddi/issues/6607).

**Symptom.** A control-plane member was switched off while the others were upgraded, or the seed was upgraded before it. The member runs and its Kubernetes node is Ready, but its row in Fleet keeps an old "last seen", and **Schedule OS upgrade** is accepted without anything happening. Its supervisor's pod is in `ErrImageNeverPull`:

```bash
k3s kubectl -n spatium get pods -l app.kubernetes.io/name=spatium-supervisor -o wide
```

**Cause.** All supervisors run one image, and the seed's boot into the new release changes it. The member is still on its old release, which does not have the new image, and the pod never pulls it (`imagePullPolicy: Never`). Without a supervisor nobody on the member carries out the upgrade that would bring the image.

Since [#6607](https://github.com/spatiumnorth/spatiumddi/issues/6607)'s fix the supervisors of the other nodes put this right by themselves, within about two minutes, as soon as one of them runs a release with the fix. A member that still runs a release before [#6745](https://github.com/spatiumnorth/spatiumddi/issues/6745)'s fix and has more than 50 images may stay as it is, because it tells the cluster only the 50 biggest and its supervisor's image may not be one of them: use the recovery below.

**Recovery on a release without the fix.** Give the one pod the image of the release that the member runs:

```bash
# 1. On the member: which supervisor image does it have?
k3s crictl images | grep spatium-supervisor

# 2. On any control-plane node: set it, with the name of the waiting pod.
k3s kubectl -n spatium set image pod/<the waiting pod> \
    spatium-supervisor=ghcr.io/spatiumnorth/spatium-supervisor:<the tag from step 1>
```

The pod starts within seconds, the member reports to Fleet, and an upgrade asked for on its row is carried out. When the member starts the new release it gets a new pod with the new image. If you reboot it before you upgrade it, the pod waits again: repeat step 2.

---

## Stored values that cannot be read {#stored-values-unreadable}

**Symptom.** A superadmin sees a red bar across the console: *"N stored passwords, tokens or keys cannot be read with this install's key"*. The upgrade preflight has a **stored_secrets** row saying the same.

**Cause.** Those values are stored encrypted, and this install's key is no longer the one they were written with (a restored or regenerated key Secret).

**Fix.** *See details* names each one and what to do about it; most are entered again on the page where they were first set up. SpatiumDDI checks every 10 minutes and when the worker starts, and *Check again* checks at once. Do not put an earlier key back once anything has been saved since the change: those newer values would stop being readable.

If the bar says the check *could not* run, look in the api log for `secrets_health_read_failed` (the stored result could not be read, usually Redis), in the api and worker logs for `secrets_health_check_failed`, and in the api log for `secrets_health_store_failed` (*Check again* ran but its result could not be stored, usually Redis). At most 2,000 rows are checked per column, and the details say when a column had more. An old password history that cannot be read raises no warning.

The same report is at `GET /api/v1/diagnostics/secrets-health` (superadmin), and `POST /api/v1/diagnostics/secrets-health/check` runs it now.

## Appliance CA key unreadable {#appliance-ca-key-unreadable}

**Symptom.** Fleet → Approve or Re-key answers *"The appliance CA private key cannot be decrypted with this install's keys"* (HTTP 409, `code: appliance_ca_key_unreadable`), and `GET /api/v1/appliance/supervisor/tls-pins` answers 503 with the same code. Approved appliances usually keep heartbeating, but their 90-day certificates cannot be renewed. **From 1.1.0**, a control-plane node whose supervisor has not pinned the current Web UI certificate stops heartbeating instead, and regenerating the CA does not bring it back: see step 4 ([#7255](https://github.com/spatiumnorth/spatiumddi/issues/7255)).

**Cause.** The CA private key is stored encrypted. It was written under a credential key (or `SECRET_KEY`) that this install no longer holds, typically because the pods read a different key Secret than the one the CA was written with, or a restore changed the keys.

**1. Find out which columns are affected** (counts only, no values; at most 2,000 rows are checked per column, and `truncated` says when a column had more). As a superadmin, `GET /api/v1/diagnostics/undecryptable-secrets`, or on the seed node:

```sh
sudo k3s kubectl -n spatium exec deploy/spatium-control-spatiumddi-api -c api -- python -c "
import asyncio; from app.db import AsyncSessionLocal as S
from app.services.encrypted_health import undecryptable_secrets
async def m():
    async with S() as d: print(await undecryptable_secrets(d))
asyncio.run(m())"
```

**2. Try to restore the original key first (no data loss), but only if nothing has been saved since the key changed.** A password, token or key entered since then is under the current key and would become unreadable; in that case go to step 3. Print which Secret the api reads and a short hash of each key:

```sh
sudo k3s kubectl -n spatium get deploy spatium-control-spatiumddi-api -o jsonpath='{range .spec.template.spec.containers[0].env[?(@.name=="SECRET_KEY")]}{.valueFrom.secretKeyRef.name}{"\n"}{end}'
for s in spatium-control-app-keys spatium-control-spatiumddi-app; do for k in secret-key credential-key; do
  v=$(sudo k3s kubectl -n spatium get secret $s -o jsonpath="{.data.$k}" 2>/dev/null)
  printf '%s %s ' $s $k; if [ -n "$v" ]; then printf '%s' "$v" | base64 -d | sha256sum | cut -c1-12; else echo absent; fi; done; done
```

If the api reads `spatium-control-spatiumddi-app` and its `secret-key` hash differs from `spatium-control-app-keys`, the original key still exists. Point the api, worker and beat Deployments' `SECRET_KEY`, `CREDENTIAL_ENCRYPTION_KEY` and `CREDENTIAL_KEY_SINCE` env refs back at `spatium-control-app-keys`, wait for the pods to roll, and re-run step 1 (every column should be gone from the list). A later `helm upgrade` can revert this until the root cause is fixed, so re-check after upgrades.

**3. Only if no key opens the CA: regenerate the appliance CA.** Take a backup with secrets first. Then Fleet → *Regenerate appliance CA…* (superadmin; confirm; also under *See details* in the console warning), or:

```sh
curl -sk -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"confirm":"REGENERATE CA"}' https://<control-plane>/api/v1/appliance/ca/regenerate
```

This creates a new CA and re-signs every approved appliance's certificate in one commit (audit action `appliance.ca_regenerated`, with the old and new CA fingerprints and the counts, never key material). Tested on a three-node rig: every supervisor held the new certificate and CA chain within one heartbeat (under 40 s), nodes stayed Ready, and nothing needed re-pairing. Expect a few seconds of refused Kubernetes-proxy-channel calls. The response's `offline` list names the approved remote appliances that had not heartbeated recently: they get the new certificate only when they next reconnect, and any that cannot must be re-paired (`skipped_hostnames` lists rows with no stored public key, which also need re-pairing).

The request is refused (409, `appliance_ca_key_readable`) while the current CA key still decrypts, because replacing a working CA gains nothing and risks re-pairing every appliance that misses the swap. Add `"force": true` only if you mean to replace a working CA.

**4. If the heartbeat does not come back after regenerating.** Since 1.1.0 the heartbeat uses TLS, and the supervisor accepts a new Web UI certificate only if its CA vouches for it. A supervisor that was already locked out still holds the old CA, and the new one only arrives in a heartbeat answer. Fleet then shows a valid certificate and a missing heartbeat. On the appliance:

```sh
sudo k3s kubectl -n spatium logs -l app.kubernetes.io/name=spatium-supervisor --tail=300 | grep repin_refused | tail -2
```

If the reason is *"the signature does not verify against the appliance CA"*, copy the new CA and certificate to the supervisor by hand. These steps are for a **single appliance** (one approved row in Fleet); they were tested on a one-node 1.1.0 appliance. No private key is copied, and the old files stay in `tls.bak`:

```sh
D=/var/persist/spatium-supervisor/tls
P=$(sudo k3s kubectl -n spatium get pod -l cnpg.io/instanceRole=primary -o name)
q() { sudo k3s kubectl -n spatium exec $P -c postgres -- psql -d spatiumddi -At -c "$1"; }
q "select cert_pem from appliance_ca where id=1" > new-ca.pem
q "select cert_pem from appliance where state='approved'" > new-cert.pem
openssl verify -CAfile new-ca.pem new-cert.pem && sudo cp -a $D $D.bak && sudo tee $D/ca-chain.pem < new-ca.pem > /dev/null && sudo tee $D/cert.pem < new-cert.pem > /dev/null && sudo k3s kubectl -n spatium rollout restart ds/spatium-supervisor
```

It prints `new-cert.pem: OK` and then `restarted`; if the check fails, nothing is changed. The heartbeat is back within a minute, and the same log then holds `supervisor.tls.pin_vouched`.

**What stays broken.** Regenerating fixes the CA only. Other unreadable values listed in step 1 (the Web UI certificate key, pairing codes, password history) stay unreadable until re-entered: re-upload the Web UI certificate and mint new pairing codes.
