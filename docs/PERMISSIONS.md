# Permissions Model

SpatiumDDI uses a **group-based RBAC** model. Users are members of one or more
**Groups**, groups carry one or more **Roles**, and roles carry a list of
**Permission entries**. Every API mutation is checked server-side (see
non-negotiable #3 in `CLAUDE.md`).

## The Permission Entry

Each entry in `Role.permissions` (JSONB) is an object with this shape:

```json
{
  "action": "write",
  "resource_type": "subnet",
  "resource_id": "c3f1e7b9-2a5d-…"
}
```

| Field           | Required | Meaning                                                                |
| --------------- | -------- | ---------------------------------------------------------------------- |
| `action`        | yes      | What the user may do. See **Actions** below.                           |
| `resource_type` | yes      | Which resource kind. See **Resource types** below.                     |
| `resource_id`   | no       | Scope to a specific UUID. Omit / `null` for "any instance of the type". A role grant scoped this way opens that one item only for `subnet`, `ip_space`, `ip_block`, `customer`, `site`, `provider` and `address_set` (rule 4); a `dns_zone`-scoped grant only lets a subnet-scoped holder name that zone. API tokens bind to a `subnet` or `dns_zone` |

### Actions

| Action   | Meaning                                                    |
| -------- | ---------------------------------------------------------- |
| `read`   | GET / list / export                                        |
| `write`  | POST / PUT / PATCH (create, update)                        |
| `delete` | DELETE                                                     |
| `admin`  | All of `read`, `write`, `delete` for the given resource    |
| `approve` | The second-person decision on a queued change request — only meaningful on `change_request`. Does not imply `read`, and `admin` does not imply it |
| `*`      | Wildcard — match any action                                |

### Resource types

| `resource_type`   | Covers                                                |
| ----------------- | ----------------------------------------------------- |
| `ip_space`        | IPAM spaces                                           |
| `ip_block`        | Top-level CIDR blocks                                 |
| `subnet`          | Subnets under a block                                 |
| `ip_address`      | Reading individual IPs outside a subnet's own routes: by id, search, reports. Writing an IP takes `write` on its `subnet` (or an `address_set`) |
| `vlan`            | VLANs and routers                                     |
| `vrf`             | VRFs (Virtual Routing and Forwarding) — `manage_vrfs` |
| `manage_asns`     | Autonomous Systems + RPKI ROAs + BGP peering / communities |
| `manage_domains`  | Domain registration tracking (registrar / expiry / NS drift) |
| `dns_zone`        | DNS zones (forward and reverse)                       |
| `dns_record`      | DNS records within a zone                             |
| `icon`            | The default-icon mappings (`/api/v1/icons/defaults`, #5022). `read` is open to every signed-in user, because everyone must be able to see icons; `write` / `delete` change a mapping for the whole install and are held by Superadmin only (no built-in role is granted them). Setting an icon on an address or record needs no new permission: it is the `write` the row already takes. The catalog (`/api/v1/icons/catalog`) is read-only |
| `dns_group`       | DNS server groups, servers, views, ACLs, trust anchors |
| `server`          | Server logs on the **Logs** page (Windows event log, DHCP audit, DNS queries, DHCP activity) and DNS threat analytics. For the agent-log reads (DNS Queries, DHCP Activity) the grant may be scoped: a `resource_id` of a server id reads that server, a DNS or DHCP server-group id reads every server in that group, and group / "all" reads are narrowed to those servers (#2120). Unlike most types, the `resource_id` may name a server group as well as a server: `server` is a surface, not a table, and a group grant is how one delegate reads a load-balanced group. The Windows event-log and DHCP-audit reads, DNS threat analytics and the Copilot log tools still need it unscoped (the tools do narrow a resource-bound API token the same way) |
| `dns_blocklist`   | Response Policy Zones / blocking lists                |
| `dhcp_server`     | Kea + Windows DHCP server objects and server groups   |
| `dhcp_scope`      | DHCP scopes / shared networks                         |
| `dhcp_pool`       | Address pools within a scope                          |
| `dhcp_static`     | Static / reserved leases                              |
| `dhcp_client_class` | DHCP client classes                                 |
| `audit_log`       | Audit log read                                        |
| `ai_finding`      | Copilot Watch findings (#4405) — `read` gates the inbox, a finding's detail, the run log and the dashboard card; `write` gates acknowledge, dismiss (with an optional mute) and reopen. A wildcard `read` (the builtin Viewer) reads findings too. The Watch settings, Run now and Pause are superadmin-only |
| `alert`           | Alert rules and alert events — `read` gates `GET /alerts/rules`, `/alerts/rules/{id}`, `/alerts/rule-types` and `/alerts/events` (they carry resource names). Writing rules, resolving events and forcing an evaluation stay superadmin-only |
| `user`            | Users — **superadmin only** in practice               |
| `group`           | Groups — `read` lists them, `admin` creates, edits and deletes them |
| `role`            | Roles — `read` lists them, `admin` creates, edits, clones and deletes them |
| `auth_provider`   | LDAP/OIDC/SAML providers — superadmin only            |
| `custom_field`    | Custom field definitions. `GET /custom-fields` (the list the IPAM dialogs draw their custom-field sections from) also answers a caller without it, for the IPAM types it holds a `read` or `write` grant on, scoped grants included; the address definitions also for a `write` grant on `subnet` or `address_set`, which is what writing an address takes. A resource-scoped API token must cover the type too (#5162). A single definition by id, and every change, still need `custom_field` |
| `manage_ipam_templates` | IPAM template classes (#26)                     |
| `settings`        | Platform settings                                     |
| `api_token`       | API tokens                                            |
| `acme_account`    | ACME DNS-01 provider credentials (`/api/v1/acme/`)    |
| `certificate_store` | The TLS certificates and private keys SpatiumDDI holds — `/api/v1/appliance/tls/*` and the embedded Let's Encrypt client at `/api/v1/appliance/acme/*` (#3067). DNS server groups pick their DoT / DoH / DoQ certificate from it. `read` lists, `write` uploads, generates a CSR, imports a signed cert, configures the ACME account and issues, `delete` deletes. Each route also accepts the `appliance` grant it took before (`read` for a read, `admin` for anything else), so no role built on `appliance` lost anything. **Making a certificate the Web UI certificate is not included**: `/activate`, and `activate: true` on an upload, an import or an ACME issue, deploy it to the appliance's nginx (the k3s TLS Secret), and still need `admin` on `appliance`. So does re-pointing (directory URL, EAB binding) or deleting the ACME account on an appliance whose active Web UI certificate came from Let's Encrypt, since that account renews it. Not the same as `tls_cert`, below |
| `customer`        | Customer logical-ownership entity (#91)               |
| `site`            | Site logical-ownership entity (#91)                   |
| `provider`        | Provider logical-ownership entity (#91)               |
| `circuit`         | WAN circuit (#93)                                     |
| `network_service` | Service-catalog row (#94) — bundles VRF/Subnet/IPBlock/DNSZone/DHCPScope/Circuit/Site/OverlayNetwork into a customer deliverable |
| `overlay_network` | SD-WAN overlay topology + sites (#95)                 |
| `routing_policy`  | Per-overlay declarative routing policies (#95). Creating, editing or deleting a policy needs this type **and** `overlay_network`; listing them needs only `overlay_network` |
| `application_category` | SaaS application catalog used by `match_kind=application` (#95) |
| `bgp_lg_peer`     | The whole BGP Looking Glass: collectors, their peer sessions and the learned routes (#566), and the routers it accepts BMP from (#4625) |
| `proxmox_node` | Proxmox VE integration targets (`/proxmox`) |
| `vsphere_target` | VMware vSphere (vCenter) integration targets (`/vsphere`) |
| `unifi_controller` | UniFi Network controllers (`/unifi`) |
| `kubernetes_cluster` | Kubernetes cluster integrations (`/kubernetes`) |
| `docker_host` | Docker host integrations (`/docker`) |
| `tailscale_tenant` | Tailscale tenant integrations (`/tailscale`) |
| `cloud_endpoint` | Cloud connector endpoints — AWS / Azure / GCP (`/cloud`) |
| `meraki_org` | Cisco Meraki organisations (`/meraki`) |
| `panos_firewall` | Palo Alto PAN-OS / Panorama firewalls (`/paloalto`) |
| `opnsense_router` | OPNsense routers (`/opnsense`) |
| `fortinet_firewall` | Fortinet FortiGate firewalls (`/fortinet`) |
| `netbird_instance` | NetBird management instances (`/netbird`) |
| `firewall_feed` | Firewall block-list feeds (`/firewall-feeds`) |
| `ddi_mirror_target` | Commercial DDI mirror sources — Infoblox live mirror + cutover rehearsal (`/migration/ddi-mirror`) |
| `conformity`      | Conformity policies + results + auditor PDF export (#106) |
| `handbook`        | The network handbook (#6031): outline and PDF / Markdown export. Each chapter also needs its own reads |
| `manage_packet_capture` | On-demand packet capture (tcpdump) — start / read / download / delete captures (#59). High-sensitivity (captured bytes can contain plaintext creds/PII); granted to `Network Editor`, not `Viewer`. Every use needs a superadmin (the `is_superadmin` flag or a `*` / `*` role) or a grant that names `manage_packet_capture` itself: a wildcard resource type, such as the Viewer's `read` on `*`, does not reach it, over REST or the Copilot tools. Download is audited. |
| `manage_block_sync` | Active block sync / write-back enforcement (#601) — create/lift SpatiumDDI-owned IP/MAC blocks, arm per-target OPNsense/UniFi enforcement + write-scoped creds, reveal + reconcile. High blast-radius (pushes a real firewall/gateway block that can lock devices out); granted to `Network Editor`, not `Viewer`. Every push is audited and eligible for two-person approval (`admin:manage_block_sync`). |
| `manage_firewall_enforcement` | Arming the *off-prem / broad-blast-radius* firewall write-back targets (#605 / #606) — Palo Alto Dynamic Address Group tag register (User-ID API) and Meraki per-client `Blocked` device policy (cloud Dashboard API). Required **in addition to** `manage_block_sync`. Unlike an OPNsense alias or a UniFi L2 quarantine, these push through a vendor cloud / User-ID surface with a separate write-scoped credential, so it is deliberately granted to **no built-in role** — Superadmin bypasses, and any other grant must be made on purpose. |
| `address_set`     | Named IP range within a subnet carrying its own RBAC scope — delegates edit of a slice without subnet-wide write (#103). Creating a set / resizing its range additionally requires write on the parent subnet. A caller sees the sets of the subnets it may `read`; one holding only `write` / `delete` sees the sets those grants name. The Copilot / MCP tools `find_address_sets` and `count_address_sets` follow the same rule |
| `change_request`  | Queued two-person-approval change requests (#62) — `approve` + `read` for the second-person decision (the underlying operation's permission is *also* required server-side). |
| `provisioning_request` | Self-service request portal (#696) — `write` submits a request for an IP / subnet / DNS record / DHCP reservation, `read` sees your own. Deliberately confers **no** provisioning ability: submitting skips the underlying operation's permission (that inversion is the feature), and the request only becomes a change when a *different* operator who **does** hold that permission approves it. Submitting also needs `read` on the resource the request names (the subnet, block, zone or scope); one the requester cannot read is refused exactly like an id that does not exist, the same filter the request form's picker applies. Approving runs the operation under the approver, with the REST create's own per-resource gate: an address needs `write` on its subnet, or on an address set covering it. Deciding a portal request reuses `approve,change_request`. |
| `report_schedule` | Scheduled report email (#4494) — `/reports/schedules` CRUD and "send now". The report itself also needs its own read grant (`subnet`, `customer`, `audit_log` or `server`), checked when the schedule is saved and again for the schedule owner at every run |
| `wol_schedule`    | Scheduled Wake-on-LAN jobs + run history (#586) — recurring, tag-targeted, calendar-gated fleet wake. Every `/wake-scheduler` schedule and run route admits this type **or** `use_network_tools`. A run wakes a host only if its principal also holds `write` on `subnet` |
| `wol_calendar`    | Subscribed iCal / CalDAV calendars whose all-day spans gate scheduled wakes (#586). Every `/wake-scheduler/calendars` route admits this type **or** `use_network_tools`; listing calendars also admits `wol_schedule` (the schedule editor's picker) |
| `av_flow`         | AV-over-IP flow descriptors + operator-declared reserved multicast ranges (#540) — the Dante / AES67 / SMPTE 2110 layer over the multicast registry |
| `bacnet_device`   | BACnet/IP device registry (#541) — internetwork-unique device instance numbers, vendor/model metadata, BBMD flag + BDT/FDT snapshots |
| `dicom_ae`        | DICOM Application Entity registry (#723) — institution-wide-unique AE Titles, their host/port bindings, and the configured AE→AE association map. Network identity only; this permission never grants access to imaging data, which SpatiumDDI does not store |
| `lorawan_gateway` | LoRaWAN registry (#4747) — gateways anchored to an IPAM address, operator-assigned 24-bit NetIDs, and the DevAddr blocks carved out of each one's Type-derived prefix range (LoRa Alliance Backend Interfaces TS002). One permission type spans all three tables, the same way `multicast` and `av_flow` do for their own registries. No DevEUI/device rows, no root or session keys |
| `tls_cert`        | TLS certificate *monitoring* (#118) — probe targets and the chains other hosts present (`/api/v1/tls-certs/`). Watching someone else's expiry dates; it confers nothing on `certificate_store`, which holds our own private keys, and vice versa |
| `ot_device`       | Industrial / OT device inventory + Purdue zoning (#542) — read-only identification; this permission never grants control-protocol access, which is out of scope entirely |
| `appliance`       | The SpatiumDDI OS appliance on a node — TLS certificate upload and ACME, releases catalogue, slot apply / rollback, container control and logs, host network and firewall, maintenance mode, diagnostic bundle (#134). Fleet management stays superadmin (see `Appliance Operator` below) |
| `dhcp_mac_block`  | DHCP MAC deny-list entries (block a client by MAC) |
| `dhcp_option_template` | Reusable DHCP option-set templates |
| `manage_dns_pools` | DNS pools (GSLB-lite, health-checked members). Writes are superadmin-only on top of this gate; the DNS Editor holds `read` |
| `manage_network_devices` | Network devices (SNMP polling, ARP / FDB / LLDP data) |
| `manage_nmap_scans` | On-demand nmap scans |
| `multicast`       | Multicast group registry |
| `nat_mapping`     | NAT mappings (1:1, PAT, hide) recorded against IPAM addresses and subnets |
| `dnsbl`           | DNS blocklist (DNSBL) reputation checks — the `/api/v1/dnsbl/` routes, behind the `security.dnsbl` module |
| `e911_location`   | E911 dispatchable location (#972) — Emergency Response Locations, bindings, resolver lookups and the HELD / provisioning surfaces (`/api/v1/e911/`), behind the `network.e911` module |
| `e911_resolution_log` | The E911 lookup trail (#3598) — who looked up which device's location, and what they were told (`/api/v1/e911/resolution-log`, the Trail tab, the `find_e911_resolutions` copilot tool). Per-person location history, so it is **separate from `e911_location`** and granted to no builtin role. Reading it needs a superadmin or a grant that names `e911_resolution_log` itself: a wildcard `read` on `*` (the Viewer) does not reach it, because the trail holds per-call location history. Read-only; every read is audited |
| `use_network_tools` | The Tools page (ping / traceroute / dig / whois and the rest), plus Wake-on-LAN sends and, alongside `wol_schedule` / `wol_calendar`, the Wake Scheduler. Waking a host, by hand or by schedule, also takes `write` on `subnet` |
| `*`               | Wildcard — match any resource type                    |

### Copilot Watch service identity (#4405)

Copilot Watch runs unattended as a service user, `copilot-watch`
(`auth_source = "service"`, no password, cannot log in, created on first use).
It is a member of the group "Copilot Watch", which starts with the builtin
Viewer role, so everything it reads goes through the same permission checks as
a person. Narrow it by swapping that group's roles. A run is skipped
(`principal_not_read_only`) if the group holds any action other than `read`.
The service user cannot be edited, given a password or deleted from the Users
page.

## Evaluation rules

1. **Superadmin short-circuits everything.** If `User.is_superadmin=True`
   the check always passes (no audit denial written).
2. **Inactive users are denied** regardless of permissions.

### "Effective superadmin" — legacy flag + RBAC wildcard

Two paths grant superadmin-level access (#190):

- **Legacy column** — `User.is_superadmin=True` set directly on the
  row (seeded `admin`, anyone explicitly flagged in the user-admin
  form).
- **RBAC wildcard** — the user is a member of a group whose role
  carries a `{action: "*", resource_type: "*"}` permission (the
  built-in `Superadmin` role or any clone of it).

Giving a group full rights asks for the confirmation (the step-up) also when a
directory group is mapped into it, even while it has no member (see
[Authentication](features/AUTH.md)).

Both pass `require_permission` gates identically. For endpoints with
`Depends(require_superadmin)` (or an inline `is_effective_superadmin`
check), both also admit — without this unification, users provisioned
via LDAP / OIDC / SAML and mapped into a Superadmin-role group passed
every `require_permission` check but 403'd on hand-rolled superadmin
helpers (the canonical pre-#190 bug).

Carve-out: the legacy-flag path keeps admitting **inactive**
superadmins so a disabled bootstrap admin can still reach diagnostic
surfaces during incident triage. The wildcard-permission path still
requires `is_active=True` because `user_has_permission` short-circuits
on inactive.
3. **Match algorithm** for a given check (`action`, `resource_type`, `resource_id`):
   - Walk every role in every group the user is a member of.
   - A permission entry matches when:
     - `entry.action == "*"` or `entry.action == action` or
       (`entry.action == "admin"` and `action ∈ {read, write, delete, admin}`), AND
     - `entry.resource_type == "*"` or `entry.resource_type == resource_type`, AND
     - `entry.resource_id` is missing/empty/`"*"`, OR `entry.resource_id == resource_id`.
   - Any single matching entry grants the permission.
4. **Unscoped vs scoped checks.** A permission with `resource_id` set cannot
   satisfy an unscoped check (one passed without `resource_id`). This prevents
   "I have write on *this one* subnet" from accidentally granting "write on
   subnets in general".
   **Placing a child under a block (#3425).** Creating a subnet in a block,
   allocating one from it, moving a subnet or block into it, and applying a
   plan anchored on it need `write` on that **target block** as well as the
   check on the thing being created or moved. A grant scoped to the block (or
   an unscoped one) passes. A grant scoped to the block's **space does not
   cover the blocks in it**, exactly as it does not for `PUT /ipam/blocks/{id}`:
   grants match ids, not ancestry. A refusal is a 403 naming the target block
   (its CIDR and name only when the caller may read it, otherwise its id). A
   self-service subnet request needs this of the **approver**, not the
   requester: an approver without `write` on the block gets a 403 and the
   request stays pending for one who has it.
   **Growing into a block (#3439).** A resize is grow-only, so resizing a subnet
   needs `write` on its parent block (a block resize applies the same check
   to its parent block, though a nested block cannot grow into its ancestor
   today). The preview lists the refusal as a
   `permission` conflict; the resize itself is a 403. A top-level block has no
   parent block and is unaffected.
   **IPAM subnets (#2438).** A `read` / `write` grant scoped to one subnet
   reaches that subnet and its addresses and nothing else. The routes it
   opens are an allow-list, so a route added later stays closed to it until
   it is listed: the subnet's own reads (detail, addresses, aliases, domains,
   effective DNS / DHCP / fields, network context, next-IP preview, probe
   policy, reconciliation, utilization history), `PUT /ipam/subnets/{id}`,
   `POST /ipam/subnets/{id}/addresses`, and the subnet list, which is
   narrowed to the granted subnets. It also reaches the address routes that
   name an address by its own id (#5338): `PUT` / `DELETE
   /ipam/addresses/{id}` (the delete also needs `delete` on the subnet), the
   address's aliases, and `POST /ipam/addresses/bulk-edit` / `bulk-delete`,
   each checked against the address's own subnet. An address the holder can
   neither read nor write answers there as an unknown id does: `404 IP
   address not found`, or `not_found` in a bulk result. Through the scoped
   grant the holder may not point the subnet at another resource (block, customer, site, VLAN,
   DHCP server group, DNS server groups, DDNS domain), nor name a DNS zone,
   on the subnet or on an address, that the subnet does not already publish
   into unless they hold `write` on that `dns_zone`. A collision warning
   on an address create or edit says that a hostname or MAC is in use but not
   where, when the row is in a subnet the holder cannot read. Spaces,
   blocks, other subnets, the DNS drift report, NAT mappings, delete /
   resize / split / merge / next-IP / bulk / DNS-sync, and the other
   address routes (profile, wake) stay refused unless a type-level grant
   covers them.
   **IPAM spaces and blocks, customers, sites and providers (#3039).** A
   `read` / `write` grant scoped to one IP space, one IP block, one customer,
   one site or one provider reaches that item's detail (`GET`), its edit
   (`PUT`) and the collection, which is narrowed to the granted items, and
   nothing else. The grant names the item itself: it does **not** inherit down
   a tree (a block grant does not reach child blocks or the subnets inside it,
   a space grant does not reach its blocks), and delete, create and every
   other route of the type stay refused unless a type-level grant covers them
   (a customer's `/summary` too). Through the scoped grant the holder may not
   point the item at another resource (DNS / DHCP server groups, zones, DDNS
   domain, VRF, ASN, customer, site, parent block / site, a provider's default
   ASN), nor change a setting the subnets underneath inherit from a space or
   block (DDNS on / policy / TTL / inherit, the DNS and DHCP inherit switches,
   split-horizon, do-not-probe), since those subnets are outside the grant;
   re-sending the current value passes. Global search finds the granted
   space, block or site (and no other), and the console's IPAM tree lists
   a block-scoped holder's granted blocks in place of the spaces it may not
   read (#3134).
   **IPAM address sets (#103).** A `write` / `admin` grant on an address set
   (the Address Set Editor role, scoped to one set) reaches an allow-list of
   address routes and nothing else in IPAM: create, next-IP, bulk-allocate
   (preview and commit), edit and delete an address, add and remove its
   aliases, bulk-edit and bulk-delete addresses, deprecate stale IPs, and the
   address import (preview and commit). Each of those checks every address it
   touches against the set's range, so the holder changes only addresses
   inside the sets it holds. Like a subnet-scoped holder, it publishes only
   into the zones the subnet uses, or a zone it holds `write` on (#3636).
   Deleting an address, or one of its aliases, takes a `delete` grant that
   covers that address: `delete` on subnets, or on an address set holding
   it, so a `delete` grant on one set does not reach addresses outside it,
   whatever `write` the caller holds. Every other mutating IPAM route,
   including one added later, refuses such a holder with 403 until it is listed
   (`_ADDRESS_SET_ROUTES` in `backend/app/api/v1/ipam/router.py`). Reads
   still need a normal read grant.
5. **Privilege ceiling on role / group edits (#400 C4).** When a non-superadmin
   creates or edits a role's permission set (or assigns roles to a group), every
   permission they add must be one they *themselves* effectively hold —
   `user_has_permission(editor, entry)` must pass for each entry in the new set,
   and no entry may carry a wildcard (`*`). The editor must hold each entry
   through a static role: a permission held only through a live time-bound
   grant is not one they can grant onward, or a grant meant to lapse could be
   turned into a role, a membership or a longer grant that does not. This
   stops, say, an IPAM editor from
   minting a `{*, *}` role and assigning it to their own group to escalate.
   Superadmins (either path in the section above) are exempt by rule 1.

   A group's roles, plus its live time-bound grants, are what its members hold,
   so the same ceiling bounds every change to who holds them:

   - **adding or removing a member** — against every role the group carries
     (the ones it keeps and the ones the same edit attaches) and its live
     time-bound grants. Resending the unchanged member list is not a change;
   - **detaching a role** from a group, **deleting a group**, **changing or
     deleting a role** (its current permissions as well as the new ones), and
     **revoking a wildcard time-bound grant** (revoking any other grant only
     narrows access, so a group admin may do it).

   So only a superadmin can change the membership of a group that carries a
   wildcard permission. A refusal is a 403 with a `denied` audit row.
   Group membership synced from an identity provider at sign-in is not bounded
   by this: it follows the provider group mappings, which only a superadmin
   configures.

   A group bound to a [tenant](#tenant-users-4263) is narrower still: only a
   superadmin may remove a member from it or delete it, because either ends
   that member's confinement. A sign-in keeps the membership of a bound group
   that no mapping of the provider names.

   Work done for somebody who is not signed in to the request at that moment (a
   scheduled record change, a wake schedule's timed run or its preview, a
   portal request's preview) reads the same two, as they are at that moment: a
   live time-bound grant counts, and one that has run out or was revoked, a
   group the user has left and a disabled account do not.
6. **At least one active superadmin.** Any change that would leave no active
   superadmin — through the `is_superadmin` flag or a `{*, *}` role — is refused
   with 409 and a `denied` audit row: disabling, un-flagging or deleting a user;
   removing a member from, detaching a role from, or deleting a group; changing
   or deleting a role. A superadmin who holds `{*, *}` only through a time-bound
   grant does not count, since the grant lapses on its own; so revoking such a
   grant is never refused by this rule. The check and the change it guards run
   under one advisory lock, so two concurrent changes cannot each remove one of
   the last two superadmins.

### IPAM: each route needs its own type (#3058)

Every route under `/api/v1/ipam` needs the HTTP method's action on the type it
serves, listed per route in `_IPAM_ROUTE_TYPES`
(`backend/app/api/v1/ipam/router.py`). Until #3058 the IPAM gate admitted a
type-level grant on *any* IPAM type, so a role holding only `read` on
`nat_mapping` or `custom_field` read every space, block, subnet and address.
A route missing from the map admits no type-level grant at all, and
`backend/tests/test_ipam_route_types.py` fails until it is classified.

| Routes | Needs |
|---|---|
| `/spaces…` | `ip_space` |
| `/blocks…`, the aggregation snoozes, `/plans…` (except `POST /blocks/{block_id}/allocate-subnet`, which needs `write` on `subnet` and, as well, `write` on the target block — see the #3425 paragraph above) | `ip_block` |
| `/subnets…`, including the subnet's own addresses, aliases, network context and reconciliation | `subnet` |
| `/addresses/{id}` reads, address search, stale-IP / hygiene / vendor reports | `ip_address` |
| Address writes: create, next-IP, bulk-allocate, edit, delete, aliases, bulk edit / delete, profile, wake, stale-IP deprecate, address import | `subnet` (the action of the method; the handler also checks the row's subnet, or an address set covering the address, #103) |
| `/nat-mappings…` | `nat_mapping` |
| `/templates…` | `manage_ipam_templates`; applying one (`/apply`, `/reapply-all`) also needs `write` on the block or subnet it is stamped onto, and on `subnet` when it carves child subnets. Applying follows the same rules as editing: a grant scoped to that one block or subnet cannot stamp a binding or DNS zone that the edit would refuse. Creating or editing a template holds the values it names or changes to those rules too: without `write` on every `subnet` (subnet template) or `ip_block` (block template), an editor cannot set, change or clear its DNS server group, DHCP server group or DDNS domain. In a subnet template, such an editor needs `write` on each DNS zone they add and each one they remove, and on the old and the new main zone when they change or clear it (also when the template names that zone among its additional zones), and cannot make a template that left DDNS at its defaults start setting it. In a block template, they cannot change the DNS zones or the DDNS settings; adding or changing its child layout also needs `write` on `subnet`. A value left as it was passes |

A route whose answer carries several types needs each of them:

| Route | Needs |
|---|---|
| Block free space, available subnets, aggregation suggestions, plan allocation, space find-free | `ip_block` and `subnet` (free space is the subnets' occupancy inverted) |
| Subnet / block / space DNS-sync summary and preview | the container's type and `ip_address` |
| Whole-space import (preview and commit) | `ip_block` and `subnet` (the commit already checked both) |
| `GET /export`, `GET /export.pdf` | `ip_space`, `ip_block`, `subnet` and `ip_address` |

`effective-*` routes need the type of the item they are asked about: the
values a subnet inherits from its block and space are part of how the subnet
behaves. A `read` on `subnet` reaches that subnet's addresses through its own
routes, as a grant scoped to one subnet does (#2438); the address routes that
are not under a subnet (by id, search, reports) need `ip_address`. The console's
**Find IP addresses** button is disabled without it.

An API token bound to subnets (#374) is checked against its owner's grants
this way, and is narrowed to its subnets (and their blocks and spaces) as
before: its `subnet` grant lets it through on `ip_space`, `ip_block` and
`ip_address` too, and the route then answers for its subnets only. Each grant's
action holds on its own row: `read` on one subnet and `write` on another writes
only the second (see [`features/AUTH.md`](features/AUTH.md)).

The Copilot / MCP IPAM tools follow the same rule: `list_ip_spaces` needs
`ip_space`, `list_ip_blocks` `ip_block`, the subnet tools `subnet` and the
address tools `ip_address`. `count_ipam_resources` and `find_by_tag` answer
for the types the caller can read and leave the rest out.

**Upgrading.** A custom role that relied on one IPAM grant to read the rest of
IPAM loses those reads. Add `read` on each type the role should see —
typically `ip_space`, `ip_block`, `subnet` and `ip_address` together. The
built-in roles keep what they had (`Auditor` and `Compliance Editor` gain
`read` on `ip_space` and `ip_block`, which their subnet read used to open).

### Bulk deletes need `delete`

Router-level gates derive the action from the HTTP method (GET `read`,
POST/PUT/PATCH `write`, DELETE `delete`). A POST that removes many rows at
once — every `POST .../bulk-delete`, and `POST /ipam/subnets/{id}/orphans/purge`
— removes them exactly as `DELETE` does, so it requires `delete` on the same
resource type as the single-row route, not `write`. A role holding `write`
without `delete` is refused on both. The list lives in
`MULTI_ROW_DELETE_SUFFIXES` in `app/core/permissions.py`. Routes with their own
gate (domains, nmap, pcap) require `delete` explicitly.
`tests/test_bulk_delete_requires_delete_action.py` walks the route table: it
checks every listed route against a write-only role, and fails on a POST route
named like a multi-row delete (`purge`, `prune`, `clear`, `remove`, …) that is
neither on the list nor reviewed as something else.

### DNS: each route needs its own type (#3073)

Every route under `/api/v1/dns` that the DNS router serves needs the HTTP
method's action on the type it serves, listed per route in `_DNS_ROUTE_TYPES`
(`backend/app/api/v1/dns/router.py`; the two `/dns/tools` routes in
`_DNS_TOOLS_ROUTE_TYPES`, `backend/app/api/v1/dns_tools.py`). Until #3073 the
DNS gate admitted a type-level grant on *any* of `dns_group`, `dns_zone` and
`dns_record`, so a role holding only `read` on `dns_group` or on `dns_record`
listed every group, server, zone and record. A route missing from the map
admits nobody, and `backend/tests/test_dns_route_types.py` fails until it is
classified.

| Routes | Needs |
|---|---|
| `/groups`, `/groups/{id}`, servers, server options and trust anchors, forwarder presets, DNSSEC policies, views, ACLs, TSIG keys, dynamic-update capabilities, a server's events / rendered config / `rndc status` (except `POST /servers/{server_id}/apply-record`, which is superadmin-only: its handler takes `SuperAdmin`, so no grant reaches it) | `dns_group` |
| `/groups/{id}/zones`, a zone and its settings (DNSSEC, move), zone templates, the TLD registry | `dns_zone` |
| `/groups/{id}/records`, a zone's records (list, create, edit, delete, bulk), zone-file and spreadsheet import, apply a template to a zone (preview and apply), sync with server, the import template, `/tools/propagation-check`, `/tools/default-resolvers` | `dns_record` |

A route whose answer carries several types needs each of them:

| Route | Needs |
|---|---|
| Zone export (one zone or the whole group), delegation preview and delegate-from-parent | `dns_zone` and `dns_record` |
| Zone drift (a per-server report) | `dns_group`, `dns_zone` and `dns_record` |
| A server's zone state; a zone's per-server state; a zone's update ACL (it names the group's TSIG keys) | `dns_group` and `dns_zone` |
| A server's pending record ops | `dns_group` and `dns_record` |

The import previews and commits and sync-with-server, which answer with the
zone's existing records, also need `read` on `dns_record`. Where sync-with-server
would take over a zone that is live at a hosted provider, it also needs `write`
on `dns_group`.

An API token bound to DNS zones (#374) is checked against its owner's grants
this way, and narrowed to its zones: its `dns_zone` grant lets it through on
`dns_group` and `dns_record` too, and the route then answers for its zones
only. A route keyed on a server group or a server (`{group_id}`,
`{server_id}`) admits the token only for a group one of its zones sits in, and
`GET /groups` lists only those groups; before #3073 such a token read every
group's servers, views, ACLs and TSIG key names. A write under a group or server that names no zone of the
token's (a new zone, a view, a TSIG key) is refused. Grants scoped to one zone
keep working where a handler checks
the zone itself (the IPAM subnet DNS pinning, for one).

The Copilot / MCP DNS tools follow the same rule: the server-group, server,
view, option and DNSSEC-policy tools need `dns_group`, `list_dns_zones` and
the zone DNSSEC / update-ACL tools `dns_zone`, and the record tools
(`query_dns_records`, `list_dns_records`) `dns_record`. A tool whose REST
twin needs several types checks each of them: `export_dns_zone_records` needs
`dns_zone` and `dns_record`, `find_dns_zone_drift` all three, and
`find_zone_update_acls` and `find_dns_secondary_health` `dns_zone` and
`dns_group`. The DNS server traffic chart
(`/metrics/dns/timeseries`) needs `read` on `dns_group`, and tag search shows
zones to a `dns_zone` reader and records to a `dns_record` reader.

**Upgrading.** A custom role that relied on one DNS grant to read the rest of
DNS loses those reads. Add `read` on each type the role should see —
typically `dns_group`, `dns_zone` and `dns_record` together (the DNS page
starts at the server groups). The built-in roles keep what they had
(`Auditor` and `Compliance Editor` gain `read` on `dns_group` and
`dns_record`, which their zone read used to open).

## Tenant users (#4263)

Multi-tenancy phase 1 of #695 adds a boundary *around* the grammar above rather
than a new entry in it. A **tenant** owns IP spaces; a **group** bound to a tenant
makes its members **tenant users**. Roles keep their meaning: a tenant user holding
`IPAM Editor` edits IPAM, but only inside the tenant's spaces, with no id list in the
role and nothing for the role to name when a subnet is added later.

| Question | Answer |
| --- | --- |
| Who is a tenant user? | A user, not an effective superadmin, with at least one group whose `tenant_id` is set. Users of several tenant groups are confined to the union of those tenants; one tenant group plus an ordinary group still makes a tenant user. |
| Who is never confined? | An effective superadmin (the legacy flag or a `*` / `*` role). A group bound to a tenant therefore cannot carry a `*` / `*` role: the API refuses that combination (422). |
| How do tenant and role combine? | The role decides *what* the user may do, the tenant decides *where*. Both must allow: a refusal by either wins. |
| What do they see? | Spaces whose `tenant_id` is theirs, and every block, subnet and address under them. Anything else is **absent**: a guessed id answers `404`, never `403`, so existence is not revealed. This holds for lists, detail, address search, free space, the planner, imports and exports, utilization history and the IPAM reports, global search (IPAM types only) and the Copilot / MCP tools that declare themselves tenant-aware. Populate from DNS is refused (`403`), and the NAT mapping count on an address reads 0, as the DNS and NAT pages are refused. |
| What if the route is not tenant-aware? | It answers `403` ("This endpoint is not available to tenant users"). The default is closed, so a feature added later starts closed for tenants until someone decides how it behaves. DNS, DHCP, audit, alerts, dashboards, settings, integrations, users and groups are all in this state in phase 1. The refusal is audited ([below](#refusals-are-audited)). The console does not send the requests it knows will be refused, sends a tenant user who reaches the dashboard on to IPAM, and on the About page shows the version without the licence, NOTICE and library files. `GET /api/v1/version` answers a tenant user with the version alone. |
| Can a tenant user write outside the tenant? | No. A new space lands in the user's own tenant (a user of several tenants must name one), moving a space to another tenant or assigning a DNS / DHCP server group to an IPAM row is refused, and a block or subnet under another tenant's space is not found. Neither can a tenant user name a template, VLAN, VRF, ASN, customer, site or owner in a request (`403`): those lists are shared by the whole install. A value a row already holds may be sent back or cleared. An aggregation suggestion can be snoozed, dismissed or cleared only on a block of the user's own tenant. |
| API tokens | A token may be pinned to a tenant (`tenant_id` on create). A pin only narrows: for a tenant user it intersects with their own tenants, so a token pinned to a tenant its owner does not belong to sees nothing. The existing resource-bound tokens (#374) are unaffected, and combine with tenancy as an intersection. |
| An install with no tenants | Behaves exactly as before: nothing is bound, nothing is filtered. |

Enforcement is one rule in one place (`app/services/tenancy.py`): the auth dependency
stores the user's tenants on the request's database session, and an ORM hook then adds
the tenant predicate to every `SELECT` over an IPAM model, joins and subqueries
included, the same way the soft-delete filter works. A trashed row of another tenant is
as invisible as a live one (the filter does not depend on `include_deleted`). Raw SQL over
IPAM tables is not covered by the hook and must filter by hand.

Managing tenants (create, assign spaces, bind groups, pin tokens) is superadmin-only.
The `ipam.tenants` feature module gates the Tenants page and routes only; it is not what
confines a bound group, so turning it off never widens anyone's access.

## Built-in roles (seeded on first start)

| Role           | Permissions                                                  |
| -------------- | ------------------------------------------------------------ |
| `Superadmin`   | `[{"action": "*", "resource_type": "*"}]`                    |
| `Viewer`       | `[{"action": "read", "resource_type": "*"}]`                 |
| `IPAM Editor`  | `admin` on `ip_space`, `ip_block`, `subnet`, `ip_address`, `address_set`, `vlan`, `nat_mapping`, `custom_field`, `manage_ipam_templates`, `customer`, `site`, `provider`, `network_service`; `read` on `alert` |
| `DNS Editor`   | `admin` on `dns_zone`, `dns_record`, `dns_group`, `dns_blocklist`, `certificate_store`; `read` on `manage_dns_pools`, `alert` — create, edit and delete zones, records, views and ACLs, and the entries and exceptions of existing blocklists; manage the TLS certificate store DoT / DoH / DoQ serve from (#3067), short of making a certificate the Web UI certificate. Infrastructure stays superadmin-only (see below), including the server-group options that turn a DoT / DoH / DoQ listener on. Holds no `read` on `server`, so the DNS query log and its analytics, Top DNS clients, DNS threat analytics and the Windows event log are refused (#3453) |
| `DHCP Editor`  | `admin` on `dhcp_server`, `dhcp_scope`, `dhcp_pool`, `dhcp_static`, `dhcp_client_class`, `dhcp_option_template`, `dhcp_mac_block`; `read` on `subnet` (so each scope is named by its network, #6795) and `alert` — create, edit and delete scopes, pools, static assignments, client classes and device policies, option templates, phone and PXE profiles, and MAC blocks; acknowledge rogue-responder and router-advertisement findings. Infrastructure stays superadmin-only (see below). Holds no `read` on `server`, so the DHCP activity log, the Windows DHCP audit log and the Windows event log are refused (#3453) |
| `Network Editor` | `admin` on `manage_network_devices`, `manage_nmap_scans` (nmap `extra_args` are allowlisted, #1223), `manage_packet_capture`, `manage_block_sync`, `use_network_tools`, `manage_asns`, `vrf`, `circuit`, `multicast`, `av_flow`, `bacnet_device`, `dicom_ae`, `ot_device`, `lorawan_gateway`, `network_service`, `overlay_network`, `routing_policy`, `application_category`, `customer`, `site`, `provider`, `tls_cert`, `dnsbl`, `e911_location`; `read` on `ip_space`, `subnet`, `ip_address` (the lists the multicast, AV, OT and BACnet creates pick from, #4635), `alert` |
| `Auditor`        | `read` on `conformity`, `audit_log`, `ip_space`, `ip_block`, `subnet`, `ip_address`, `dns_group`, `dns_zone`, `dns_record`, `dhcp_scope`, `dhcp_pool`, `tls_cert`, `handbook`, `alert` — external auditor account, can view conformity dashboard + pull the auditor PDF + verify supporting evidence without making changes |
| `Compliance Editor` | `admin` on `conformity`, `read` on `audit_log`, `ip_space`, `ip_block`, `subnet`, `ip_address`, `dns_group`, `dns_zone`, `dns_record`, `dhcp_scope`, `dhcp_pool`, `alert` — for the team that authors / tunes conformity policies without touching operational config |
| `Address Set Editor` | `admin` on `address_set` (#103); `read` on `alert` — delegated edit of a named IP slice within a subnet without subnet-wide write. Grant on a specific address-set id to scope a department admin to just their slice. Creating / resizing a set still requires write on the parent subnet. |
| `Change Approver`  | `approve` + `read` on `change_request` (#62); `read` on `alert` — the second-person decision capability in the two-person approval workflow. Reading the queue needs no grant for your own rows (#1863): any signed-in user sees, and may cancel, the requests they made themselves; `read` widens nothing, and seeing every row takes `approve`. Approving a specific request *also* requires the underlying operation's permission (e.g. `delete,subnet`), enforced server-side. A permanent delete (subnet, block, space, DNS zone, DHCP scope), a DHCP server group delete, a Trash purge and a change to the approval workflow itself need an approver who is a superadmin; for anyone else the request stays pending and its Approve is refused with that reason (#4790, #5229). |
| `Findings Analyst` | `read` + `write` on `ai_finding` (#4405); `read` on `alert` — triages Copilot Watch findings (acknowledge, dismiss, reopen) without any other access. Needs the `ai.watch` module on |
| `Requester`        | `write` + `read` on `provisioning_request` (#696); `read` on `alert` — the low-privilege half of the request workflow, meant to be granted broadly (a whole department, not just the network team). Holders can ask for an IP / subnet / DNS record / DHCP reservation and see their own requests; they cannot provision anything, cannot see anyone else's requests, and cannot approve. The role carries no `read` on subnets, blocks, zones or scopes: grant `read` on the ones a department may request into, or submits are refused. |
| `Appliance Operator` | `admin` on `appliance` (#134) and `certificate_store` (#3067); `read` on `alert` — runs the SpatiumDDI OS appliance on a node (TLS cert upload and ACME, the read-only releases catalogue, node-local slot apply and rollback, container start/stop/restart + live logs, host network + firewall config, maintenance mode, diagnostic bundle download) for ops staff who manage a node's lifecycle without full superadmin over the DDI data plane. **Fleet management still needs a superadmin** (#2620): the upgrade-image store, every Fleet member action (approve, role assignment, OS upgrade, reboot), MetalLB, the kube-api CIDRs and pairing codes. |

Built-in roles (`is_builtin=True`) can be cloned but not deleted.

The Viewer's `read` on `*` does not reach what takes a superadmin whatever a
role grants (#6801): among them users, sign-in providers, webhooks, the Trash,
backups, tenants, AI providers, tools and usage, Platform Insights,
diagnostics, the Windows cutover plans and the server lists of the DNS and DHCP
importers.

### DNS and DHCP: data writes vs infrastructure (#1861)

Until #1861 the DNS Editor and DHCP Editor descriptions promised "Full CRUD"
while almost every DNS and DHCP write route also took `SuperAdmin`, so the
roles could read everything and write DNS records and little else. The
everyday data routes now check the role's own resource permission, with the
HTTP method's action (`write` for POST / PUT, `delete` for DELETE), so the
Editor roles grant the writes they always claimed to:

| Surface | Gate |
|---|---|
| DNS zones (create, from template, edit, delete) | `write` / `delete` on `dns_zone` |
| DNS records, bulk create, zone-file import | `write` / `delete` on `dns_record` (a `replace` import that would remove records also takes `delete`; the import preview and commit, which answer with the zone's existing records, also take `read` on `dns_record`, as the record list does) |
| DNS views and named ACLs | `write` / `delete` on `dns_group` |
| Blocklist entries and exceptions | `write` / `delete` on `dns_blocklist` |
| DHCP scopes, phone profiles, PXE profiles | `write` / `delete` on `dhcp_scope` |
| DHCP pools / static assignments | `write` / `delete` on `dhcp_pool` / `dhcp_static` |
| DHCP client classes and device policies | `write` / `delete` on `dhcp_client_class` |
| DHCP option templates (applying one to a scope also takes `write` on `dhcp_scope`) | `write` / `delete` on `dhcp_option_template` |
| DHCP MAC blocks | `write` / `delete` on `dhcp_mac_block` |

**Infrastructure stays superadmin-only**: DNS and DHCP server groups and
servers (create, edit, delete, move, credentials, pause / resume, approve,
sync), DNS server options and trust anchors, TSIG keys, DNSSEC signing, key
rollover and policies, dynamic-update ACLs, zone moves between groups,
blocklist lists themselves (subscriptions, feeds, profiles, assignments,
refresh), DNS GSLB pools (their health checks probe the network), Windows
DHCP failover relationships, DHCP lease deletion, every importer and the
cutover, and agent registration. Inside an opened route, three things stay
superadmin-only as well: `?permanent=true` on a zone or scope delete (as on
the IPAM deletes), and changing a zone's `dnssec_enabled` /
`dnssec_policy_id`, `dynamic_update_enabled` or `auto_tls_probe` (sending
the current value back is not a change, so an edit dialog still saves).

`backend/tests/test_builtin_roles_match_routes.py` holds the built-in roles
to the routes: each role's promised routes must be reachable on its grants,
every write grant must back one of them, and every other DNS / DHCP write
route must take `SuperAdmin`. `backend/tests/test_dns_dhcp_editor_roles.py`
drives the same promises through the API.

> **Feature-module gating.** The `Change Approver` role only matters when
> the default-off `governance.approvals` feature module is enabled, and
> `Address Set Editor` when `ipam.address_sets` is enabled.

## Using the helpers

```python
from app.core.permissions import require_resource_permission, user_has_permission

# Router-level: GET=read, POST/PUT=write, DELETE=delete
router = APIRouter(dependencies=[Depends(require_resource_permission("subnet"))])

# Fine-grained inside a handler:
subnet = await db.get(Subnet, subnet_id)
if not user_has_permission(current_user, "write", "subnet", subnet.id):
    raise HTTPException(403, "Permission denied on this subnet")
```

See `backend/app/core/permissions.py` for the full API.

### Every read route declares its permission

A `GET` route that takes only `CurrentUser` answers every signed-in account,
whatever its role grants. So every `GET` route carries a permission
dependency — a `require_*permission` factory or `SuperAdmin` — unless it is
listed in `NO_PERMISSION_DEPENDENCY` in
`backend/tests/test_get_routes_declare_permission.py` with the reason: it is
reachable before sign-in, it is authenticated by something other than a user
session (an agent JWT, a signed download URL, a feed token), it returns only
the caller's own rows, it serves static reference data or settings the UI
shell needs, or the handler checks the permission itself. That test walks the
served route table and fails for a new unlisted route, and for a listed route
that has since gained a dependency.

A rollup over several resource types (the Network and Integrations dashboard
tabs, the DNS / DHCP traffic series) needs `read` on at least one of the types
it summarises, and fills only the panels whose type the caller can read, so it
never shows more than the resources' own routes would. The tag autocomplete
(`GET /tags/keys`, `/tags/values`) follows the same rule per table: it offers
tags only from the tables whose rows the caller can read, each type on its own
(address tags take `read` on `ip_address` or `subnet`, the two routes that show
them), never from a row in the Trash, and an empty list when there are none.

## Refusals are audited

Every 403 the permission gates produce leaves a `denied` audit row, including a
refusal from a route that takes `SuperAdmin` (recorded as `access` on
`superadmin`, #2304). A 403 a handler raises itself, after its own
`user_has_permission` check, is recorded too (#3644): the API's 403 handler writes
a `denied` row (`endpoint` as the resource, the method and path as the display)
when the caller was authenticated and no gate already wrote one. Prefer a gate,
or `SuperAdmin` for a superadmin-only handler, because the row then names the
permission refused. A refusal with no request to attribute (the approval engine)
leaves no row. Where a route needs `action` on several types at once, the row
names the first of them the caller does not hold (#6126); the 403 itself lists
all of them.

Two refusals are made while the request is being authenticated, before any gate,
and leave the same `endpoint` row (#6316): a tenant user on a route that is not
tenant-aware, and an API token bound to subnets or zones on a route that cannot
be limited to them. The other 403s made there write no row: a disabled account,
a password change required, and a token scope that does not cover the request.
Each refused request is one row; nothing folds or caps them.

## The console mirrors the server, it does not enforce

The API is the enforcement point (non-negotiable #3). The console reads the
caller's grants from `GET /api/v1/auth/me/permissions` through
`usePermissions()` (`frontend/src/hooks/usePermissions.ts`) only so it does not
offer a write the server would refuse: a control the user may not use stays in
place, disabled, with the reason as its tooltip (`permissionGate()`, #1155), or
is hidden where a whole surface is superadmin-only. Each gate asks exactly what
its route asks — `can(action, resource_type)` for a router or handler permission
check, `isSuperadmin` (reason `NEEDS_SUPERADMIN`) for a handler that takes
`SuperAdmin` whatever the grants. One deliberate exception: a bulk delete is
gated on `delete`, although most `POST …/bulk-delete` routes are admitted by the
router's method gate as `write` (only Domains checks `delete` inline); the
console asks what the action does rather than widen a delete to every writer. Appliance actions use
`useApplianceAdminGate()` (`admin` on `appliance`); the certificate store's
controls ask `certificate_store` (or `admin` on `appliance`), and its
activation controls `admin` on `appliance`. When you add a write control,
gate it the same way, and give its mutation an error display so a refusal the
console could not predict still says why (#1338–#1342).
