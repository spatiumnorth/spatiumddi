# IPAM Feature Specification

> **Implementation status:** Full hierarchical CRUD (spaces, blocks with nesting, subnets, addresses); next-available allocation that skips dynamic DHCP pool ranges; orphan soft-delete + bulk orphan purge modal; block utilization rollup via recursive CTE; block/subnet overlap validation via PostgreSQL `cidr &&` operator; **grow-only subnet + block resize** with blast-radius preview, cross-subtree overlap scan, typed-CIDR confirmation gate, and pg advisory lock during commit; **subnet planner** at `/ipam/plans` (draggable multi-level CIDR design saved as `SubnetPlan` rows, validated live, applied transactionally); **planning tools** — CIDR calculator at `/tools/cidr`, address planner that packs `{count, prefix_len}` requests into block free space, aggregation suggestion banner for clean-merge opportunities, free-space treemap toggleable from the Allocation map header; block-detail bulk-select reaches parity with the space view (child blocks selectable + bulk-deletable alongside subnets); DNS assignment inheritance (space → block → subnet) with dual-listbox picker for additional zones and shared `ZoneOptions` primary/additional separator across Create / Edit / Bulk-edit flows; DNS sync check (subnet / block / space scope) reconciling missing, mismatched, and stale records, with a `[Sync ▾]` dropdown (DNS / DHCP / All) on the subnet header plus result modals for each; **scheduled IPAM ↔ DNS auto-sync** (opt-in Celery beat task gated on `PlatformSettings.dns_auto_sync_enabled`); reverse-zone auto-create + backfill; IP aliases (CNAME/A tied to the IP, auto-cleaned on purge) with single-step delete confirmation + query-invalidation fix for the subnet Aliases tab; VLAN association (router + VLAN columns); DHCP scope/pool/static linkage with per-IP pool-membership badge, **pool boundary rows in the IP listing**, and **dynamic-pool allocation gates** (a force-overridable 409 warning on manual allocation, skipped by `/next-ip`); static DHCP creation flow integrated into Allocate IP; drag-drop reparenting; **bulk-edit IPs with per-field opt-in toggles** (status, description, tags-merge-or-replace, custom-fields merge, DNS zone); **IP assignment collision warnings** (FQDN + MAC collisions across any subnet; 409 with `force`-flag reconfirm); import/export (CSV/JSON/XLSX) with UTC-timestamped filenames + **subnet-scoped IP address importer**; custom fields per resource type with inherited-value placeholders on Edit Subnet / Edit Block modals; **global search v2** (Cmd/Ctrl+K palette over twenty permission-filtered resource types, relevance-ranked in SQL, trigram-indexed, with scope chips, recent searches and go-to-page commands — see §10); **mobile-responsive layout** (sidebar drawer, horizontally scrollable tables, modals cap at `95vw`); every modal is draggable (`bg-black/20` backdrop, Esc close). **IPv6:** storage, UI, subnet create, AAAA/PTR sync, `/blocks/{id}/available-subnets` up to `/128`, per-block "Find by size" with family-aware prefix options, next-available allocation (`sequential` / `random` / `eui64` strategies, defaulting to `Subnet.ipv6_allocation_policy`), and Kea Dhcp6 scope rendering with v6 option-name translation all land.

## Overview

The IPAM module is the core of SpatiumDDI. It manages the hierarchy of IP space from broad routing domains down to individual IP addresses. All other modules (DHCP, DNS) reference IPAM resources.

---

## 1. IP Hierarchy

<p align="center">
  <img src="../assets/diagrams/ipam-containment.svg" alt="IP hierarchy — containment model" width="900"/>
</p>

### IP Space
- Represents a **VRF** or isolated routing domain (e.g., "Corporate", "Internet", "OOB")
- IPs in different spaces may overlap without conflict
- One space can be marked `is_default` for simplified deployments

### IP Block
- Aggregate/supernet range (e.g., `10.0.0.0/8`, `172.16.0.0/12`)
- Used for **organizational grouping** — you cannot directly assign IPs to a block
- Blocks can be **nested** (a /16 block inside a /8 block)
- Sub-blocks and subnets are children in the tree

### Subnet
- The primary unit of management — a routable network with a gateway
- IPs are allocated, tracked, and assigned at the subnet level
- Subnets cannot overlap within the same IP Space
- Subnets in *different* IP Spaces **may** overlap (VRF semantics) — but overlapping spaces must use **disjoint DHCP and DNS server groups**: one Kea server cannot serve two same-prefix subnets, and one DNS group cannot hold two same-name reverse zones. Enforced per #844 (scope create/activate `409`; reverse-zone attach refused)

### Subnet Holds (#4492)

A **hold** sets a CIDR aside for a future project, with a reason, an optional
owner (user, group, customer) and an optional expiry. It is its own row, not a
`reserved` subnet, so it creates no gateway, placeholder addresses, reverse
zone or DHCP scope.

- **What a hold blocks.** Every path that gives a subnet a CIDR refuses an
  overlap with an *active* hold with `409`: create, trash restore,
  allocate-next-subnet, resize (preview lists it as a `subnet_hold`
  conflict), split and merge. The Subnet planner lists a subnet inside a hold as a
  `subnet_hold` conflict (Apply stays disabled), Import subnets marks the row
  as an error and leaves it out of the commit, and a template's child carve
  refuses the child; the DHCP, NetBox and phpIPAM imports refuse a held scope / subnet too. Allocate-next-subnet without a `network` skips
  held CIDRs and carves the next free one. Split and merge cannot normally
  reach a hold (their CIDRs are inside or exactly the union of existing
  subnets, which a hold cannot overlap); the check covers a hold that predates
  the guard.
- **Block moves.** Moving a block to another space moves the active holds inside
  its CIDR with it, and the move preview counts them. The move is refused if a
  moved subnet or hold would overlap an active hold, or a moved hold a subnet,
  in the target space. A hold wider than the moved block stays behind, with a
  warning in the preview.
- **Expiry.** An expired hold keeps holding and is flagged `expired`. Nothing
  frees it automatically: release it, convert it, or extend `expires_at`.
- **Convert.** `POST /api/v1/ipam/holds/{id}/convert` ends the hold and runs
  the normal subnet create, so templates, gateway, placeholders and
  inheritance apply. If create refuses, the hold stays active.
- **UI.** The block detail view has a **Holds** panel listing every active hold that
  overlaps the block (including ones made on another block) with Edit, Convert to subnet and Release (confirmed) actions.
- **API.** `GET/POST /api/v1/ipam/holds`, `GET/PUT /{id}`, `POST /{id}/release`,
  `POST /{id}/convert`. Permissions are `read` / `write` on `subnet`; every
  mutation is audited. The copilot has `find_subnet_holds`,
  `count_subnet_holds` and `propose_subnet_hold`.
- **Alert.** The `subnet_hold_expiring` rule (a rule you add under Administration →
  Notifications → Alerts, threshold in days, default 30; none exists until you
  add one) fires per active hold whose `expires_at` is inside the
  window, escalating as it nears; a hold already past its expiry is critical.
  It resolves when the hold is released, converted or extended.

Not yet: self-service requests for a hold through the request portal and an
option to free expired holds automatically.

---

## 2. IP Block & Subnet Tree UI

Both IP blocks and subnets are displayed in a **tree view** in the UI, mirroring the network hierarchy.

<p align="center">
  <img src="../assets/diagrams/ipam-example-tree.svg" alt="IPAM tree — worked example" width="900"/>
</p>

### Tree Features
- Expand/collapse nodes
- Utilization color-coded bars and dots: amber from Settings' Warning Threshold (default 80%), red from its Critical Threshold (default 95%); the Subnets list and the Dashboard's capacity figures use the same two thresholds
- Right-click context menu: Create child block, Create subnet, Edit, Delete
- Drag nodes to reorganize (with validation — child must fit inside parent CIDR)
- Free space visualization: show unallocated ranges within a block

---

## 3. Subnet Model (Extended)

```
Subnet
  id, space_id, block_id (required, ON DELETE RESTRICT)
  network: cidr              -- e.g., 10.1.2.0/24
  name, description
  
  -- Layer 2 / Switching
  vlan_id: int (nullable)    -- 802.1Q VLAN tag (1–4094)
  vxlan_id: int (nullable)   -- VXLAN VNI (1–16777215)
  
  -- Routing Context
  gateway: inet (nullable)
  router_zone_id (FK → RouterZone, nullable)  -- see section 4
  
  -- DNS Integration
  forward_zone_id (FK → DNSZone, nullable)    -- primary A records zone
  reverse_zone_id (FK → DNSZone, nullable)    -- PTR records zone
  dns_servers: inet[] (nullable)              -- for the IPv6 router advertisement only (RDNSS, the IPv6 addresses); no DHCP client is sent these, set DNS Servers on the scope
  domain_name: str (nullable)                 -- primary domain suffix: DHCPv4 option 15 and DHCPv6 domain-search, for a scope that sets none itself; also the RA DNSSL
  -- Multiple domains: see SubnetDomain junction table (section 11)
  
  -- DHCP
  dhcp_scope_id (FK → DHCPScope, nullable)
  dhcp_server_group_id (FK → DHCPServerGroup, nullable)
  
  -- Status / Metadata
  status: enum(active, deprecated, reserved, quarantine)
  utilization_percent: float (computed)
  total_ips: int (computed — usable addresses; IPv4 network + broadcast excluded)
  allocated_ips: int (computed — non-available rows, excluding the IPv4 network / broadcast placeholders, so allocated ≤ total)
  
  -- Custom Fields (see section 6)
  custom_fields: JSONB
  
  tags: JSONB                 -- free-form key/value tags
  created_at, modified_at
```

---

## 4. VLAN / VXLAN and Router Zones

Subnets can be associated with Layer 2 and routing context.

### VLAN / VXLAN Assignment

- `vlan_id`: 802.1Q VLAN tag. Informational in IPAM (SpatiumDDI does not configure switches directly).
- `vxlan_id`: VXLAN VNI. Used in overlay network environments.
- Both can be set simultaneously (e.g., VLAN 100 mapped to VNI 10100).
- A lookup table `VLANMapping` tracks VLAN → VXLAN mappings for reference.

### Router Zone / Domain

A **RouterZone** groups subnets that are locally significant to a routing domain or site:

```
RouterZone
  id, name, description
  type: enum(site, vrf_lite, mpls_domain, data_center, custom)
  parent_zone_id (nullable)   -- zones can be nested (campus → building → floor)
  contact_info: str           -- who manages routing in this zone
  notes: str
```

Subnets assigned to the same RouterZone imply they share routing context (e.g., all subnets on a campus router). This is informational in Phase 1 but can drive automation in later phases (pushing route configs to routers via API).

---

## 5. IP Address Model (Extended)

```
IPAddress
  id, subnet_id
  address: inet
  status: enum(
    available,      -- not assigned, not seen
    allocated,      -- manually assigned in IPAM
    reserved,       -- held but not assigned (e.g., future use, gateway placeholder)
    dhcp,           -- currently active DHCP lease
    static_dhcp,    -- has a static DHCP assignment (requires mac_address, or duid on IPv6)
    discovered,     -- seen on network but not in IPAM
    orphan,         -- deleted with Mark as Orphan (or set by import / API); row kept, see 14.8
    deprecated      -- was assigned, now decommissioned
  )
  hostname: str (nullable)
  fqdn: str (nullable, computed from hostname + domain)
  domain_id (FK → DNSZone, nullable)   -- which domain this hostname belongs to
  mac_address: macaddr (nullable)      -- required when status = static_dhcp (IPv4)
  duid: str (nullable)                 -- DHCPv6 DUID; IPv6 rows only. Identifies a static_dhcp v6 address with no MAC (#3900)
  description: str
  
  -- Ownership
  owner_user_id (FK → User, nullable)
  owner_group_id (FK → Group, nullable)
  managed_by: str (nullable)   -- free text, or pulled from custom fields
  
  -- Linked Records
  dns_record_id (FK → DNSRecord, nullable)
  dhcp_lease_id (FK → DHCPLease, nullable)
  static_assignment_id (FK → DHCPStaticAssignment, nullable)
  
  -- Discovery
  last_seen_at: timestamp (nullable)
  last_seen_method: enum(ping, arp, dhcp, manual, snmp)
  
  -- Custom Fields
  custom_fields: JSONB
  
  tags: JSONB
  created_at, modified_at, created_by_user_id
```

### DNS Zone "None"

Allocate IP and Edit address offer a DNS Zone of "None": the address keeps its host name and gets no forward zone, no A and no PTR. It stays out of DNS through later edits that keep the name, also for an address with a DHCP reservation: editing the reservation from either side, moving it, restoring its scope from the Trash and an overwriting address import publish nothing (#2466, #6421). Picking a zone publishes it, a new host name publishes it in the subnet's zone, and so does a new reservation (made on the DHCP page, by a DHCP import or read from a Windows server). The choice itself is not stored: an address that never had a zone to publish into (its subnet had none yet, or the zone was in the Trash) reads the same, so use **Check DNS Sync** to publish it. For the same reason Check DNS Sync lists a "None" address as missing its records, and **DNS auto-sync**, when it is on, publishes them.

### Hostname case (#5335)

An address's `hostname` (and a DHCP reservation's) keeps the case it was typed in: `Web-01` stays `Web-01` in the UI, the API, exports, the Kea reservation and a reservation pushed to Windows DHCP (a Windows poll that reports the name back in another case does not rewrite it). DNS names stay lowercase: DNS compares names without regard to case, so IPAM writes every name it derives from the hostname in lowercase, which covers the A / AAAA owner, the address's FQDN, the PTR target and a CNAME alias's target. Duplicate-name checks, the FQDN collision warning, DDNS name matching and the drift check all compare without regard to case, so `WEB-01` and `web-01` are one name, and renaming `web-01` to `WEB-01` changes the IPAM row only, with no DNS update. A record already published in another case (an integration mirror's name, which keeps its case when it is a legal host name) is left as it is. Hostnames learned from a DHCP client and from bulk-allocate templates are still folded to lowercase. The forward-record skip for the default gateway name matches the stored name exactly: `gateway` is skipped, `Gateway` is a name of its own and is published.

### Next Available IP Allocation

`POST /api/v1/ipam/subnets/{id}/next`

```json
{
  "strategy": "sequential",    // "random", or "eui64" (IPv6)
  "hostname": "app-server-01",
  "description": "New app server",
  "custom_fields": { "ticket": "INC-12345" }
}
```

Returns the allocated IPAddress. Allocation is atomic (uses DB-level `SELECT ... FOR UPDATE` on the subnet row to prevent race conditions). The picker skips network/broadcast placeholders and any IP inside a dynamic DHCP pool.

### Icons (#5022)

An IP address can carry an optional built-in icon, drawn first in the address table, in the
detail modal header and in the edit forms. It is a display aid only: an icon never carries meaning
alone (the hostname, role and device class stay), it adds no DNS record, and choosing one does not
stamp `user_modified_at`, so integration reconcilers still own the row's other fields.

The API returns three fields on every address: `icon` (your explicit choice, `mdi:<name>` or
null), `effective_icon` (what to draw) and `icon_source` (`explicit`, `device_class`, `ip_role`
or `none`). With no explicit icon the server resolves, first match wins: the device-class default
(the class, then the device type, matched case-insensitively), then the IP-role default (gateway,
bmc, lb, ...). An ordinary host with an unknown class gets no icon rather than a placeholder.

* Set it in the address create / edit forms, or for many rows in bulk edit (**Automatic** clears
  it). Through the API, send `icon` on create, `PUT /ipam/addresses/{id}`, the next-IP allocator
  or `POST /ipam/addresses/bulk-edit` (`""` or null clears on create and update; bulk edit
  clears on `""` only, as for `role`, because null there means "leave this field alone"). Setting one needs the write
  permission the row already takes.
* `GET /api/v1/icons/catalog?q=&page=&page_size=` lists the names the API accepts (about 7,000
  from the Material Design Icons community set, brand logos excluded); an unknown name is a 422.
* The shipped device-class and IP-role defaults are editable in
  **Settings -> Icons** (`GET|PUT|DELETE /api/v1/icons/defaults`). A row is stored only for an
  entry you changed, so a later change to a shipped mapping still reaches entries you never
  touched. Changing a mapping needs the `icon` permission (superadmin by default).
* The explicit icon is in the IPAM CSV / JSON / XLSX export and import (`icon` column); an
  unknown name skips that row with the reason. A column toggle hides the icon column; the choice is kept
  in the browser, not with the user account, and the DNS record list shares it.
* Copilot: `find_icons` searches the catalog, `propose_set_icon` stages a change (you click
  Apply), and `find_ip` / `find_ip_addresses` return `effective_icon`.

### Wake-on-LAN (#533)

`POST /api/v1/ipam/addresses/{id}/wake`

Sends a Wake-on-LAN magic packet to the IP's MAC. The MAC comes from the
address row and the IPv4 broadcast target is derived from the IP's subnet, so
the request body only needs an optional `port` (default 9) and an optional
run-from `target`:

```json
{ "port": 9, "target": { "kind": "server" } }
```

- `target.kind = "server"` (default) — the control-plane container broadcasts.
  Only wakes hosts on a segment the api container can reach (the common
  single-box case).
- `target.kind = "appliance"` + `target.id` — dispatch to a Fleet appliance
  whose NIC sits on the target's segment, so the packet originates in the right
  broadcast domain (reuses the generic nettool command channel).

Optionally arm a post-wake liveness check (#596) — the body accepts `verify`
(default `false`), `verify_wait_seconds` (default 60), `verify_retries` (default
1) and `verify_method` (default `auto`). See
[Ad-hoc wake verify](#ad-hoc-wake-verify-596) below.

Gated by the `use_network_tools` permission and audited against the IP
(`action="wake_on_lan"`; the audit row carries `verify_run_id` when verify was
armed). Surfaced as a **Wake** button on the IP detail modal (shown only when the
IP has a MAC), with a **verify** checkbox beside it, and as the
`propose_wake_host` Operator Copilot tool. WoL is IPv4-only — the magic packet
rides a UDP broadcast.

### Scheduled Wake-on-LAN (#586, Phases 1–3)

The one-shot **Wake** button above sends a single magic packet on demand.
**Scheduled Wake-on-LAN** layers a recurring, tag-targeted job on top of the
same #533 send path — the schedule owns *when*, *which hosts*, and *how*; the
actual packet dispatch is the shipped `app.services.wol` code unchanged.

Phase 1 shipped the recurring tag-targeted schedule + built-in holiday/term gate;
Phase 2 layered an external iCal / CalDAV calendar gate; Phase 3 adds **post-wake
liveness verify + bounded retry**, **stagger auto-tuning** for large fleets, and the
**FOG / PXE re-image runbook** below.

Lives behind the `tools.wake_scheduler` feature module, which ships
**disabled** — it ends in magic packets going out on a schedule, so it is
opted into ([#1069](https://github.com/spatiumnorth/spatiumddi/issues/1069)).
Enable it under Features & Integrations; while it is off the router prefix,
sidebar entry, and MCP tools all drop out (non-negotiable #14). REST surface is mounted at `/api/v1/wake-scheduler`
(the Python package is `wol_schedules`; the wire prefix is `wake-scheduler`,
the cross-surface contract shared with the frontend and MCP layers). Every
handler is gated by the `wake_scheduler` permission (`read` / `write` /
`delete`) and every mutation is audited (non-negotiables #3, #4). Operator
Copilot gets read tools (`find_wol_schedules`, …) plus a `propose_*` write
that lands in the standard preview → apply flow (non-negotiable #13).

#### Schedules

A `wol_schedule` row carries the recurrence, the target selector, the built-in
holiday gate, and the send knobs:

- `name` / `description` / `enabled`.
- `schedule_cron` — a standard cron expression, or **NULL** for a
  manual-only schedule (never swept by the beat task; fires only via
  **Run now**).
- `timezone` — an IANA zone (e.g. `America/Toronto`). The cron walks the
  operator's **wall clock** in this zone, so a `0 7 * * 1-5` "07:00 on
  weekdays" job stays at 07:00 local across DST transitions rather than
  drifting an hour twice a year.
- `next_run_at` — denormalised UTC, the beat sweep's due-query key. A
  Celery beat task polls for due schedules, re-checks the holiday gate at
  fire time, dispatches, and recomputes `next_run_at` from the cron +
  timezone.

Each fire (scheduled **or** manual) writes a `wol_run` history row — including
gated skips, so "skipped because holiday" stays visible — with per-host
`wol_run_target` children recording `sent` / `skipped` / `failed`, the
resolved MAC and its `mac_source` (`ip` / `history` / `lease`), the segment
broadcast, and the vantage the packet left from. Run history uses
`ON DELETE SET NULL` on the schedule FK so deleting a schedule doesn't erase
the audit trail of what it did.

#### Targeting modes

The `target_selector` JSONB picks the host set at fire time (resolved fresh on
every run, so newly-tagged hosts are picked up automatically). Four modes:

| Mode | Selector shape | Wakes |
|---|---|---|
| `address_tags` | `{ "mode": "address_tags", "tags": ["wake:nightly"] }` | Every IP address carrying **all** the listed tags |
| `subnet_tags` | `{ "mode": "subnet_tags", "tags": ["env:lab"] }` | Every host in every subnet carrying the listed tags |
| `subnet` | `{ "mode": "subnet", "subnet_ids": [<uuid>, …] }` | Every host in the named subnets |
| `hosts` | `{ "mode": "hosts", "address_ids": [<uuid>, …] }` | An explicit list of IP addresses |

Resolution is **permission-scoped to the schedule's creator** (non-negotiable
#3): a schedule can only wake hosts in subnets its owner may `read`, so a
tag-match can't be used to reach across a tenancy boundary.

Waking a host also takes **`write` on `subnet`** (type-wide, not a grant scoped
to one subnet), on top of the right to use the scheduler: it is what the Wake
button on an address asks. A scheduled run checks the **owner's** rights at
that time; **Run now** checks the rights of **whoever presses it**. Without the
grant nothing is sent, and each host that would have been woken is recorded as
a `no_permission` skip (only hosts that principal may `read`), with the run
ending `skipped` / `no_permission`. A schedule can still be saved and enabled
without it, since the grant may be given before the first run; the dialog, the
list and History say what is missing, and **Run now** is switched off for a
user who lacks it. Such a run sends no packet, so the failed-wake alert does
not fire for it. A right held through a live
[time-bound grant](../PERMISSIONS.md) counts like one held through a role.
A schedule whose owner is disabled or deleted wakes nothing on its timer,
whatever rights the account held.

Multicast subnets
and soft-deleted subnets are excluded (they hold no host MACs); addresses with
no resolvable MAC are recorded as a per-host `no_mac` skip rather than
silently dropped. Use **Preview targets** on the schedule modal to see the
resolved host set (and skip reasons) before saving or running.

#### Built-in holiday gate (Phase 1)

Every schedule carries a **built-in** blackout/term gate that needs no external
calendar (the [calendar subscription](#calendar-subscriptions-phase-2) below is
an optional additional gate layered on top):

- `blackout_dates` — a list of ISO `YYYY-MM-DD` dates. A fire whose **local**
  calendar date (evaluated in the schedule's `timezone`) is a member is
  skipped with `skip_reason = "holiday"`.
- `active_from` / `active_until` — an optional term range. A fire whose local
  date falls outside `[active_from, active_until]` is skipped with
  `skip_reason = "off_term"` (e.g. a classroom lab that should only wake
  during the school term).

The gate is evaluated on the local date so a 07:00-local wake on a blackout day
is correctly suppressed regardless of the UTC offset. Skipped runs are still
recorded as `wol_run` rows so the skip is auditable.

#### Calendar subscriptions (Phase 2)

Phase 2 layers an **external calendar** gate on top of the built-in
blackout/term checks. Instead of hand-maintaining a `blackout_dates` list, a
schedule can subscribe to a calendar the organisation already publishes and let
its all-day events drive the wake decision — the exact "follow the school/term
calendar instead of a dumb weekday cron" workflow the feature was requested for.

A **`wol_calendar`** row is a subscribed feed in one of two kinds:

- **iCal `.ics` URL** (`kind = "ical_url"`) — an unauthenticated (or
  token-in-URL) `.ics` / `webcal://` feed. This is the MVP path and covers the
  80% case: Google Calendar "public address in iCal format" links and most
  published school / district holiday calendars. `webcal://` and `webcals://`
  are normalised to `https://` before fetch.
- **Authenticated CalDAV** (`kind = "caldav"`) — a `username` + password
  collection on a CalDAV server (Nextcloud, Radicale, a school's own server).
  This is the HomeAssistant-CalDAV path the original requester described. The
  password is **Fernet-encrypted at rest** and is **never returned** by the API
  — reads expose only a `password_set` boolean.

On each refresh the reconciler pulls the feed, parses it with `icalendar`
(CalDAV collections via the `caldav` client), and **flattens all-day VEVENTs
into concrete date spans** in the child `wol_calendar_event` table
(`starts_on` / `ends_on` inclusive, `summary`, `categories`, `uid`).
Recurrence (`RRULE` / `RDATE`, minus `EXDATE`) is expanded via
`python-dateutil` over a bounded forward horizon (~400 days) so a
`FREQ=YEARLY` rule can't produce an unbounded set. Only all-day events count —
a timed 09:00 meeting is ignored; a holiday / term calendar is all-day spans.
`DTEND` is treated as RFC 5545-exclusive, so a stored `ends_on` is
`DTEND − 1 day`. The flattened spans make the fire-time gate an O(events)
in-memory check with no per-fire network call — the same last-known-good-cache
shape the DNS blocklist feed uses, so a schedule keeps gating correctly even
while the feed source is unreachable.

**Two gate modes** (`wol_schedule.calendar_mode`) cover the two shapes schools
actually publish:

| Mode | Calendar shape | Behaviour |
|---|---|---|
| `skip_on_event` | **Holiday** calendar (events = days off) | A matching event covering the local fire date **skips** the wake (`skip_reason = "calendar_event"`) |
| `only_on_event` | **School-day / term** calendar (events = days on) | The wake fires **only** when a matching event covers the local fire date; otherwise skipped (`skip_reason = "no_calendar_event"`) |
| `none` (default) | — | Calendar ignored; pure Phase-1 built-in gating |

**`calendar_match`** (optional, per-schedule) is a case-insensitive regex that
narrows *which* events count — matched against each event's summary and its
categories. Use it when one calendar carries mixed entries and only some are
wake-relevant (e.g. `calendar_match = "closed|holiday"` on a shared calendar
that also holds staff-PD days). A malformed regex is treated as "no filter" so
a bad operator entry can never wedge the gate.

The calendar is an **additional** gate: the built-in term-range and
`blackout_dates` checks still run first (term → blackout → calendar), and the
whole thing is evaluated on the **local** fire date in the schedule's timezone.
A skipped fire is still written as a `wol_run` row with the calendar skip
reason, so "skipped — holiday calendar" stays visible in history.

**Refresh cadence + sync-now.** Each calendar carries a
`refresh_interval_minutes` cadence (default 6 h). A 60 s beat sweep
(`app.tasks.wol_calendar.sweep_wol_calendars`) reconciles every enabled
calendar whose interval has elapsed, mirroring the DNS-blocklist feed pull —
transient network failures set `last_sync_status = "error"` + `last_sync_error`
and retry with backoff; a successful pull stamps `last_synced_at` and
recomputes `event_count`. The Calendars tab surfaces last-synced status and an
**upcoming-events preview** so an operator can confirm "yes, this feed marks our
holidays" before wiring a schedule to it, plus a **Sync now** button that runs
the reconcile inline for immediate feedback.

The `wol_calendar` tables belong to the **same** `tools.wake_scheduler` feature
module as Phase 1 (no new module). Deleting a calendar `SET NULL`s the
`calendar_id` on any schedule referencing it — the schedule falls back to its
built-in gate rather than erroring.

#### Post-wake verify + retry (Phase 3)

A wake that *sent* isn't proof a host *came up*. When `verify_enabled` is set, a
run chains a non-blocking liveness check after it dispatches, probes each host
that was actually sent a packet, and re-wakes the ones that didn't answer — up to
a bound. This turns "did we fire?" into "did the fleet actually power on?".

Per-schedule config (all on `wol_schedule`):

- `verify_enabled` (default `false`) — arm the post-wake check.
- `verify_wait_seconds` (default `60`, range 5–3600) — grace between the dispatch
  (and between each retry pass) and the probe, so a host has time to POST + bring
  its NIC up before it's pinged.
- `verify_retries` (default `1`, range 0–10) — number of **re-wake** passes after
  the first probe. Total probe passes ≤ `verify_retries + 1`; `0` == probe once,
  never re-wake.
- `verify_method` (default `auto` for new schedules; existing rows keep `ping`) —
  which liveness source settles the verdict. See **Liveness sources** below.
- `verify_alert_enabled` (default `true`) — per-schedule mute for the
  `wol_wake_failed` alert. See **Alerting on a failed wake** below.

#### Liveness sources (#596)

| method | class | what it does |
|---|---|---|
| `ping` | active | ICMP echo from the control plane. The pre-#596 behaviour. A host behind a default Windows firewall answers nothing and reads as down. |
| `tcp` | active | Connect-or-RST across a small port set (22, 80, 443, 445, 3389, 8006, 53, 8080 — the same set the IPAM discovery sweep uses). A **refused** connection still proves the host is up, so this survives an ICMP-blocking host firewall. |
| `seen` | passive | Emits no traffic. Confirms the host only if `IPAddress.last_seen_at >= run.started_at`. |
| `auto` | both | `ping` → `tcp` → `seen`, stopping at the first source that confirms. |

Two properties make this safe to default to `auto`:

- **Active probes may report either verdict; a passive probe may only ever
  *confirm*.** "No sighting" is equally consistent with "the SNMP poller hasn't run
  yet", so `seen` never asserts a host is down. A richer method can therefore only
  ever *shrink* the down set relative to `ping` — it can never manufacture a re-wake.
- **The wake anchor kills the stale-cache false positive.** A sighting only counts
  if it was recorded *after this run's magic packet went out*. A week-old ARP entry
  or yesterday's lease can never be mistaken for evidence that the wake worked.

`auto` short-circuits, so a live ICMP-responsive host costs exactly one ping and the
extra sources are only paid for on hosts a ping-only verify would have re-woken for
nothing. A **passive** confirmation never re-stamps `last_seen_at` — the sighting is
already recorded by whichever subsystem actually observed the host. Only an **active**
UP verdict writes Seen, with `last_seen_method` set to the winning probe.

What `seen` actually observes today: the SNMP ARP/FDB cross-reference, DHCP lease
pulls, nmap, ping/ARP discovery sweeps, and the DHCP agent's passive L2
fingerprinting — every writer of `IPAddress.last_seen_at`. **The read-only
integration mirrors (UniFi, OPNsense, Proxmox, Tailscale) do not stamp `last_seen_at`**,
so they contribute no sightings. Teaching them to is a follow-up.

The per-target `wol_run_target.verify_method` records the source that *settled* the
verdict (`ping` / `tcp` / `seen`) — never the `auto` keyword — so the History chip
stays honest about how each host was confirmed.

How it runs (chained, bounded, idempotent — non-negotiables #9):

1. `run_wol_schedule` dispatches as usual, then — if `verify_enabled` and at least
   one packet went out — enqueues `verify_wol_run(run_id, attempt=1)` with a
   `verify_wait_seconds` countdown. The dispatch task never blocks on the probe.
2. Each verify pass atomically claims the run (`verify_state` `pending → verifying`
   via a conditional `UPDATE … WHERE verify_state='pending'`), so a double-delivery
   of the same attempt is a no-op and a re-fire after `done` is a no-op.
3. It probes the still-unverified **sent** targets under the schedule's
   `verify_method`. A host confirmed by an *active* probe is stamped `verified=true`
   and its `IPAddress.last_seen_at` / `last_seen_method` are updated (the same Seen
   infra discovery uses). A host confirmed only by `seen` is `verified=true` without
   re-stamping Seen. A host no source confirmed is `verified=false`. A host **no
   source could run against** — no address under an active-only method, or no IPAM
   row (`ip_address_id IS NULL`, the FK is `ON DELETE SET NULL`) under `seen` — stays
   `verified=null`: honestly "not checked", counted as unverified in the rollup, and
   never a re-wake candidate.
4. If non-responders remain **and** `attempt ≤ verify_retries`, it re-wakes **only**
   those hosts (reusing the Phase-1 dispatch path), bumps their `wake_attempts`,
   releases the run back to `pending`, and re-enqueues the next attempt. Otherwise
   it finalises: `verify_state='done'`, rolls up `verified_count` /
   `unverified_count`, and writes one `wol_run_verified` audit row.

Read surfaces: `wol_run.verify_state` (`none` → `pending` → `verifying` → `done`) +
`verified_count` / `unverified_count` on the run; per-host `wol_run_target.verified`
(tri-state: `null` = not-yet/not-checked · `false` = probed down · `true` = probed
up), `verified_at`, `verify_method`, `wake_attempts`. The `find_wol_runs` MCP tool
surfaces the rollup so the copilot can answer "did last night's wake bring the fleet
up?" — distinct from "did it send?".

#### Alerting on a failed wake (#596)

A finished verify that gave up used to leave exactly one audit row and page
nobody. The `wol_wake_failed` alert rule closes that. It is a normal rule on the
60 s evaluator, so channel delivery, dedupe and auto-resolve come from the shared
machinery — see [OBSERVABILITY.md §9.1](../OBSERVABILITY.md) for the rule table.

Two decisions worth knowing:

- **The subject is the schedule, not the run.** A 15-minute schedule that fails
  every fire would otherwise open ~96 events a day. One open event per failing
  schedule carries the blast-radius rollup (`N of M hosts`, a hostname sample).
- **It re-checks passively on every tick.** A target counts as still-failed only
  if `IPAddress.last_seen_at` is *still* older than the run that woke it. So the
  lab PC that boots twenty minutes late closes its own alert, and an operator is
  never paged for a host that has since come up. A target with no IPAM row can't
  be re-checked and keeps the alert open rather than silently resolving.

The rule seeds **disabled** (`rogue_dhcp` precedent) — enable it under
Administration → Alerts once a schedule arms verify. `verify_alert_enabled` on
the schedule is the per-schedule mute for a deliberately-noisy lab job.

#### Per-target evidence trail (#596)

`wol_run_target.verify_method` records which source *settled* a host's verdict.
`verify_evidence` records what every source it consulted actually said — an
ordered JSONB array of `{source, up, detail, observed_at}`, rendered under each
host's chip in the run's History drilldown. It answers the operator's real
question about a down host: *down according to what?* "ICMP timed out, no TCP
port answered, no sighting since the wake" is a dead box; a short-circuit trail
that stops at `ping · up` means nothing else was ever needed. `NULL` on rows no
source could run against, and on rows recorded before the trail shipped.

Two Operator Copilot reads surface the same data: `find_wol_wake_failures` (runs
whose verify finished with unconfirmed hosts — scheduled *and* ad-hoc, newest
first) and `count_wol_wake_failures`. Both read-only, both default-enabled.

#### Ad-hoc wake verify (#596)

The single-host wake action (`POST /ipam/addresses/{id}/wake`, the **Wake** button on
the IP detail modal) can arm the same chain. Tick **verify** next to the button, or
pass `verify: true` with optional `verify_wait_seconds` / `verify_retries` /
`verify_method`. Because the machinery is keyed on a run, an opted-in ad-hoc wake
mints an ephemeral `WolRun` with `schedule_id = NULL`, `trigger = "adhoc"` and a
single target, and carries its config in `WolRun.verify_params` — there is no parent
schedule row to read it from. The run appears in **Wake Schedules → History** like any
other. Requires the `tools.wake_scheduler` feature module (422 otherwise — the run
would otherwise be invisible in the UI and never reclaimed by the sweep). A failing
ad-hoc wake raises no alert: alerting is keyed on a schedule subject, and an ad-hoc
run has none.

**ACTIVE probes run from the SERVER vantage only**, regardless of the schedule's *wake*
vantage. The appliance command channel (`agent_cmd`) is Redis-backed (#3706), so the
**Celery worker** can reach a supervisor and read its reply, but the verify probe is not
wired onto it yet. So for an appliance-vantage
wake, an active probe still runs from the control plane: correct when the api/worker
can reach the target segment (routed ICMP / directed broadcast), and a false-negative
(unverified) — never a false wake — when it can't. **`seen` sidesteps this entirely**:
it is a pure DB read, so it verifies hosts on segments the worker cannot reach at all,
provided some other subsystem (an SNMP poll of the local switch, a DHCP lease)
observed them — which is why `auto` is the sensible default on a segmented network.
**Appliance-vantage *active* verify** (running the probe over the command channel, which
the worker can now reach) remains the named follow-up, alongside the
deferred [auto-resolve on-segment appliance from the target subnet] and the
[scheduled-shutdown companion] below.

#### Vantage

A schedule inherits the #533 vantage choice — where the magic packet
originates:

- **Server vantage** (`{ "kind": "server" }`, default) — the control-plane
  container broadcasts. Reaches only segments the api container can reach
  directly, unless the target router forwards a directed broadcast (see the
  router matrix below).
- **Fleet-appliance vantage** (`{ "kind": "appliance", "id": <uuid> }`) —
  dispatch to a Fleet appliance whose NIC sits on the target's segment, so the
  packet originates in the right broadcast domain (reuses the generic nettool
  command channel). **This is the preferred path** when an appliance is on the
  segment — it needs no router changes at all.

  > **Scheduled fires can use appliance vantage.** The appliance command channel
  > (`agent_cmd`) rides Redis (#3706): the command is queued per appliance and the
  > reply returns on a per-request list, so a scheduled fire in the **Celery beat
  > worker**, or an interactive wake on any api replica, reaches the target
  > appliance's supervisor whichever replica its long-poll is parked on, and the
  > worker waits for the reply (30 s) like any other caller. Delivery is at most
  > once. If Redis is unreachable the channel degrades to a per-process queue, which
  > only serves a single api replica — a scheduled fire then records per-host
  > delivery failures rather than sending.

#### Stagger auto-tuning (Phase 3)

`stagger_ms` inserts a per-host delay between sends within a run (on top of the
`repeat_count` / `repeat_interval_ms` per-host retry burst). Firing every magic
packet back-to-back can spike inrush current on a rack (dozens of machines powering
on simultaneously) and micro-burst the broadcast domain / a PXE boot server.

As of Phase 3 the default `stagger_ms = 0` means **auto**: the runner ramps a large
resolved fleet so a same-second all-at-once fire can't inrush / PXE-thundering-herd,
while a small set still fires immediately. The bands (`auto_stagger_ms`):

| resolved wake count | stagger | approx wakes/sec |
|---|---|---|
| ≤ 20 | 0 (all at once) | — |
| 21 – 100 | 50 ms | ~20/s |
| 101 – 256 | 100 ms | ~10/s |
| > 256 (up to the 512 fan-out cap) | 150 ms | ~6–7/s |

Any **positive** `stagger_ms` is an explicit operator override that always wins
verbatim — auto never touches it. So `0` = "let the platform decide", and a specific
value = "use exactly this ramp". The `preview-targets` surface returns a
`suggested_stagger_ms` (the auto value for the resolved count) so the create modal can
show "waking N hosts → suggest ~X ms" as the operator edits the selector; the
`preview_wol_schedule_targets` MCP tool returns it too.

#### Scope caveat — wake only

Wake-on-LAN **only wakes**. There is no "scheduled shutdown" counterpart, and
none of Phases 1–3 add one — WoL is a layer-2 magic packet with no reverse
operation, and an orderly shutdown needs an authenticated out-of-band path
(BMC / Redfish / IPMI) or in-guest agent (SSH / ACPI) that is out of scope here.
The **scheduled-shutdown companion** (BMC/Redfish/IPMI power-off) is a deferred
follow-up the issue flags as "investigate" — a separate feature, not this pass.
Schedules turn machines **on**; turning them off is the operator's / OS's
responsibility.

#### FOG / PXE re-image runbook (Phase 3)

A scheduled wake pairs cleanly with the shipped **DHCP PXE profiles** (#51:
`pxe_profile` + `DHCPScope.pxe_profile_id`, iPXE-vs-BIOS client-class match) to drive
lab / classroom re-imaging with a tool like [FOG](https://fogproject.org/). The flow:

1. **Tag the machines** to re-image (e.g. `wake:reimage`) so a `subnet_tags` /
   `address_tags` selector resolves exactly that set.
2. **Point the scope's PXE profile at FOG.** With a `pxe_profile` on the target
   DHCP scope, PXE-booting hosts get the FOG bootfile (BIOS) or the FOG iPXE script
   (iPXE) via the shipped client-class match — see `docs/features/DHCP.md` PXE
   profiles.
3. **Wake at the imaging window.** A schedule with cron `0 2 L * *` (02:00 on the
   last day of the term — combined with the built-in `active_until` gate) wakes the
   tagged fleet; a manual-only schedule + `run-now` works for an ad-hoc re-image.
4. **Hosts PXE-boot into FOG** and image per the FOG task queued for each host.

Operational notes: leave `stagger_ms = 0` (auto) or set a non-trivial explicit stagger
so a lab-full of machines doesn't PXE-thundering-herd the TFTP / HTTP boot server all
in the same second (the auto bands above already ramp a large set). Turn on
**post-wake verify** so you can confirm the fleet actually powered on before the
imaging window closes — `unverified_count > 0` on the run means some hosts never came
up (dead PSU, WoL disabled in BIOS, wrong segment). This runbook **pairs with** but
does **not** implement the deferred scheduled-shutdown companion (above): re-image jobs
that need the machines off afterward still rely on the OS / FOG task to power them down.

### Directed-broadcast router matrix (server vantage across an L3 boundary)

**Prefer a Fleet appliance on the target segment — it needs none of this.**
When the wake is dispatched to an appliance whose NIC is on the target subnet,
the magic packet is broadcast locally and no router configuration is required.

The snippets below are the **fallback** for when there is *no* on-segment
appliance and the packet must travel from the **server vantage** across a
routed boundary. In that case delivery depends on the target router
**forwarding a directed broadcast** to the subnet's broadcast address. That is
disabled by default on virtually all modern gear — it is the classic
smurf-amplification vector — so server-vantage cross-subnet wakes silently fail
until the operator enables it.

Enabling directed broadcast is a **security downgrade**. Every snippet below
therefore scopes the forwarding to **our single sender only**, via an ACL /
firewall filter pinned to `<sender-ip>` → the target subnet. **Never** widen
the source to `any` — that re-opens the smurf reflector. The schedule modal
renders these auto-filled from what the job already knows, in an expandable
"Router setup help" block shown only for a server-vantage + remote/L3 target.

Templated fields (auto-filled by the UI, shown as placeholders here):

| Placeholder | Meaning |
|---|---|
| `<sender-ip>` | The server/appliance vantage's source IP (the *only* permitted source) |
| `<target-cidr>` | The target subnet in CIDR (rendered as network + wildcard/mask per vendor) |
| `<target-directed-broadcast>` | The subnet's directed-broadcast address (computed via `wol.broadcast_for_network`) |
| `<wol-port>` | The schedule's UDP port (default `9`; some stacks also use `7`) |

Worked example used below: `<sender-ip> = 10.0.0.5`, target subnet
`192.168.10.0/24` → `<target-cidr> = 192.168.10.0/24`,
`<target-directed-broadcast> = 192.168.10.255`, `<wol-port> = 9`.

#### Cisco IOS / IOS-XE

```
access-list 110 permit udp host 10.0.0.5 192.168.10.0 0.0.0.255 eq 9
!
interface Vlan10
 ip directed-broadcast 110
```

`host 10.0.0.5` = `<sender-ip>`; `192.168.10.0 0.0.0.255` = `<target-cidr>` as
network + wildcard mask; `eq 9` = `<wol-port>`. The ACL scopes
`ip directed-broadcast` on the target's downstream interface to only our
sender → the subnet, so it is not left open as a smurf reflector.

#### Juniper Junos

```
firewall {
    family inet {
        filter WOL-ONLY {
            term permit-wol {
                from {
                    source-address {
                        10.0.0.5/32;
                    }
                    destination-address {
                        192.168.10.255/32;
                    }
                    protocol udp;
                    destination-port [ 7 9 ];
                }
                then accept;
            }
            term default {
                then accept;   # or your normal policy
            }
        }
    }
}
```

`10.0.0.5/32` = `<sender-ip>`; `192.168.10.255/32` =
`<target-directed-broadcast>`; ports `7 9` = WoL. Junos also needs the
receiving IRB/interface for the target subnet to permit the directed broadcast
(`set interfaces irb unit <n> family inet targeted-broadcast`) alongside the
filter — the filter authorises the traffic, `targeted-broadcast` converts the
inbound directed-broadcast into a link-layer broadcast on egress.

#### Arista EOS

```
ip access-list WOL-ONLY
   10 permit udp host 10.0.0.5 192.168.10.0/24 eq 9
!
interface Vlan10
   ip directed-broadcast WOL-ONLY
```

IOS-like: `host 10.0.0.5` = `<sender-ip>`, `192.168.10.0/24` = `<target-cidr>`,
`eq 9` = `<wol-port>`. `ip directed-broadcast <acl>` on the SVI facing the
target subnet forwards directed broadcasts only for ACL-matched traffic.

#### MikroTik RouterOS

```
/ip firewall filter
add chain=forward action=accept protocol=udp \
    src-address=10.0.0.5 dst-address=192.168.10.255 \
    dst-port=9 comment="WOL directed-broadcast (single sender)"
/interface ethernet switch
# RouterOS drops directed broadcasts by default; the forward-accept rule
# above pins src-address=<sender-ip> (10.0.0.5) to the subnet's
# directed-broadcast dst-address=<target-directed-broadcast> (192.168.10.255)
# on dst-port=<wol-port> (9). Keep src-address pinned — never 0.0.0.0/0.
```

`src-address=10.0.0.5` = `<sender-ip>`; `dst-address=192.168.10.255` =
`<target-directed-broadcast>`; `dst-port=9` = `<wol-port>`. On CHR / routers
that also need the broadcast re-broadcast onto the LAN segment, ensure the
target bridge/interface is not filtering the directed broadcast in the bridge
firewall.

#### VyOS / EdgeOS

```
set firewall name WOL-ONLY rule 10 action accept
set firewall name WOL-ONLY rule 10 protocol udp
set firewall name WOL-ONLY rule 10 source address 10.0.0.5
set firewall name WOL-ONLY rule 10 destination address 192.168.10.255
set firewall name WOL-ONLY rule 10 destination port 9
!
# Enable directed-broadcast relay on the interface facing the target subnet:
set interfaces ethernet eth1 ip enable-directed-broadcast
```

`source address 10.0.0.5` = `<sender-ip>`; `destination address
192.168.10.255` = `<target-directed-broadcast>`; `destination port 9` =
`<wol-port>`. `enable-directed-broadcast` on the egress interface converts the
routed directed broadcast into a link-layer broadcast; the firewall rule pins
it to our single sender. Apply the `WOL-ONLY` ruleset to the appropriate
`in`/`local` direction for your topology.

#### pfSense / OPNsense

Both are FreeBSD/`pf`-based and disable directed-broadcast forwarding by
default. Add a **single-source** firewall pass rule on the interface the wake
enters from:

```
# Firewall → Rules → <WAN/vantage interface> → Add
Action:            Pass
Protocol:          UDP
Source:            10.0.0.5/32            # <sender-ip> — Single host, never "any"
Destination:       192.168.10.255/32     # <target-directed-broadcast>
Destination port:  9                     # <wol-port>
```

Then allow the directed broadcast to be forwarded onto the LAN. On FreeBSD this
is the `net.inet.ip.directed-broadcast=1` sysctl (System → Advanced →
System Tunables), scoped in practice by the source-pinned pass rule above.
Several SpatiumDDI integrations already mirror OPNsense/pfSense, so the target
subnet + directed-broadcast address are typically already known to the platform
and pre-filled into this snippet. Keep the source pinned to `<sender-ip>/32` —
a rule with `Source: any` re-opens the smurf reflector.

---

## 6. Custom Fields

Both **Subnets** and **IPAddresses** (and **IPBlocks** and **DNSZones**) support administrator-defined custom fields. This allows organizations to store domain-specific metadata without schema changes.

### Custom Field Definition

```
CustomFieldDefinition
  id
  resource_type: enum(subnet, ip_address, ip_block, dns_zone, dhcp_scope)
  name: str               -- snake_case key (e.g., "ticket_number")
  label: str              -- human-readable (e.g., "Change Ticket")
  field_type: enum(text, number, boolean, date, email, url, select, multi_select)
  options: JSONB (nullable)  -- for select/multi_select: list of allowed values
  is_required: bool
  is_searchable: bool        -- if true, indexed for search
  default_value: str (nullable)
  display_order: int
  description: str
```

### Example Custom Fields for Subnets

| Field Name | Type | Example Value |
|---|---|---|
| `managed_by` | text | "Network Team - Alice Smith" |
| `contact_email` | email | "netops@example.com" |
| `ticket_number` | text | "CHG-45678" |
| `environment` | select | "production" / "staging" / "dev" |
| `cost_center` | text | "CC-1234" |
| `decom_date` | date | "2025-12-31" |
| `notes` | text | Free-form notes |

### Custom Fields in the API

Custom fields are exposed under the `custom_fields` JSONB key on IP blocks, subnets and IP addresses. They are validated against their `CustomFieldDefinition` on write. An IP space keeps no custom fields, so the API refuses a new definition for `ip_space` with 422 (#5180); a definition made before that stays listed and can be deleted.

**Required fields (#2478).** A definition marked Required is enforced on IP block and subnet writes (create, allocate-subnet and update); a request that leaves one empty is refused with 422 naming it. A value inherited from the block chain above the row counts. The rule is deliberately narrow so that making a field Required later does not lock existing rows: a **create** needs every Required field; an **update** is checked only when the request sends `custom_fields`, and then only for a field it sends or the row already holds a value for. So a block or subnet that never had the field can still be renamed or saved untouched, but it cannot be given the field empty, and a value it holds cannot be blanked. Select fields always show an empty choice (not pickable for a Required field with nothing to inherit), and the New / Edit dialogs apply the same rule before sending. IP addresses are not covered yet, and neither are subnets a template's child layout carves.

---

## 7. Import / Export

### IP Range Import

Supported input formats:
- **CSV**: columns: `network`, `name`, `gateway`, `vlan_id`, `description` + any custom field columns. `\n`, `\r\n` and a bare `\r` (classic Mac) line endings are all read; a CSV the reader cannot read is a 422 with its reason (#1637)
- **JSON**: array of subnet objects (matches API schema)
- **XLSX**: a workbook with a `subnets` sheet at minimum, and optional `spaces`, `blocks` and `addresses` sheets

The range import reads `.csv`, `.json` and `.xlsx` only. It has no SolarWinds reader, and a NetBox JSON export is not an input: NetBox comes in through the [NetBox importer](MIGRATION.md), which reads a live NetBox by URL and API token. A NetBox REST envelope uploaded here previews as "No rows in payload", and a bare list of NetBox prefixes fails every row with "Missing 'network' field".

Import behavior:
- **Dry run first**: always show a preview table of what will be created/updated before committing
- **Conflict handling**: `skip` / `overwrite` / `fail` on existing networks (selectable per import)
- **Parent detection**: automatically places imported subnets under the correct block in the hierarchy
- **While a subnet import runs** ([#6312](https://github.com/spatiumnorth/spatiumddi/issues/6312)): a write that adds or widens a range in the same IP space waits its turn (423 after 20 s, retry). Other writes and logins go on until the import's final write, when it takes the audit log's lock; with `overwrite` that write includes the changes to existing subnets, which is long when the file moves many gateways. A block or subnet the import writes into that is deleted or moved to another space meanwhile makes the import answer 409 and change nothing, as does a change to the same blocks or subnets that collides with the final write. A delete of a block or space, soft or permanent, waits for the import like any write that adds a range
- **Custom fields**: mapped by column name / JSON key

### IP Range Export

- Export a block, subnet, or entire space
- Formats: CSV, JSON, Excel (`.xlsx`)
- Includes: all subnet metadata + utilization + tags + custom fields + IP address list (optional). The subnet's `domain_name` and `dns_servers` are columns of their own (`dns_servers` comma-separated in CSV and XLSX, a list in JSON), and the import reads both; a blank cell keeps what is stored (#7218). Tags are JSON objects in JSON, and a compact JSON text cell in a `tags` column in CSV and XLSX; the import decodes it, so a round trip keeps them (#5381). A file without a `tags` column still imports. A custom field whose name is also a built-in column (`tags`, `status`, …) is written as `cf:<name>` in CSV and XLSX so both survive, and the import reads `cf:` columns as custom fields; a header that names a column twice is shown as an error in the preview and refused at commit (#5617). A subnets file whose tags cell is not a JSON object is reported in the preview (#5616). Block tags are exported (JSON, XLSX `blocks` sheet) but the import creates blocks implicitly, so it does not read them
- **What each format holds with "Include IP addresses" ticked (#2420):** JSON and XLSX carry the subnet metadata *and* the address list (XLSX as separate sheets); PDF keeps its subnet table and appends the addresses. **CSV is the address list only** (`subnet,address,status,hostname,fqdn,mac_address,duid,description,icon,tags,last_seen_at` + custom fields), the shape the address importer reads, so it round-trips. For subnet metadata in CSV, download it with the box unticked. The CSV follows the box, not whether the scope happens to hold addresses
- **The address importer reads `fqdn` (#5671).** On a row the import *creates*, an `fqdn` of `<hostname>.<zone>` puts the address in that zone when it is the subnet's primary or one of its additional zones (the longest-suffix question never arises: the zone is whatever follows the row's own hostname; case and a trailing dot are ignored), so an address exported from an additional zone returns to it. A zone the subnet does not offer is a per-row preview error and a commit refusal. A blank cell, a file without the column, or an `fqdn` that is not `<hostname>.<zone>` leaves the zone to the subnet. A row that already exists keeps its zone, including under the overwrite strategy; use Edit IP to move it. JSON and XLSX read the column the same way as CSV

### Ansible inventory (#67)

`GET /api/v1/ansible/inventory` answers IPAM as an Ansible dynamic inventory:
the `--list` document with `_meta.hostvars`, and groups by space, block, subnet,
tag and custom field. It needs read on `ip_address`. `?status=` keeps the
addresses with one status, and names are given among those. `?host=` answers
the variables of one host.

- **Hosts only.** The network and broadcast addresses that IPAM adds to a
  subnet are not listed. Every other address is, whatever its status.
- **What a host is called (#6680).** Its hostname. When another address has
  that name already, its IP address. When a host in another IP space is called
  by that address, the address and the name of its own space:
  `10.0.0.5_Branch_2`, or `2001-db8--5_Branch_2` for IPv6, as `--limit` would
  end the name at a colon. If that is taken too, the id of the address follows.
- **The address that was created first has the first choice.** So a new host
  takes no name away, and an edit moves none unless it changes the hostname or
  gives the address up.
- **An address that is given up has the last choice:** one that is deleted (an
  orphan, §14.8), deprecated or available. It keeps its hostname in IPAM, so
  when a host has moved, its new address gets the name.

### DNS Zone Import / Export

- **Import**: RFC 1035 zone file format → creates zone + all records in IPAM + pushes to DNS server
- **Export**: Export zone as RFC 1035 zone file or JSON
- Bulk import of multiple zones via ZIP of zone files

### Decommission host (#4493)

Deleting an address already removes its own DNS records and DHCP reservation, but a host usually has more: a second or IPv6 address, CNAME / SRV / MX records that point at its name, a reservation or MAC block keyed on its MAC. **Decommission host…** (the address row's context menu) lists all of it and removes what stays ticked.

- **Preview** — `GET /api/v1/ipam/host-footprint?address_id=` (or `ip=`, `mac=`, `hostname=`). Read-only. The anchor's addresses are expanded one hop to every other live address sharing a MAC or FQDN; the footprint is those addresses, the DNS records they own, A / AAAA / PTR / CNAME / SRV / MX records that name them, DHCP reservations linked to them or keyed on their MAC / IP, and MAC blocks on the MAC. Only rows the caller can read are shown. Only the selected host's own rows start ticked: an address found through a shared MAC or name, the records and reservations that belong to it, and CNAME / SRV / MX records pointing at the host start unticked with a warning (they may belong to another host or another service). Placeholder and virtual MACs (all-zero, broadcast, VRRP, HSRP, GLBP) never expand the footprint and cannot be an anchor. The Copilot proposal carries only the ticked-by-default rows. Like `DELETE /addresses/{id}`, the commit route is gated on a type-level `delete` grant on subnets, so a grant scoped to one subnet or address set does not reach it. Rows removed together with an address (its own records and reservation) are shown under it and are not separate actions. Rows owned by an integration, a DNS pool or ACME, and dynamic-lease mirrors, are listed but locked.
- **Commit** — `POST /api/v1/ipam/host-footprint/decommission` with the anchor and the rows to remove, each with the `version` the preview returned. Every row goes through its existing delete route handler (address delete, DNS record delete, reservation delete, MAC block delete), so DDNS / agent ops, the reservation push on every DHCP driver, `collect_wake`, and per-route audit rows all behave as for a single delete.
- **What comes back.** An address becomes an orphan. Its own A / AAAA and PTR records are deleted, not trashed, and **Restore** on the address re-creates them; its aliases wait in the Trash and come back with that Restore. A DNS record removed on its own (a CNAME pointing at the host, a hand-made record) goes to the Trash. Reservations and MAC blocks are removed outright, as their own delete routes do; an address Restore does not bring them back.
- **A changed footprint.** The dialog reads the preview again when the browser tab regains focus or the network reconnects. Ticks are never changed by that: rows that are new, changed or gone are named, new rows are not ticked, and **Decommission** stays disabled until the operator confirms they have checked the list.
- **Refuse first, then per row.** Before anything runs, the request is refused whole if a ticked row changed or left the footprint since the preview (409), if the caller lacks delete on any ticked row (403), or if a ticked row is locked (422). After that each row is applied on its own: the existing handlers commit individually, so there is no single transaction. A row that fails is rolled back alone and reported; the response lists every row's outcome.
- **Audit.** Every audit row of the request carries the request's `request_id`, returned as `correlation_id`; a `decommission_host` summary row lists the outcomes.
- **Approvals.** The single-row delete routes used here are not approval-gated (#62). Deleting several addresses at once is (`bulk_delete:ip_address`, #717): a decommission naming two or more addresses that such a policy covers is refused whole (409) for a caller the policy binds. It files no change request itself; delete those addresses with bulk delete, then decommission the rest of the host. It never deletes a subnet.
- **Not in the first version.** It does not run unattended on a `decom_date`, and network device rows are not part of the footprint.
- **Copilot** — `find_host_footprint` (read, default-on) and `propose_decommission_host` (write, default-**disabled**: broad blast radius). The proposal pins each row's version; Apply refuses if any moved meanwhile.

### Populate IPAM from existing DNS records (#2251)

For an estate that already lives in DNS (zones pulled in from a Windows DNS
server, say) and an empty IPAM. **Populate from DNS** is a button on a space,
block or subnet. Pick the source zones (none ticked = every forward zone you
can read), a status for the new rows, and what to do with dynamic records, then
**Preview** and **Populate IPAM**. REST: `POST /api/v1/ipam/import/dns/preview`
and `/commit`; MCP: `preview_populate_ipam_from_dns` (read) and
`propose_populate_ipam_from_dns` (approval-gated, off by default).

- **No DNS writes at all.** The commit creates `IPAddress` rows and links each
  to the record that is already there (`dns_record_id` / `forward_zone_id`, and
  `reverse_zone_id` when a PTR for the address points at the same name). The
  record stays the operator's: nothing is queued to a server, no serial moves,
  and the next Sync DNS reads the pair as in sync instead of writing a twin.
- **Every A / AAAA record is classified**: *new* (no IPAM row, created with
  `hostname` = the record's label), *link* (a row exists with the same or no
  hostname: linked, not changed), *already linked* (no-op, so a re-run is safe),
  *conflict* (several names at one address, or a row with another hostname:
  never overwritten, only the record you name in `resolutions` wins), *dynamic*,
  and *skipped* (apex / wildcard / invalid label, network or broadcast address,
  integration-owned, or no write permission on the subnet). Records outside
  every subnet in scope are grouped by /24 (/64) so you can create the subnet
  first.
- **Dynamic records.** The Windows Path B pull now records the aging timestamp
  (`dns_record.dynamic`: true / false). Dynamic records are skipped by default;
  choose to import them as `dhcp` rows or as the chosen static status. AXFR
  (Path A, BIND9, Technitium) carries no timestamp, so those records read as
  static and the preview says how many are of unknown kind; rows pulled before
  this was recorded stay unknown until deleted and pulled again.
- **Permissions.** `write` on the target subnets and `read` on every source
  zone; an explicit zone you cannot read is a 403. Provenance is
  `import_source = "dns"` + `imported_at`; every row is audited, plus one
  batch entry. Not a feature module: it is an action on IPAM, not a surface.
- Creating the missing subnets from the *outside* suggestions is not done by
  this flow.

### NetBox migration import (#36)

For migrating a whole IPAM estate out of a live NetBox install — prefixes / IP
addresses / VRFs / tenants → Customers / sites / VLANs in one preview → commit
pass — use the dedicated **NetBox importer** rather than the generic CSV/JSON
range import above. See `docs/features/MIGRATION.md` § "NetBox → IPAM importer".

---

## 8. Discovery / Reconciliation

> **Status (issue #23): shipped.** Opt-in per subnet — default off,
> because a sweep is only meaningful for subnets the SpatiumDDI worker
> can actually route to, and unsolicited probes can trip an IDS.

> **Fragile devices: `do_not_probe` (issue #722).** Medical- and
> OT-device vendors instruct sites *not* to scan their VLANs, and
> fragile IP stacks genuinely fault under a sweep. Marking a space,
> block or subnet **Do not probe** (Edit → *Advanced* / *Networking*)
> suppresses every active probe SpatiumDDI originates against it: this
> sweep, `tools.nmap` including auto-profile-on-lease, and the
> ping / traceroute / mtr / port-test / tls-cert tools. The flag **ORs
> down** the space → block → subnet chain and a descendant cannot
> un-set it — deliberately unlike the DDNS fields it otherwise mirrors,
> because a safety constraint must not be overridable from below. A
> superadmin can proceed per-request with `override_do_not_probe`,
> which is audited. An nmap scan looks again when it starts and while it runs,
> so a mark set after it was asked for, also while it waited its turn, fails it
> with the reason (#6363). Passive collection (PCAP, DHCP fingerprinting, ARP
> reads) is unaffected. Resolve the effective verdict with
> `GET /api/v1/ipam/subnets/{id}/probe-policy`; the full design is in
> `docs/features/VERTICALS.md` § "Fragile-device probe suppression".

### IP Discovery

A per-subnet-opt-in Celery sweep discovers IPs that are live but not
recorded in IPAM. Enable it on a subnet (Edit Subnet → *IP discovery*)
and set the sweep interval; a beat dispatcher (`dispatch_due_subnets`,
ticks every 60 s) queues `run_subnet_discovery` for each subnet whose
`discovery_interval_minutes` has elapsed since its `last_discovery_at`.
Interval changes take effect without restarting beat. Operators can
also sweep on demand: **Tools → Reconcile (IP discovery) → Discover
now**, or `POST /api/v1/ipam/subnets/{id}/discover`.

Methods (run together per pass):
- **Ping sweep** — pure-Python asyncio using an *unprivileged*
  `SOCK_DGRAM` ICMP socket. When that socket can't be created (the
  worker's uid is outside `net.ipv4.ping_group_range`), it falls back
  to a TCP-connect probe across a small set of common ports — a
  connect success **or** a connection-refused (RST) both prove the host
  is up. No raw sockets / CAP_NET_RAW required. When the worker sits on the
  swept network, a ping to an address nobody holds waits for ARP and keeps its
  share of the socket's send buffer. The sweep waits for room and sends to the
  same host again (for each step at most 30 s plus 50 ms per host).
  A host that could not be pinged, for that or for any other send error, is
  logged (`ipam.discovery.hosts_not_pinged`), listed on the sweep's audit row
  as `not_probed`, and not reported as `in_ipam_not_seen` while that sweep is
  the latest one. The report gives their number as `not_probed`, and the
  Reconciliation panel says it. The TCP fallback does the same for a connect
  that never left the host (no route, for example).
- **ARP scan** — reads the worker's own ARP cache (`/proc/net/arp`).
  Only useful for subnets the worker is L2-adjacent to, but it catches
  hosts that drop ICMP and enriches `mac_address`.
- **SNMP polling** — ARP tables pulled from routers/switches (already
  shipped separately; feeds the same `last_seen_at` columns).

Reconciliation writes (`services/ipam/discovery.reconcile_subnet`):
- existing rows → `last_seen_at` / `last_seen_method` refreshed (MAC
  filled only when NULL — operator data is never overwritten);
- live IPs with no row → inserted `status='discovered'`, **unless** the
  IP is in a dynamic DHCP pool (owned by the DHCP server) or is the
  network / broadcast address. A DHCP lease later takes over a `discovered`
  row nobody has edited ([DHCP.md](DHCP.md), #6392).

Operator-locked rows (`user_modified_at` set) keep their status; a
sweep only refreshes their `last_seen_at`. Subnets larger than a /20
(`MAX_SWEEP_HOSTS = 4096`) and IPv6 subnets are skipped: no sweep time
is recorded for them, and the reconciliation report says they are not swept.

#### Pacing: the neighbour table (#6123)

To ping an address on its own network, a host asks ARP for it and holds a
neighbour table entry. Where the worker reaches the LAN through its node
(appliance, Kubernetes, Compose) that is the node's table: 1024 entries by
default (`gc_thresh3`), shared by the node and all its containers. A full table
drops further pings **without telling the sender**, so nothing could be listed
as `not_probed`. The sweep therefore never asks faster than the table can take:

- All sweeps share one budget of addresses, kept in Redis: **512**, or **4096**
  on the appliance, which raises its nodes' limits. A sweep books up to 256 at a
  time. With Redis unreachable each worker process keeps a quarter of it.
- A silent address is charged for 3.5 s, one that answered for 50 s, which is
  as long as Linux keeps its entry. An nmap scan charges 55 s, because it frees
  a whole part at once and some entries are not reclaimable at 50 s.

Time for one sweep with no other running, at a budget of 512:

| Subnet | Few addresses answer | Every address answers |
|---|---|---|
| /24 | 2 s | 2 s |
| /23 | 2 s | 2 s |
| /22 | 6.5 s | about 55 s |
| /20 | 30 s | about 6 minutes |

A larger subnet (/16 included) is not swept. On the appliance's budget a fully
answering /20 takes under half a minute.

**Many subnets.** The dispatcher keeps at most two scheduled sweeps queued or
running, longest-unswept first, so a backlog never fills the queue or the
worker. When there are more subnets than can be covered in the interval, each is
simply swept less often; every one still gets its turn. A killed worker's places
are free again within about two minutes, and one held for a lost queue message
within five. **Discover now** is not counted and gets the next free part of the
budget, so it does not wait behind the schedule.

**Small workers (#6268).** Scheduled sweeps and nmap scans of a subnet in several
parts together leave one worker process free, so that **Discover now** starts at
once:

| Worker processes (`--concurrency`) | Scheduled sweeps at a time | A subnet scan in parts beside them |
|---|---|---|
| 1 | 1 | no |
| 2 (appliance nodes up to 12 GB RAM) | 1 | no |
| 3 | 2 | only beside one sweep |
| 4 (default) or more | 2 | yes |

- On a worker of two processes a subnet scan waits, `queued`, for the running
  sweep to end, and no scheduled sweep starts while it waits or runs (at most 30
  minutes).
- The number is the pool size of the worker that dispatches. It is not
  multiplied by the number of workers: three api/worker replicas of two
  processes each still run one scheduled sweep at a time between them.
- With **one** process there is none to leave free: **Discover now** waits for
  whatever sweep or scan is running (with a full /20 at a budget of 512, about 6
  minutes). Run at least two.

The budget cannot tell a subnet behind a router (which takes no entries) from
one on the node's own network, so it limits both. As a guide, with 40 % of each
/24 answering:

| Routed or flat /24s | Every one swept once, budget 512 | Budget 4096 |
|---|---|---|
| 300 | about 1 hour | about 7 minutes |
| 1000 | about 3 hours | about 25 minutes |

A sweep stops before its next step when the subnet is marked do-not-probe,
deleted or resized, or, for a scheduled one, when its discovery is switched off.

**A sweep that does not finish (#6268)** records nothing it saw. The
reconciliation report gives it as `unfinished_sweep` (`at`, `reason`), and the
panel says it; `last_discovery_at` stays the time of the last sweep that did
finish.

| `reason` | Meaning |
|---|---|
| `running` | A sweep is under way |
| `interrupted` | The worker stopped, or the sweep failed, before the end |
| `do_not_probe` | The subnet is marked do-not-probe: stopped, or not started |
| `discovery_disabled` | Discovery was turned off under a scheduled sweep |
| `subnet_missing` | The subnet was deleted (shown once it is restored) |
| `subnet_resized` | The subnet was resized under the sweep |

While it is set to anything but `running`, **Allocated but not seen** cannot be
relied on: it may list addresses that nothing has looked at since the last
complete sweep. The next sweep that finishes clears it.

**Nmap subnet scans** (#6130) draw on the same budget, whatever the preset. A
CIDR target is handed to nmap in parts of up to 256 addresses (a quarter of the
budget where that is larger, so 1024 on the appliance), one part after another,
and the results are merged into one scan. The live output says which addresses
each part covers, and says when it is waiting for room. A scan of one address is
not booked.

Time for one scan with the `subnet_sweep` preset and nothing else running, at a
budget of 512 (measured on Linux 6.12, the subnet on the node's own network):

| Subnet | Nothing answers | Few answer | Every address answers |
|---|---|---|---|
| /24 | up to 100 s | 4 s | 1 s |
| /22 | about 45 s | about 40 s | about 55 s |
| /20 | about 3 minutes | about 3 minutes | about 6.5 minutes |

A /24 is one part, and nmap runs as it always did.

- A scan an operator started goes ahead of the scheduled sweeps, as **Discover
  now** does.
- A scan in several parts adds `--min-rate 100` unless the extra arguments set a
  pace (`--min-rate`, `--max-rate`, `--scan-delay`, `--max-scan-delay`,
  `--max-parallelism`, or `-T0` to `-T2`). A part in which nothing answers gives
  nmap no round-trip time to go by, and it can take 100 s for each empty /24.
  Nothing was lost to the floor on links down to 64 kbit/s; on a slower one,
  add `--max-rate`.
- One subnet scan that needs several parts runs at a time. It holds a worker
  slot while it waits for room, so the others stay queued, and take their turn
  in no fixed order. Single addresses, and subnets that fit one part, do not
  queue.
- nmap may run for 8 minutes in all; waiting for room is not counted, and the
  whole scan ends after 30 minutes. A scan that runs out of time is marked
  failed, lists the hosts from the parts it finished and names the addresses it
  did not cover.
- A /16 rarely fits: at 5 to 20 s for an empty /24 it needs 20 minutes of nmap
  or more. Scan a subnet of more than about 8,000 addresses in smaller blocks;
  the live output says so when such a scan starts.
- A subnet behind a router takes no entry per address, but the worker cannot
  tell, so it is paced the same way: a /20 where every address answers takes
  minutes rather than seconds. Raise the budget (below) if every subnet you scan
  is routed.
- Cancelling a scan stops it within seconds. A subnet marked do-not-probe while
  the scan runs ends it within seconds too, and the scan is marked failed with
  the reason.
- A killed worker's share of the budget is free again within a minute.
- A scan whose job was lost, because Redis was restarted for instance, does not
  stay `queued` for good. Every hour the scans that have waited or run for two
  days without a result are marked failed, with the reason (#7253). Until then
  a scan that was started for a lease, or from an address in IPAM, takes one of
  the four places that the automatic profiling of its subnet has.

**Changing the budget.** `IPAM_SWEEP_NEIGHBOUR_BUDGET` on the worker (`.env` for
Compose, `worker.env` in the Helm chart) replaces the automatic value. Raise it
when every swept subnet is behind a router, or when every node that runs a
worker has `gc_thresh3` at least twice the value:

```
net.ipv4.neigh.default.gc_thresh1 = 1024
net.ipv4.neigh.default.gc_thresh2 = 4096
net.ipv4.neigh.default.gc_thresh3 = 8192
```

A value larger than the nodes can hold brings the silent misses back. The budget
is one for the whole installation, and it cannot see what else fills the table:
a host with much else to talk to on a flat network wants the higher limits above
whatever the budget.

### Reconciliation Report

`GET /api/v1/ipam/subnets/{id}/reconciliation?stale_minutes=1440`
(also surfaced to the Operator Copilot as `find_subnet_reconciliation`):

| Category | Description |
|---|---|
| `in_ipam_not_seen` | Allocated / reserved / static but nothing answered within the stale window |
| `discovered_not_allocated` | Live on the wire but never formally allocated |
| `status_mismatch` | Marked `available` but a host is answering right now |

`stale_minutes` (default 24 h) is the window after which a row's
`last_seen_at` counts as stale. A row whose presence is
[unknown](DHCP.md#unknown-reservations-and-unlimited-leases) is in neither the
unseen nor the answering bucket.

### New-device detection — arpwatch-style (issue #459)

Behind the default-**off** `security.new_device_watch` feature module
(group **Security**), SpatiumDDI alerts the moment a **never-before-seen
MAC** appears on the network — the classic arpwatch "new station"
behaviour, for operators who want a real-time heads-up on anything that
joins.

**One store, not two.** Rather than a parallel sighting table, the
feature extends the existing `ip_mac_history` observation log (the same
store that feeds the `unknown_mac_in_static_range` alert above) with a
classification layer:

| Column | Meaning |
|---|---|
| `classification` | `new` (never seen — raises the alert) · `acknowledged` (operator dismissed this `(ip, mac)`) · `known` (allowlisted, or on an allocated/reserved/static IP) |
| `source` | which path last saw it, or wrote it if none has. Seen on the network: `sweep` · `snmp` · `dhcp_lease` (lease events and the lease pull) · `l2_sniff`. Written to the address: `ipam` (create or edit) · `dhcp_static` (reservation) · `unifi` · `proxmox`. A write never replaces a sighting, nor moves its `last_seen`, and a typed write (`ipam`, `dhcp_static`) never replaces `unifi` or `proxmox` either. A MAC only typed (`ipam`, `dhcp_static`) is not in the `new` queue, its counts or the alert; when it is first seen its `first_seen` restarts |
| `is_randomized` | the MAC's locally-administered (privacy-randomised) bit is set — flagged, and skipped by the default alert so reconnecting phones don't storm |

**Detection sources** (all route through
`record_mac_observation`, which classifies on first sight):

1. **DHCP leases** — the agent's lease-event stream (zero-effort, the
   lowest-friction source).
2. **SNMP ARP/FDB** — the existing device-poll cross-reference
   (agentless).
3. **L2 sniff** — an opt-in arpwatch-style ARP/ND sniffer on the DHCP
   agent (`DHCP_MAC_SIGHTING_ENABLED=1`, needs `cap_add: NET_RAW`),
   catching devices that never DHCP (static IP, link-local). Ships to
   `POST /api/v1/dhcp/agents/mac-sightings`.

**Allowlist.** A `mac_allowlist` table of trusted MACs (or **OUI
prefixes** for VMs/containers — `POST /new-devices/allowlist/virt-defaults`
seeds the well-known virtualisation OUIs) that never alert and reclassify
matching sightings to `known`. Keyed on the MAC, so it survives the
cascade-delete of any IP it was first seen on.

**Alert + events.** The `new_mac_seen` alert rule (seeded disabled) opens
one `AlertEvent` per `(ip, mac)` sighting classified `new`, auto-resolving
once acknowledged / allowlisted or aged out (set its `classification` to
`"all"` to include randomised MACs). Genuinely-new devices also fire a
real-time `device.first_seen` typed webhook event (and
`device.acknowledged` on dismissal) on **ingest** — sub-minute, ahead of
the 60 s alert tick.

**Operator surface.** `GET /new-devices/{summary,sightings,allowlist}` +
acknowledge / baseline-import / allowlist / block actions
(`/api/v1/new-devices`, gated on `read`/`write` `ip_address`; **Block** additionally needs `write` `dhcp_mac_block` in every
target DHCP group, and is refused whole (403, audited `denied`) otherwise
— with `group_id` omitted that means every group). The
**Tools → New Devices** review queue lists sightings with one-click
**Acknowledge / Add to allowlist / Block** (block creates a
`DHCPMACBlock` — arpwatch with teeth; where a group already has one for the
device that is switched off or has ended, block switches it on again with no
end and the new reason, and audits it as an update). Run a **baseline import** when
arming the feature to mark the existing fleet as `known` so day-one isn't
a wall of alerts. Operator-Copilot tools: `find_new_devices` /
`count_new_devices` / `find_mac_allowlist` (read) +
`propose_acknowledge_device` / `propose_allowlist_mac` /
`propose_block_mac` (Apply-gated writes).

### Stale-IP Report (issue #45)

A cross-subnet "address-space hygiene" view that reads the discovery
`last_seen_at` signal from the other direction: which IPs are still
marked `allocated` but haven't been seen on the wire in *N* days?
Those are reclaim candidates — hosts decommissioned without anyone
freeing the IPAM row.

`GET /api/v1/ipam/reports/stale-ips?stale_days=90&include_never_seen=false`
(also surfaced to the Operator Copilot as `find_stale_ips`):

- **Candidate status** is `allocated` only — `reserved` / `static_dhcp`
  are deliberately held, and DHCP-lease mirrors (`auto_from_lease`)
  churn on their own cadence, so all of those are excluded.
- **Stale** means `last_seen_at` older than the cutoff. Rows that were
  *never* seen (`last_seen_at IS NULL`) are excluded by default —
  many live in subnets where discovery was never enabled — and fold in
  only with `include_never_seen=true`.
- Optional `space_id` / `block_id` / `subnet_id` scope the report.
  Stalest rows sort first (`NULLS FIRST` ascending).

**One-click bulk-deprecate.** `POST /api/v1/ipam/reports/stale-ips/deprecate`
flips stale rows to `deprecated` (reversible from the normal IP edit
path) and stamps `user_modified_at` so a later discovery / integration
sweep won't silently un-deprecate them. Provide `ip_ids` to deprecate a
hand-picked set, or `all_matching=true` with the report filter to
deprecate every matching row in one shot (capped at `MAX_BULK_DEPRECATE`
= 5000; the response `capped` flag tells the operator to re-run for the
remainder). System placeholders and DHCP mirrors are skipped even if an
id slips through. Each row is held to the caller's write grants; a caller
who may write only some subnets or an address set gets every other
matching row back as skipped (#5160): `skipped_count` counts all of them,
`skipped_not_permitted` those outside the caller's write grants, and
`skipped` lists by id (at most 5000) only the rows of subnets the caller
may read. **Deprecating does not free the address (#2421):** a
`deprecated` row is a retained record, so it still counts as allocated on
its subnet and Next available never offers it. Delete the row to give the
address back. The page lives at **Stale IPs** in the sidebar.

**Hygiene alert.** A `stale_ip_count` alert rule fires when any subnet
holds at least `threshold_percent` (re-used as a raw count) allocated
IPs older than `threshold_days` (default 90). It reads the same signal
but excludes never-seen rows so the passive feed stays high-confidence;
operators chase the full list, including never-seen, from the report.

### Where a subnet's auto reverse zone goes (#5145, #5146, #5147)

A subnet's reverse zone is made where its PTRs are written:

- **In its forward zone's view** (#4941), whether the subnet names that zone itself or inherits it from its block or space (#5145). A zone of the same name pinned to another view is not the subnet's.
- **Never inside a wider reverse zone of the group** (#5146). A server answers a name from the deepest zone it holds, so a `/24` zone made inside a `/16` reverse zone (or inside a forwarder, secondary or stub of the group) would silently take the range over. The covering zone owns the names: no zone is made, and the PTRs go into it when it is a primary. Under a forwarder, secondary or stub no PTR is written, and the subnet's Sync DNS preview names the zone that owns the names.
- **With its forward zone** (#5147). Edit Zone moving a forward zone to another view, or to no view, re-pins the auto reverse zones of its subnets the same way, each with its own audit row. The move is refused whole (409), naming the zone, if a zone of that name already stands in the target view, or if an aggregated reverse zone it would carry also holds the PTRs of a subnet whose forward zone stays in the old view (move that zone too, or move to no view, which serves the shared zone in every view).

### Reverse-DNS auto-population (issue #41)

A scheduled, platform-opt-in sweep that names IP rows from reverse DNS.
The reverse-DNS beat task (every 60 s, gated on `reverse_dns_enabled` +
`reverse_dns_interval_minutes`) finds rows without a name (`hostname`
NULL or empty, as a DHCP reservation made without one has it),
issues a PTR lookup against the configured resolvers, and fills:

- `hostname` ← the **short, leftmost label** of the PTR FQDN
  (`server01` from `server01.corp.example.com`). A label that is not a
  legal host name is folded into one (`web_01` is stored as `web-01`),
  and a row whose label has nothing usable stays without a name;
- `description` ← the **full PTR FQDN**, but **only when the description
  is currently empty** so an operator's note is never clobbered. (The
  dedicated `fqdn` column is intentionally left to the forward-DNS sync,
  which derives it from the assigned zone.)

Candidate rows are `allocated` / `reserved` / `static_dhcp` /
`discovered` only. Rows whose hostname is authoritative from an upstream
integration are skipped — anything carrying an integration provenance FK
(Docker / Kubernetes / Proxmox / Tailscale / UniFi) or `auto_from_lease`
(a DHCP lease mirror). `discovered` rows *are* included because
ping/ARP/nmap discovery (#23) never provides a hostname. The sweep only
ever touches rows without a name, so it never overwrites one.

Configured under **Settings → IPAM → Reverse DNS (PTR)**: enable toggle,
sweep interval, and a comma-separated resolver list (blank = the
worker's system resolvers). A **Run now** button queues an on-demand
sweep (`POST /api/v1/settings/reverse-dns/run`) that bypasses the
enabled-gate + interval. Each sweep writes one summary audit row.

---

## 9. Utilization Tracking

- Next available never offers `subnet.gateway`, whatever the row at that address says (#6489).
- `Subnet.utilization_percent` is computed and stored (updated on every IP change + on schedule). It is `allocated_ips / total_ips` over the subnet's **usable** addresses: an IPv4 subnet shorter than /31 leaves its network and broadcast addresses out of both figures, so a full /29 reads 6 / 6, 100% (#2411). A host is refused (409) on those two addresses even when the subnet was made with skip auto addresses and holds no rows for them (#3321); the Copilot / request-portal create and the address import refuse it too. Rows recorded from the wire (DHCP lease mirrors, discovery, integrations) are not refused, and a host stored there before #3321 stays, so such a subnet can still read over its total. Bulk allocate takes over an `available` row in its range as Next available does, and refuses (422) a range covering such an edge address (#3319). An IPv6 subnet keeps its whole range, so its `network` placeholder row counts.
- `IPBlock.utilization_percent` is the share of the block's **whole CIDR** in use (#2982). `total_ips` is the CIDR size (clamped to 2^63 - 1 for huge IPv6 blocks). `allocated_ips` rolls up every descendant subnet's `allocated_ips` **plus that subnet's non-usable addresses** — network and broadcast for IPv4 below /31, the network address for IPv6 below /127, nothing for /31, /32, /127 and /128 — each counted once even when a row already sits on it. So a /30 block holding one full /30 subnet reads 4 / 4, 100%, while the subnet itself reads 2 / 2. A block is clamped to its CIDR size and never reads over 100%. Both counters are rewritten on every write under the block and by the hourly `recount_ipam_utilization` sweep.
- Alerts are configured in the notification system when utilization exceeds thresholds (default: warn at 80%, critical at 95%)

### Capacity forecasting (issue #43)

A subnet that is 60% full and growing is not the same as one that is 60% full and flat. The forecast fits a least-squares line through the last 30 days of the daily utilization snapshots (the Trend tab's data, #44) and extends it from the subnet's current utilization to 100%.

- **Where it shows.** A "full in N d" caption beside the utilization bar in the block and space subnet tables, and a "Trends to 100% on YYYY-MM-DD at the current rate" line on the subnet's **Trend** tab. A subnet already at 100% and still growing reads "full now".
- **When there is no forecast.** Snapshots on fewer than 14 days in the window (a new subnet, or the history has not built up; several snapshots on one day count once), a flat or falling trend, a projected date more than ten years out, or a prefix excluded from utilization (`utilization_max_prefix_ipv4` / `_ipv6`, so point-to-point and loopback subnets stay quiet). The subnet simply has no row; nothing is shown.
- **History depth.** Snapshots are kept 90 days and the fit uses the latest 30, so a rule threshold above 90 days is an extrapolation from a short window. Treat a far-out date as a direction, not a promise.
- **API.** `GET /api/v1/ipam/subnets/capacity-forecast` returns one row per subnet that has a forecast (`subnet_id`, `network`, `name`, `utilization_percent`, `slope_percent_per_day`, `sample_count`, `days_to_full`, `forecast_full_date`), soonest first. `subnet_id` (repeatable) narrows it and `max_days` keeps only subnets full within that many days. A user whose read grants name individual subnets gets the forecasts for those subnets only. It is a separate endpoint rather than a field on the subnet list so the regression runs once for the whole estate, in a single grouped query, instead of being attached to every subnet response.
- **Alert rule.** `subnet_capacity_forecast` fires per subnet when the projected full date is within `threshold_days` (default 90). The severity is the rule's own, so a two-tier setup is two rules (for example 180 days as a warning and 90 days as critical). No rules are created for you.
- **Copilot.** The `find_subnet_forecasts` tool lists the subnets projected to fill within N days.

---

## 10. Global search

`GET /api/v1/search`, and the Cmd/Ctrl+K palette over it, reach well past
IPAM — twenty resource types across IPAM, DNS, DHCP, Network and
Administration. `GET /api/v1/search/types` returns the subset the calling
user may search, which is what the palette's scope chips are built from.

**Query shapes.** The query string is classified once, and only the
providers that could match that shape run:

| Shape | Example | Reaches |
|---|---|---|
| IP | `10.0.0.42` | exact address, containing subnet/block, DNS records whose *value* is that address, reservations, devices, server hosts |
| CIDR | `10.0.0.0/24` | subnets and blocks within the range |
| MAC | `aa:bb:cc:dd:ee:ff` | addresses and DHCP reservations |
| Text | `web-01` | names, hostnames, FQDNs, record values, descriptions, searchable custom fields |

MAC matching is separator-insensitive in both directions: the stored value
and the query are both reduced to bare hex, so a dashed query finds a
colon-form row, and a partial MAC (an OUI prefix) works too.

**Ranking.** Hits are scored exact (100) > prefix (60) > substring (25),
plus a small per-type weight used only to break ties within a bucket. The
score is computed **in SQL, before each type's `LIMIT`** — otherwise the
database is free to return any N matching rows and the exact hit is
routinely not among them, which no amount of re-sorting afterwards can
fix. The returned `score` and `matched_field` make the ordering
inspectable rather than something to infer.

**Permissions.** Every type is filtered against the caller's own `read`
permission and the install's enabled feature modules, server-side
(non-negotiable #3). A type the caller cannot read is dropped from the
request rather than rejected, so a stale scope chip returns nothing for
that scope instead of failing the whole search. `user` is superadmin-only,
matching `/api/v1/users`.

A grant scoped to one subnet, block, space or site, and a resource-scoped API
token's binding, are part of each type's query, ahead of its cap of 100 rows:
such a caller finds its row however many others match, and `total` and
`total_capped` count only rows it may read. The palette says when a search
failed, says that a role which may search no type searches pages only, and
under "No results" says that only what the role may read was searched.

**Indexing.** `pg_trgm` GIN indexes back the leading-wildcard `ILIKE`
matches on the tables that grow large — `ip_address`, `dns_record`,
`dns_zone`, `subnet`, `dhcp_static_assignment` (migration
`f4b91d38a70c`). Small tables are deliberately left unindexed: a
sequential scan of a few hundred rows is already the fastest plan and a
GIN index there is pure write amplification. Queries shorter than three
characters produce no full trigram and still scan; the palette is
debounced and those match nearly everything anyway. If `CREATE EXTENSION
pg_trgm` is refused on a locked-down managed instance, the migration logs
and skips the indexes — search degrades to sequential scans rather than
failing the upgrade.

One known cost remains: matching *custom-field* values uses
`custom_fields ->> 'name' ILIKE …`, which no trigram index can serve
because the field name is chosen at runtime. On a table with hundreds of
thousands of addresses that is a sequential scan of a few tens of
milliseconds. Indexing it would mean creating an expression index when an
operator flags a field searchable — worth doing, not yet done.

---

## 13. Multi-tenancy (#4263)

IP spaces may belong to a **tenant** (`ip_space.tenant_id`; blocks, subnets and
addresses belong to the tenant of their space). For a tenant user every page and route in
this document answers for the tenant's rows only: the IPAM tree, subnet and address
lists and detail, address search, free space, the planner, import and export, utilization
history, the stale-IP and hygiene reports and global search. Another tenant's rows are not
hidden but absent, so counts and totals cover the tenant alone and an id outside it reads
`404`. Two tenants may use the same CIDRs and the same space name.
Where an import made by a user who is not a tenant user finds a space by name (the CSV /
JSON / XLSX import and the NetBox and phpIPAM imports), only an install-wide space
matches; a tenant's space is picked by id, and the NetBox and phpIPAM previews name its
tenant. With one space per VRF / section, those previews also warn when a tenant has a space
of one of the names: the import does not write into it and does not match the rows in it.

What a tenant user cannot do in phase 1: assign DNS or DHCP server groups to IPAM rows,
use the NAT and IPAM template catalogues, DNS aliases (through the alias routes or the
`aliases` field of an address create and Next available), the DNS-sync and reverse-zone routes, the
effective DNS / DHCP views, discovery and WoL, or the vendor rollups (they join install-wide
leases). Those routes answer `403`. A subnet a tenant user creates or resizes makes no new
reverse zones either; an operator creates them, for example with the reverse-zone backfill
(see [DNS.md](DNS.md)). Spaces and tenants are managed under Administration →
Tenants (superadmin); the tenant is shown as a badge beside the space in the tree. See
[AUTH.md](AUTH.md#tenants-and-tenant-users-4263) and
[PERMISSIONS.md](../PERMISSIONS.md#tenant-users-4263).

## 11. UI Conventions

### Combined IPAM Tree View

The left-side IPAM menu expands into a unified tree view. There are no separate "IP Spaces" and "Subnets" pages — everything is a single hierarchical tree:

<p align="center">
  <img src="../assets/diagrams/ipam-tree-ui.svg" alt="Combined IPAM tree navigator" width="900"/>
</p>

Clicking a subnet opens its IP address list panel on the right. Unallocated ranges inside the subnet appear there as gap rows; for large subnets (larger than a /16) free ranges are hidden by default behind a "Hide free ranges" toggle.

### Keyboard shortcuts

`?` opens a help overlay listing every binding. It is rendered from one
shared map (`frontend/src/lib/shortcuts.ts`) rather than a hand-written
copy that goes stale: the global-search handler and its trigger keycap both
read the same definition, so retuning a combo moves the handler, the keycap
and the help together. Shortcuts stand down inside text inputs and do not
stack over an open dialog.

### Saved views

A saved view is a per-user, named filter / sort / column preset: "every
circuit with this provider whose term expires inside 90 days" becomes one
click.

- Set a **default** view per page, applied when the page opens.
- Views are **personal only** and never shared across users.
- Wired into the Services, Circuits, Sites and Certificates list pages
  today; other pages opt in with two props.
- REST: `/api/v1/saved-views` (module `ui.saved_views`, see
  [API.md](../API.md#5-feature-module-gating)).

### Subnet Column Customization

The subnet list table supports:
- **Selectable columns**: user chooses which columns to display; preferences are persisted per user
- **Sortable**: click any column header to sort ascending/descending
- **Filterable**: per-column filter chips (e.g., status = active, utilization > 80%)
- **Bulk edit**: select multiple subnets → edit common fields in bulk (name, tags, custom fields, status, VLAN ID)

The same column customization applies to IP address lists, DHCP scope lists, and DNS zone/record lists.

### Gateway Auto-Assignment

When creating a subnet, the **first usable IP** (network address + 1) is automatically designated as the gateway (`status = reserved`, `description = "Gateway"`). This can be:
- Changed to any other IP in the subnet. Editing the gateway (Edit Subnet, or the subnet import's `overwrite`) follows New Subnet's rules: the network and broadcast address are refused (a 422 on Edit Subnet; the import refuses that row, lists it in its result and goes on with the others, and only `strategy="fail"` stops the batch), the new address gets its own reserved `Gateway` row (so Next available never offers it) and its PTR, and the old default `Gateway` row is retired with its PTR — a renamed or otherwise operator-owned row is kept. An address that already holds a `reserved` row (the router recorded as a reservation) keeps that row; any other row there (a host, a DHCP lease, a discovered address) refuses the move with a 409 naming it, as Resize does. A subnet made without placeholder rows (`skip_auto_addresses`, /31, multicast) gets no gateway row, as on New Subnet (#3317, #3318); Next available passes over its stored gateway all the same (#6663)
- Deleted if no gateway is needed (e.g., transit link)
- Overridden during import

### Parent/Child Setting Inheritance

Settings can be defined at the **IPSpace** or **IPBlock** level and inherited by child subnets, with per-subnet overrides:

| Setting | Inheritable |
|---|---|
| `domain_name` | Yes — subnet inherits space/block domain, can override |
| `dns_servers` | Yes |
| `dhcp_server_group_id` | Yes |
| `tags` | Merged (parent tags + subnet tags) |
| `custom_fields` | Merged (parent defaults + subnet overrides) |

Inheritance display: the UI shows inherited values in muted text with a "Inherited from IPBlock: 10.0.0.0/8" tooltip. Overriding a field shows an "Override" badge.

### Multiple Domains per Subnet

A subnet can be associated with multiple DNS domains. When assigning an IP address, the user selects which domain the hostname record belongs to:

```
Subnet: 10.0.1.0/24
  Domains: [corp.example.com, backup.example.com]

IPAddress: 10.0.1.42
  hostname: db-01
  domain: corp.example.com  ← selected at assignment time
  fqdn: db-01.corp.example.com (auto-computed)
```

Implementation: `SubnetDomain` junction table; `IPAddress.domain_id` (FK → DNSZone).

---

## 12. MAC Address / OUI Vendor Lookup

**Opt-in feature** — configured in Settings → IPAM → OUI Vendor Lookup. Off by default. When enabled, SpatiumDDI maintains a local copy of the IEEE OUI database to display vendor names next to MAC addresses in all IP and DHCP lease tables.

- **Source**: `https://standards-oui.ieee.org/oui/oui.csv` (~5 MB, ~35k prefixes)
- **Update schedule**: `app.tasks.oui_update.auto_update_oui_database` ticks hourly via Celery Beat; the task itself honours `PlatformSettings.oui_lookup_enabled` + `oui_update_interval_hours` (default 24 h) so cadence is UI-controlled without restarting beat.
- **Manual refresh**: `POST /api/v1/settings/oui/refresh` queues `app.tasks.oui_update.update_oui_database_now`, bypassing the interval gate. Exposed as a "Refresh Now" button in the Settings UI.
- **Storage**: `oui_vendor(prefix CHAR(6) PRIMARY KEY, vendor_name VARCHAR(255), updated_at TIMESTAMPTZ)`. `prefix` is the first three MAC octets as six *lowercase* hex chars (matches the canonical form `_normalize_mac` already produces).
- **Incremental diff**: each run SELECTs the current snapshot, classifies incoming rows into `added` / `updated` / `removed` / `unchanged`, and applies only the deltas inside one transaction. A prefix's `updated_at` only bumps when the vendor string actually changes — so the timestamp tracks real IEEE re-assignments, not cron ticks. A failed fetch or parse rolls back to the previous snapshot so lookups never see partial data.
- **Refresh modal**: the Settings page "Refresh Now" button opens a modal that polls `GET /api/v1/settings/oui/refresh/{task_id}` and renders `Total / Added / Updated / Removed / Unchanged` counters when the task finishes.
- **User-Agent**: the IEEE edge returns HTTP 418 to clients with the default Python-httpx UA. The fetcher presents as `SpatiumDDI-OUI-Fetcher/1.0 (+https://github.com/spatiumnorth/spatiumddi)`.
- **Display**: MACs render as `aa:bb:cc:dd:ee:ff (Cisco Systems)` in the IP address table and DHCP leases. The IP table's MAC column filter also matches the vendor name so `apple` / `cisco` work when operators know the maker but not the prefix. When OUI is disabled the `vendor` field is simply null on the wire and the UI falls back to the bare MAC.

---

## 12a. Address-space reports (issue #917)

Three read-only reports that answer "what is wrong with my address space
right now", each at a threshold the caller picks rather than one an alert rule
was configured with.

| Route | Answers |
|---|---|
| `GET /api/v1/ipam/reports/stale-ips` | allocated IPs nothing has seen in N days (#45) |
| `GET /api/v1/ipam/reports/hygiene` | the three #369 hygiene detections, live |
| `GET /api/v1/ipam/reports/vendors` | device counts by hardware vendor |
| `GET /api/v1/ipam/reports/vendors/devices` | the devices behind one vendor bucket |
| `GET /api/v1/ipam/subnets/{id}/reconciliation` | per-subnet discovery reconciliation (#23) |

### Hygiene

Three buckets, all derived from the discovery `last_seen_at` / `ip_mac_history`
signals:

* **`free_but_responding`** — rows marked `available` that answered on the
  wire inside `free_responding_days`. Either the row is wrong or something is
  squatting; both matter before the address is handed out again.
* **`stale_reservations`** — `reserved` / `static_dhcp` rows nothing has seen
  in `stale_reservation_days`. Requires at least one prior sighting, so a
  subnet where discovery was never enabled does not read as dead. A row whose
  polled lease shows no renewals is
  [unknown](DHCP.md#unknown-reservations-and-unlimited-leases) and left out.
* **`unknown_mac_in_static_range`** — a reservation whose recently observed
  MAC differs from the recorded one. Operator-set `mac_address` is never
  overwritten by discovery, so a differing recent observation is a genuine
  "someone else is answering on this IP".
  Only MACs seen on the network count (`sweep`, `snmp`, `dhcp_lease`,
  `l2_sniff`): correcting a mistyped MAC on a reservation does not report the
  old one. History rows written before the source was recorded all say `sweep`,
  so an old correction can still show until it falls out of the rule's window.

These have existed as **alert rules** since #369, which answers "tell me when
this becomes true". The report answers "is it true right now", without
requiring a rule to have been configured — and it calls the same matchers the
evaluator does, so the two cannot disagree about what a detection means.

`counts` are the full match counts while the row lists are capped at `limit`;
`truncated` says whether any bucket was cut, so a client that received exactly
`limit` rows does not have to compare against `counts` to find out.

### Vendor rollup

Requires OUI lookup to be enabled (Settings → IPAM). When it is off the rollup
returns zero matches with an unchanged shape — `total_macs_seen` is what tells
an empty network apart from a disabled feature or a stale OUI table.

`source` selects `ipam` (managed rows), `dhcp_active` (live leases), or `all`
(the union, deduplicated by MAC — a device with both is one device).

## 12b. "Where has this MAC been?"

Per-IP MAC history is stored in `ip_mac_history` and surfaced through the
**new-device** endpoints rather than an IPAM-named one, which is not
guessable:

```
GET /api/v1/new-devices/sightings?classification=known&search=<mac>
```

Each row carries the MAC, the IP it was seen on, that IP's subnet, the OUI
vendor, and `first_seen` / `last_seen`. `classification=new` is the
unacknowledged review queue; `known` is the history. The surface is gated on
the `security.new_device_watch` feature module.

Pair it with `GET /api/v1/dhcp/lease-history?mac=<mac>` (see
[`DHCP.md`](DHCP.md)) for the DHCP side of the same question — that one is
fleet-wide and needs no module.

## 12c. Device presence by MAC (#2147)

"Are these devices on the network right now?" for a presence consumer (Home
Assistant `device_tracker`, an automation, a script) that polls a fixed set of
MACs, in one call:

```
POST /api/v1/presence
{"macs": ["AA-BB-CC-DD-EE-01", "aabb.ccdd.ee02"], "window_seconds": 600}
```

`macs` takes 1 to 500 entries in any common form (colon, hyphen, dotted, bare
hex); duplicates collapse. A malformed entry is a `422` naming every bad entry,
and more than 500 is a `422`. `window_seconds` defaults to 600 (30 to 86400).
The response has one row per distinct MAC, in the order first given:
`mac` (canonical), `present`, `unknown_reason`, `randomized`, `ip`, `hostname`, `last_seen_at`,
`source`, `lease_expires_at`, `leases[]` (every active lease with its scope and
subnet) and `freshness_s`.

- **A lease alone is not presence.** `present` needs an active, unexpired lease
  **and** the freshest activity signal within `window_seconds`. Signals, freshest
  wins: the lease's last grant or renewal (`dhcp`), an address's discovery stamp
  (`arp` / `ping` / `snmp`) and `ip_mac_history` sightings. A MAC with no lease is
  not present, whatever else saw it.
- **A sighting belongs to the MAC that was there.** An address's discovery stamp
  stays when its MAC changes. It counts for the current MAC only if it is not
  older than the first time that MAC was recorded on the address, and no other
  MAC has been recorded there since. Saving an address does not move the time of
  a sighting.
- **Randomized MACs** (locally-administered bit set) carry `randomized: true`:
  the identity may rotate per network.
- **Polled DHCP.** Leases from a Windows DHCP server arrive by polling, so their
  state can lag; `freshness_s` is then the lease-pull interval, and null for
  agent-reported leases. It says nothing about `last_seen_at`, which is the last
  renewal a poll saw, not the last poll (#6155). See
  [DHCP: polled leases](DHCP.md#what-last_seen_at-means-for-a-polled-lease).
- **Unknown.** A polled lease that is a reservation or unlimited shows no
  renewals. When nothing else saw its MAC within the window, `present` is
  **`null`** (not `false`) and `unknown_reason` says why. Treat `null` as "no
  information": do not mark the device away on it. See
  [DHCP: unknown](DHCP.md#unknown-reservations-and-unlimited-leases).
- **Grant or renewal (Kea).** A DHCP agent re-sends every lease after a
  restart or a control-plane outage; an unchanged lease is not a new sighting.
  A device that renews less often than the window needs another signal (ARP,
  ping, L2 sniffing) to read present in between.
- **Permissions.** Needs `read` on `subnet`; a caller whose grant is scoped to
  particular subnets is admitted and only ever sees leases and activity in
  subnets they may read. A MAC seen only elsewhere reads exactly like an
  unknown MAC. A read-scoped API token may call it (it is a read, the POST only
  carries the list).
- **Trash.** Leases and addresses under a trashed scope, subnet or space are
  never reported as present; restoring brings them back.

The Operator Copilot has the same lookup as `find_device_presence`
(default-enabled: it exposes nothing `find_dhcp_leases` does not).

## 13. Network Device Management (SNMP Polling)

SpatiumDDI can manage a registry of **network devices** (routers, switches, access points) that are polled via SNMP to gather:
- ARP table → IP-to-MAC mappings (feeds IPAM discovery)
- FDB (forwarding database) → MAC-to-switch-port mappings (shows which switch/port a device is connected to)
- Interface information → link status, speed, VLAN assignments

This is handled by a dedicated **`snmp-poller` container** (separate from the core API).

### Network Device Model

```
NetworkDevice
  id, name, hostname, ip_address
  type: enum(router, switch, ap, firewall, other)
  vendor: str (nullable, auto-populated from SNMP sysDescr)
  snmp_version: enum(v1, v2c, v3)
  -- SNMPv2c
  community: str (encrypted)
  -- SNMPv3
  security_name: str
  auth_protocol: enum(MD5, SHA, SHA256, none)
  auth_key_ref: str
  priv_protocol: enum(DES, AES, AES256, none)
  priv_key_ref: str
  -- Polling
  poll_interval_seconds: int (default 300)
  poll_arp: bool (default true)
  poll_fdb: bool (default true)
  poll_interfaces: bool (default true)
  last_poll_at: timestamp
  last_poll_status: enum(pending, success, partial, failed, timeout)
  -- VRF
  vrf_aware: bool (default false)
  vrfs: [str] (nullable)   -- if vrf_aware=true, poll only these VRF names; empty = poll all VRFs
```

A poll stores each table (interfaces, ARP, FDB, LLDP neighbours) on its own. When one cannot be read or stored, the others are still saved, the status is `partial`, and the device page names the table and the error.

### VRF-Aware ARP Polling

Built today: one SNMPv3 **Context name** per device, sent with Test Connection
and every poll (#7580); over SNMPv2c the community is sent as typed. The loop
over VRFs described below is not built.

When a router has multiple VRFs, the standard ARP table (`ipNetToMediaTable`, OID `1.3.6.1.2.1.4.22`) only returns the global routing table. To get ARP entries from named VRFs, the poller must query per-VRF using SNMP **community string indexing** (SNMPv2c) or **context names** (SNMPv3):

| SNMP Version | VRF Method |
|---|---|
| SNMPv2c | Community string `<community>@<vrf-name>` (Cisco convention) or `<community>@<vrf-rd>` |
| SNMPv3 | Context name set to the VRF name in the SNMPv3 PDU header |

When `vrf_aware = true`:
- The poller iterates over each VRF in the `vrfs` list (or discovers all VRFs via `CISCO-VRF-MIB::cvVrfName` if the list is empty)
- Each VRF's ARP table is polled separately
- Results are tagged with `vrf_name` and stored in `IPAddress.vrf_name` for display in the UI
- Duplicate IP entries across VRFs are allowed (matches the IPAM model — different IPSpaces can hold the same IP range)
- The poller attempts to match each ARP entry to the correct IPSpace based on the VRF name (configurable mapping: `DeviceVRFMapping`: `device_id`, `vrf_name`, `ip_space_id`)

### IP/MAC/Port Display

In the IP address list, additional columns show:
- **MAC Vendor** (from OUI lookup)
- **Switch** (which device last reported this MAC in its FDB)
- **Port** (which interface on that switch)

Example row:
```
10.0.1.42 | db-01.corp.example.com | 00:1A:2B:3C:4D:5E (Dell) | sw-01.dc1 | Gi1/0/24 | Allocated
```

---

## 13a. DNSBL / RBL Reputation Monitoring (#528)

SpatiumDDI already knows every public-facing IP it manages, so it can
check them against the major DNS blocklists before a
mail-deliverability / reputation problem is reported by users. IPv4
only in v1 (the DNSBLs are IPv4-centric; IPv6 DNSBL is a future
enhancement).

Behind the **`security.dnsbl`** feature module, which ships **disabled**
([#1069](https://github.com/spatiumnorth/spatiumddi/issues/1069)): armed, it
asks public blocklist operators about the operator's own address space, and
an off-prem call is a choice. It is the outer of two gates — even enabled,
the subsystem makes **zero external DNS queries** until the operator flips
the master sweep switch AND enables at least one list.

**Curated catalog** (`dnsbl_list`). Seeded as platform rows
(`is_builtin=True`) at startup, keyed on the unique `zone_suffix`
(idempotent; refreshes descriptive metadata but never clobbers the
operator-owned `enabled` flag). Seeded lists: Spamhaus ZEN
(`zen.spamhaus.org`), Barracuda (`b.barracudacentral.org`), SpamCop
(`bl.spamcop.net`), SORBS (`dnsbl.sorbs.net`), UCEPROTECT L1
(`dnsbl-1.uceprotect.net`), PSBL (`psbl.surriel.com`). Each row carries
a `return_codes` map (127.0.0.x → meaning), `requires_registration`,
and a `qps_note` describing the list's query-rate / registration policy
— surfaced as a badge + note in the setup UI. Every list ships
**disabled**; the operator opts each in after reading its policy
(Spamhaus / Barracuda need a data-feed subscription or a registered,
non-public resolver for anything beyond trivial volume). Operators can
also add custom lists; built-in rows can be disabled but not deleted.

**Candidate set.** The daily sweep derives its candidate IPs from four
sources (deduped; private/reserved/CGNAT and IPv6 skipped via
`app.services.ipam.classify.is_private_ip`; source precedence
pinned > nat_egress > internet_facing > ipam):
- public IPv4 IPAM `ip_address` rows;
- every IP in an `internet_facing`-classified subnet (#75);
- NAT / hide-NAT / PAT external (egress) addresses (`nat_mapping.external_ip`);
- operator-pinned IPs (`dnsbl_pinned_ip`).

**Sweep** (`app.tasks.dnsbl_sweep.sweep_dnsbl`, beat hourly). It runs when
the **Sweep interval** (6–168 hours, default 24) has passed since the last
sweep began; a run that was missed is made up at the next hour. Gated inside the task on the `security.dnsbl` module + the
`PlatformSettings.dnsbl_monitoring_enabled` master switch. For each
candidate × enabled list it issues a reversed-octet lookup
(`4.3.2.1.zen.spamhaus.org`, A + TXT) via dnspython's async resolver,
jitter-throttled to stay list-friendly, `autoretry_for` transient
DB/socket errors. NXDOMAIN = not listed; an A answer = listed (TXT
fetched for the delist reason), except one in 127.255.255.0/24, which is the
list refusing the question and counts as an error. A resolver error is recorded as
`check_error` and never flips a listing off (so a transient failure
can't spuriously auto-resolve an alert). Per-`(ip, list)` latch state
persists to `dnsbl_listing` (`listed`, `return_codes`, `txt_reason`,
`first_listed_at`, `last_checked_at`, `resolved_at`). Optional explicit
resolver IPs via `dnsbl_query_resolvers` (some lists refuse queries
from large public resolvers).

**Alert.** The latch-once `ip_blocklisted` AlertRule (seeded DISABLED)
fires on first listing (naming the lists) and auto-resolves when the
sweep finds the IP delisted, via the standard AlertEvent →
syslog/webhook/SMTP/chat fan-out.

**Surfaces.** Admin page at **Administration → DNS Blocklists**
(`/admin/dns-blocklists`): sweep settings, per-list enable +
registration/QPS notes, pinned-IPs list, blocklisted-IP overview. The
IP detail modal (IPAM row-click) grows a **Reputation** panel showing
per-list status + a manual **Check now** action
(`POST /dnsbl/check`). REST under `/api/v1/dnsbl/*`; Operator Copilot
tools `find_blocklisted_ips` / `count_blocklisted_ips` /
`find_dnsbl_lists` (read, default-on) + `propose_pin_ip_for_dnsbl`
(write proposal, default-off).

---

## 14. UI Backlog (Tracked Items)

Items marked ✅ are implemented. Remaining items are planned but not yet built.

### ✅ 14.1 Network and Broadcast Address Display

**Implemented.** When a subnet is created, `network` and `broadcast` address records are automatically inserted. They appear in the IP address table with distinct grey `network` / `broadcast` status badges, are rendered at reduced opacity, have no edit or delete buttons, and are excluded from allocation (next-available and manual). `/31` and `/32` subnets are exempt per RFC 3021.

### ✅ 14.2 Inline Editing of IP Spaces, Subnets, and IP Addresses

**Implemented.**
- **IP Space**: pencil icon on space header → edit modal (name, description). Delete is accessible from within the edit modal via a two-step confirmation (warning → checkbox confirm).
- **Subnet**: pencil icon on subnet row (hover) and in detail panel header → edit modal (name, description, gateway, VLAN ID, status).
- **IP Address**: pencil icon on each address row → edit modal (hostname, description, MAC, status). `network` and `broadcast` rows are not editable.

### ✅ 14.3 Space Tree-Table View

**Implemented.** Clicking an IP Space in the left tree now shows a hierarchical flat table in the right panel. The table renders all blocks and subnets in the space in order, with depth-based indentation showing the tree structure. Block rows use a violet `Layers` icon and appear with a subtle background; subnet rows use a blue `Network` icon. Columns: Network, Name, VLAN, Used IPs, Utilization bar, Size (total IPs), Status. Clicking a block row navigates to `BlockDetailView`; clicking a subnet row opens the subnet IP address list.

### ✅ 14.4 Blocks vs Subnets Distinction in Create Flow

**Implemented.** Separate "Add block" (Layers icon) and "Add subnet" (+ icon) buttons appear on the space header and on each block row. `CreateBlockModal` has no gateway/VLAN/DHCP fields. Blocks appear with a `Layers` icon; subnets with a `Network` icon throughout the tree and table views.

### ✅ 14.5 Breadcrumbs as Colored Pills

**Implemented.** A `BreadcrumbPills` component renders clickable colored pills above all detail panels:
- **Blue pill** = IP Space (navigates to space tree-table)
- **Violet pill** = Block or ancestor blocks (navigates to `BlockDetailView`)
- **Emerald pill** = current Subnet (non-interactive, marks current position)

When the path is deeper than 4 levels, middle items are compressed to `…`. Pills appear in `SubnetDetail`, `BlockDetailView`, and `SpaceTableView`.

### ✅ 14.6 Collapsible Left Sidebar

**Implemented.** A `«` / `»` chevron button at the sidebar footer collapses the sidebar to 56px icon-only mode. Nav items show tooltips on hover when collapsed. State is persisted to `localStorage` and restored on page load.

### 14.7 Settings Page Link

A **Settings** entry should be added to the left sidebar nav, pointing to `/settings`. Phase 1 settings include:
- Platform display name and logo
- Default IP allocation strategy (sequential / random)
- Session timeout
- Utilization warning / critical thresholds
- Auto-logout idle timeout

This maps to the `PlatformSettings` singleton model defined in `SYSTEM_ADMIN.md §6`.

### ✅ 14.8 Orphaned (Soft-Deleted) IP Addresses

**Implemented** (using status field rather than `deleted_at`). When an IP address is deleted via the UI, `DELETE /ipam/addresses/{id}` sets `status = "orphan"` rather than issuing a SQL DELETE. Orphaned addresses:
- Appear in the IP list at reduced opacity with an orange "orphan" status badge
- Show a **Restore** (RefreshCw) button that sets status back to `allocated`
- Show a **Purge** (Trash) button that permanently deletes after a confirmation modal
- `DELETE /ipam/addresses/{id}?permanent=true` hard-deletes immediately

On an address an integration mirrors, Mark as Orphan counts as an operator edit (#6870): a sync leaves the row an orphan, and keeps it when its source goes. Restore is an edit too, so a restored row keeps what you see (status `allocated`) and no longer follows the source's name and status. To hand it back to the integration, delete it permanently; the next sync mirrors the address afresh.

The address's host record and PTR are deleted when it becomes an orphan, and re-created on Restore. This holds whether it becomes one by Delete, by an edit of its status over the API, or by an address import (§15.13). Its DNS aliases are **withdrawn, not deleted** (#2604): they leave the served zone, sit in Trash under one deletion batch per address, and come back on Restore, a CNAME re-pointed at the address's current name. A record that took an alias's name while the address was an orphan makes the Restore a 409 naming it. The trash retention purge leaves these aliases alone while the address is still an orphan; purging or permanently deleting the address deletes them for good. An address restored with no hostname leaves its aliases withdrawn. Clearing an address's hostname withdraws its aliases the same way (see "CNAME aliases follow the address's name").

Note: the current implementation uses `status = "orphan"` instead of a `deleted_at` column. The spec's "Show deleted toggle" and "recycle bin" concept can be revisited in a future density pass.

### ✅ 14.9 IP Space Table View (Click-Through)

**Implemented.** See §14.3 above. The space view now shows a hierarchical tree-table with both blocks and subnets, not just subnets.

---

## 15. Post-Alpha Additions (Unreleased)

Features that landed after the `2026.04.16-2` cut but before the next tag.

### ✅ 15.1 Block / Subnet Overlap Validation

`_assert_no_block_overlap()` in `backend/app/api/v1/ipam/router.py` rejects
two failure modes at create time and on the reparent path of
`update_block`:
- **Same-level duplicates** — creating `10.0.0.0/8` twice under the same
  parent (or at the space root) fails with `409 Conflict`.
- **Overlapping CIDRs** — creating `10.0.0.0/16` when a sibling
  `10.0.0.0/8` already exists at the same level fails with the same status.

Implementation is a single PostgreSQL query using the `cidr &&` operator:

```sql
SELECT network FROM ip_block
WHERE space_id = :space_id
  AND network && CAST(:network AS cidr)
  AND (parent_block_id IS NOT DISTINCT FROM :parent_block_id)
  AND (:exclude_id IS NULL OR id <> :exclude_id)
```

Subnet overlap within a parent block is already enforced by existing
`Subnet` validation.

### ✅ 15.2 Scheduled IPAM ↔ DNS Auto-Sync

Celery beat task `app.tasks.ipam_dns_sync.auto_sync_ipam_dns` runs every
60 s unconditionally; the task itself gates on three `PlatformSettings`
columns:
- `dns_auto_sync_enabled` — master on/off (default off).
- `dns_auto_sync_interval_minutes` — how often the task actually syncs
  (default 30 min). The task last-run timestamp is persisted so the
  cadence can be changed from the Settings UI without restarting beat.
- `dns_auto_sync_delete_stale` — opt-in deletion of auto-generated DNS
  records that no longer match an IPAM row.

The task iterates every subnet with `dns_zone_id` set and delegates the
per-subnet reconciliation to
`app.services.dns.sync_check.compute_subnet_dns_drift` +
`app.api.v1.ipam.router._apply_dns_sync` — the same code paths that power
the manual "Sync now" button, so results are identical.

Admin UI: new **DNS Auto-Sync** section in `/admin/settings` with
enable-toggle, interval input, and delete-stale checkbox.

### ✅ 15.3 Shared Zone Picker + Bulk-Edit DNS Zone

`ZoneOptions` is a shared React component that renders a DNS-zone
`<select>` dropdown with the subnet's primary zone first and an
`<optgroup label="Additional zones">` separator for the rest. Used in:

- **Allocate IP** modal (CreateAddressModal).
- **Edit IP** modal (EditAddressModal).
- **Bulk-edit IPs** modal (when the "DNS zone" opt-in toggle is enabled).

The picker is restricted to the subnet's explicit primary + additional
zones when any are pinned. If the subnet only has a DNS group assigned
(no per-zone pinning), the picker falls back to every forward zone in the
group (reverse zones are filtered out).

`IPAddressBulkChanges.dns_zone_id` on
`POST /api/v1/ipam/addresses/bulk-edit` routes each selected IP through
`_sync_dns_record` for move / create / delete, so bulk re-homing an IP
range to a different zone updates DNS in the same request.

### ✅ 15.3a Where tags are set (#4107)

Tags are free-form `key: value` pairs on spaces, blocks, subnets and
addresses. You can set them in:

- the **Tags** field of every single create / edit dialog: New / Edit IP
  Space, New / Edit Block, New / Edit Subnet, Allocate IP and Edit IP. Rows of
  key + value, add / remove; keys and values already in use are suggested
  (only from rows you may read). Edit Subnet / Edit Block show tags inherited
  from the block and space chain as placeholders;
- **bulk edit** (merge, or "Replace all tags");
- a subnet / block **template**'s tags (copied into the Tags field when the
  template is picked);
- **import** (CSV / JSON / XLSX) and the REST API / MCP.

**Platform-wide.** The same `tags JSONB` column exists across IPAM (spaces,
blocks, subnets, addresses), network modeling (ASNs, VRFs, circuits,
services, overlays, customers, sites, providers), DNS (zones, records) and
DHCP (scopes, static assignments; pools carry no tags). Every list view shows tag chips,
and the pills on the IP detail modal navigate to a filtered IPAM view. Most
REST list endpoints accept a `?tag=` filter (see
[API.md](../API.md#63-filtering-by-tag)); the customers, sites and providers
lists do not, and ignore it. `GET /api/v1/tags/keys` and
`/tags/values` feed the tag-picker typeahead from the tables the filter covers,
so they never offer a customer's, site's or provider's tags.

The update endpoints replace the whole `tags` object, so a dialog sends `tags`
only when you changed it; an edit that leaves the field alone keeps the stored
tags. Removing a row removes the key.

### ✅ 15.4 Bulk-Edit per-field opt-in

Every field on the bulk-edit-IPs modal has a sibling checkbox. Unchecked
fields are left untouched for every selected row; checked fields are
applied. Tags support both a **merge** mode (union with existing) and a
**replace-all** mode selected via a radio underneath the tags input. This
replaces the earlier behaviour where any modified field applied to every
selected row regardless of intent.

### ✅ 15.5 Inherited-Field Placeholders

`EditSubnetModal` and `EditBlockModal` show every custom-field input with
an HTML `placeholder` sourced from the first ancestor that defines the
field. A small "inherited from block `<name>`" or "inherited from space
`<name>`" badge appears next to the input. Typing a value overrides the
inheritance; clearing the input restores it.

Backed by:
- `GET /api/v1/ipam/subnets/{id}/effective-fields` (existing).
- `GET /api/v1/ipam/blocks/{id}/effective-fields` (new — parity endpoint
  added in Wave D).

### ✅ 15.6 IPv6 Support

Storage, allocation, and the UI paths support IPv6 today. Specifically:

- `Subnet.total_ips` widened to `BigInteger` (migration `e3c7b91f2a45`)
  so a `/64` (`2⁶⁴` addresses) fits; `_total_ips()` clamps at `2⁶³ − 1`
  for anything larger.
- `DHCPScope.address_family` column (migration `d7a2b6e9f134`). The Kea
  driver renders either a `Dhcp4` or `Dhcp6` config block from the same
  scope rows, with v6 option-name translation via `_KEA_OPTION_NAMES_V6`
  (v4-only options are dropped from v6 scopes with a warning).
- Subnet create skips the v6 broadcast row; `_sync_dns_record` emits AAAA
  forward records + PTR in `ip6.arpa` reverse zones.
- `GET /api/v1/ipam/blocks/{id}/available-subnets` accepts `/8`–`/128`
  with an address-family guard; the frontend's "Find by size" splits the
  prefix pool into v4 (`/8–/32`) and v6 (`/32, /40, /44, /48, /52, /56,
  /60, /64, /72, /80, /96, /112, /120, /124, /127, /128`) and filters to
  prefixes strictly longer than the selected block's prefix.
- Create-block and create-subnet placeholder text includes an IPv6
  example (`e.g. 10.0.0.0/8 or 2001:db8::/32`).
- Next-available allocation works on v6 subnets: `POST /api/v1/ipam/subnets/{id}/next`
  honours `random` / `eui64` strategies, defaulting to
  `Subnet.ipv6_allocation_policy`. An explicit `sequential` gives way to the
  subnet's policy when that policy is `random` (a new subnet's default) or
  `eui64`, because `sequential` is also the request's default and the code
  cannot tell an ask from none; only a subnet whose policy is `sequential`
  walks in order. EUI-64 derives per RFC 4291 §2.5.1
  (`_eui64_from_mac`); random uses a CSPRNG suffix with collision retry
  and skips the all-zero subnet-router anycast address. `_pick_next_available_ip`
  drives both the commit path and `GET /api/v1/ipam/subnets/{id}/next-ip-preview`
  (which accepts `?mac_address=` to preview the EUI-64 candidate). Unit
  coverage lives in `backend/tests/test_ipv6_allocation.py`, pinning the
  RFC 4291 Appendix A worked example.

### CNAME aliases follow the address's name (#6028)

A CNAME alias names its address, so it is rewritten when that name changes: on
a rename (Edit IP, a DHCP reservation's hostname, an import) and on a move to
another DNS zone. The alias stays in its own zone and points at the address's
name there, or in the address's primary zone when it has none there. The
record update is queued with the host record's. An A / AAAA alias holds the
address itself and is not touched.

**An alias you pointed somewhere else stays there.** Once its value has been
edited through the DNS record API, IPAM no longer rewrites it, unless it still
names the host the address is being renamed from.

**Clearing the hostname** leaves a CNAME nothing to name, and the old name is
free for another machine to take. The aliases go to the Trash, audited, and
naming the address again in Edit IP publishes them under the new name. Where
the name is cleared by something else (a reservation, an import), the CNAME
aliases go to the Trash and the A / AAAA aliases stay. While the address has no
name, the Trash refuses to restore a CNAME alias by hand (409): it would carry
the name given up. Naming the address in Edit IP is the way back, and answers
409 itself when another record has taken an alias's name meanwhile.

### DNS Zone "None" (#6880, #6528, #6879)

Choosing **None** as an address's DNS zone, in Edit IP or Bulk edit, takes its
A / AAAA and PTR out of DNS, and the address keeps no DNS name: the list, search,
exports and the Ansible inventory show the bare hostname, as for an address
allocated with None. Its aliases are **withdrawn, as Mark as Orphan withdraws
them**: audited, held under a batch of their own, not listed in Trash, and left
alone by the retention purge. They are published again by themselves when the
address is published again (a zone chosen in Edit IP or Bulk edit, or a sync
that publishes its name, such as Sync DNS or auto-sync in a subnet that has a
zone). Purging or permanently deleting the address deletes them for good, and
deleting its DHCP reservation sends them to Trash as it does its other aliases.
Restoring an orphan that stood at None leaves them waiting.

An alias added while the address is out of DNS waits with them: the API answers
201 with `waiting: true`, and it is not served until then. Edit IP lists the
waiting aliases, marked as such, and can delete them; the API lists them with
`GET /ipam/addresses/{id}/aliases?include_waiting=true` (without it, the list is
what is served).

If another record has taken an alias's name meanwhile, choosing the zone in Edit
IP is a 409 naming it. A bulk edit or a sync publishes the address and the other
aliases and leaves that one waiting; it then shows in Trash, where it can be
deleted, or restored once the name is free. An alias whose zone is neither one
the address is published to nor one of the subnet's comes back only if whoever
publishes the address may write that zone.

`dns_zone_id: ""` on an address create or Next available cannot be combined with
`extra_zone_ids` or `aliases` (422), and an update cannot add an extra zone
beside it.

**An address cannot be named after a CNAME** (#1441, #6090), its own alias or
anyone else's: a name that holds a CNAME holds nothing else. Creating an
address, Next available, Edit IP, and creating, renaming or moving a DHCP
reservation (REST and the Copilot) answer 409 before anything is written,
naming the record that holds the name (only the rule, to a user who cannot read
the zone). Bulk allocate counts such a name as a name collision.

What cannot be asked (a bulk zone change, an import, a DHCP pull or cutover, a
lease, a restore from Trash) keeps the address's records, PTR and aliases on
the **old name** until the new one can be published, and reports it where it
has a result to report it in. Delete the CNAME and the next Sync DNS or
auto-sync, or a save that changes the hostname, the zone or the additional
zones, publishes the new name and removes the old records; a save of another
field does not. An address with nothing published yet publishes nothing,
neither A / AAAA nor PTR.
A lease whose client asks for a CNAME's name keeps the name the address is
already published under.

An additional zone that has no record of the address has nothing to keep, so it
takes the **new** name at once, and Sync DNS offers it when it is missing, unless
a CNAME holds the name in that zone too
([#6230](https://github.com/spatiumnorth/spatiumddi/issues/6230)).

The old name stays taken while DNS still has it: creating, Next available,
renaming or bulk allocating another address at it answers the same name
collision as before (`force` still goes past it).

The address's own CNAME alias is treated the same way. Delete the alias and the
next sync publishes the new name. A CNAME alias you pointed somewhere else is
treated like anyone else's CNAME.

A CNAME in an **additional zone** holds that zone only: the record there stays
on the old name, with the aliases that follow it, while the other zones move.
While an address is held, an alias added to it points at the name still
published, and removing an additional zone from it still removes the record
there. A bulk edit that leaves addresses held stays open until you close it.

**Deleting a DHCP reservation** sends all of the address's aliases, A / AAAA
ones too, to the Trash, and frees the address without its name. They do not come
back by themselves; see [DHCP.md](DHCP.md) for when the Trash restores them
(#6135). An `available` address that still carries a client's MAC or DUID is not
published by Sync DNS or auto-sync, however it got that way (a released
reservation, an expired `reserved` hold, a MAC that discovery filled in on a free
address you had named). Sync DNS lists it under **Free addresses not published**
instead of **Missing** (#6134). No Sync DNS commit creates a record for it,
whatever the request names: an API client that lists it in `create_for_ip_ids`
gets the reason in `errors`, and the rest of the request is applied (#6306).

**Sync DNS** lists a CNAME alias still on a former name as Mismatched, which
covers aliases left behind before this behaviour. Ticking it (or auto-sync)
points it at the current name. It lists an address whose name a CNAME holds
under **Name held by a CNAME**, with the reason, and offers nothing to create,
change or remove for it at that name. The address list reads it as out of sync,
with the reason on hover, and the subnet's out-of-sync line and **Sync All**
count it. `GET /ipam/subnets/{id}/dns-sync/summary` reports these in `blocked`,
and includes them in `total` and `has_drift`.

### ✅ 15.7 IP Alias Refresh + Delete Confirmation

Two smaller UX fixes on the subnet **Aliases** tab:

- Adding or deleting an alias from the IP Edit modal now invalidates
  `["subnet-aliases", subnet_id]` in addition to the per-IP cache, so
  switching tabs no longer shows a stale alias list.
- The trash icon in the subnet Aliases tab now pops a
  `ConfirmDeleteModal` ("Delete alias `<fqdn>`? The DNS record will be
  removed.") — matching the single-step confirmation used elsewhere in
  IPAM rather than firing an unconfirmed delete.

### ✅ 15.8 Modal Focus-Ring Fix

IPAM form inputs now use `focus:ring-inset` so the 2px focus ring renders
inside the rounded border. Prevents the left / right edges of the ring
from being clipped by the modal wrapper's `overflow-y-auto`, which
browsers treat as `overflow-x: auto` in practice.

### ✅ 15.9 Mobile-Responsive Layout

- Sidebar converts to a drawer with a backdrop at `<md` breakpoints; a
  hamburger toggle appears in the `Header` component.
- All data tables in IPAM / DNS / DHCP / VLANs / admin are wrapped in
  `overflow-x-auto` with a `min-w` so wide columns scroll horizontally
  instead of overflowing the viewport.
- All modals use `max-w-[95vw]` on `<sm` so they always fit the screen.

### ✅ 15.10 Subnet / Block Resize (grow-only)

**Why this and not arbitrary CIDR edit.** A network engineer's source of
truth is the CIDR stored in SpatiumDDI. A bad edit silently orphans IP
records, breaks DHCP scopes, and invalidates reverse-zone coverage.
Resize is a **restricted, validated, audited** operation with two
explicit guarantees:

1. The new CIDR is strictly **larger** than the old (smaller prefix
   length). Shrinking is rejected with a 422 that names the way to a smaller
   size (see "A smaller subnet or block" below).
2. The old CIDR is a **sub-network** of the new CIDR (``old.subnet_of(new)``
   in Python ``ipaddress`` semantics). A "resize" that would move the
   network address to an entirely different range is really a recreate
   and is rejected.

**Endpoints** (under the standard IPAM router-level permission gate —
POST requires ``write`` on subnet / ip_block):

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/ipam/subnets/{id}/resize/preview` | Blast-radius dry-run |
| POST | `/api/v1/ipam/subnets/{id}/resize` | Commit under advisory lock |
| POST | `/api/v1/ipam/blocks/{id}/resize/preview` | Same for blocks |
| POST | `/api/v1/ipam/blocks/{id}/resize` | Same for blocks |

**A smaller subnet or block.** A subnet becomes smaller through **Split**
(Tools → Split…, §15.15): split it into parts of the size you want and delete
the parts you do not need. What is in the parts you keep stays, with its DNS
records and DHCP reservations; Split's preview names what is in the way (a host
on a part's network or broadcast address, a DHCP pool or reservations that cross
two parts). Split makes nothing smaller than a /30 (IPv6: /126) and only divides
the subnet's own range. Deleting the subnet and creating it again is not the same:
its addresses, their DNS records and its DHCP reservations go with it, and it
cannot be restored while the new subnet holds the range. A block has no Split,
and deleting it takes every child block and subnet in it, with their addresses,
DNS records and DHCP reservations.

**Validation rules** (every rule re-run at commit time — TOCTOU guard):

- Grow-only, same address family (v4 ↔ v6 is a recreate, not a resize).
- Old CIDR ⊂ new CIDR.
- New CIDR must fit inside the **parent block** (for subnets) or **parent
  block** (for child blocks). If the parent is too small we return 422
  with "resize the parent block first" — we do **not** chain-resize the
  parent. A silent recursive resize is how a network tree gets a hole
  punched through it.
- No overlap with siblings or cousins anywhere in the same ``IPSpace``.
  A block that already stands around the block being resized, or around
  the block the subnet is in, is not in the way, whether it is its parent
  or not (#7324).
- Subnet resize and merge: the new range may not overlap another active DHCP
  scope in a server group the subnet's active scope is in, in any IP space
  (see DHCP.md section 16). Deactivate or delete one of the two scopes first.
- Block resize: every descendant block + subnet must still fit inside
  the new CIDR. Mathematically redundant given rule 2 but re-checked.
- ``space_id`` is invariant — resize never moves a resource across spaces.

**Preview response** (``SubnetResizePreviewResponse``) surfaces the
"blast radius" so the operator knows what they're about to touch:

- Old vs. new network / broadcast IPs + total IP count delta.
- Current gateway + suggested new first-usable (caller decides whether
  to move it).
- Placeholders split into two buckets:
  - ``placeholders_default_named`` — the ``network`` / ``broadcast`` rows
    with no user-set hostname. These are the rows the commit can safely
    recycle to the new boundaries.
  - ``placeholders_renamed`` — rows at old boundaries where the user has
    set a hostname (e.g. ``anycast-vip``). **Always preserved**; the
    commit never touches them regardless of
    ``replace_default_placeholders``.
- Affected counts: IPs in subnet, DHCP scopes / pools / static
  assignments, auto-generated DNS records, active leases.
- Reverse zones: the old CIDR's set and the zones the new CIDR adds —
  one per ``/24`` it spans, so growing a ``/24`` to a ``/22`` lists
  three (#1840; ``ensure_reverse_zones_for_subnet`` is called
  idempotently on commit).
- ``conflicts`` — non-empty means the commit will 4xx; the UI disables
  the confirm button.
- ``warnings`` — non-blocking items (DHCP pools won't auto-expand, the
  netmask change, and for any network-address shift a dedicated "update
  your ACLs / router docs" reminder).

**DHCP leases.** A subnet's DHCP scopes keep their Kea subnet id when its
CIDR changes, so Kea keeps the leases it gave out: clients keep their address
and take the new netmask at their next renewal. This needs DHCP agents on the
same release as the control plane (see "Subnet ids and leases" in
``docs/drivers/DHCP_DRIVERS.md``). The same holds for merge (the surviving
scope) and split (the child that takes the scope).

**Commit request** (``SubnetResizeCommitRequest``):

| Field | Default | Effect |
|---|---|---|
| ``new_cidr`` | *required* | The target CIDR. |
| ``move_gateway_to_first_usable`` | ``false`` | If true, set gateway to the new first-usable IP (``new_net.network_address + 1`` for v4 ≤/30, v6 ≤/126). Otherwise leave gateway untouched — the old gateway IP is guaranteed to be inside the new CIDR because old ⊂ new. |
| ``replace_default_placeholders`` | ``true`` | Delete the unchanged "network"/"broadcast" rows at the old boundaries and re-create them at the new boundaries. Renamed rows are preserved regardless. |

**Concurrency.** Commit wraps the full mutation in
``pg_try_advisory_xact_lock(ns, crc32(id))``; a concurrent resize on the
same resource returns **423 Locked**. The preview does *not* take the
lock — it is read-only and would only serialise legitimate parallel
read load.

**Audit.** One ``AuditLog(action="resize")`` row per commit, with
``old_value`` ``{network, gateway, total_ips}`` and ``new_value``
``{network, gateway, total_ips, reason: "user_resize",
placeholders_deleted, placeholders_created, dhcp_servers_notified}``,
and ``resource_display`` ``"{old_cidr} → {new_cidr}"``.

**DHCP / DNS side-effects.**

- For every agent-based DHCP server with a scope on the resized subnet,
  the control plane rebuilds the ``ConfigBundle``, bumps
  ``config_etag``, and enqueues a pending ``apply_config`` op (mirroring
  the subnet-delete path). Agentless drivers (Windows DHCP)
  are skipped — they have no write surface.
- ``ensure_reverse_zones_for_subnet`` runs after the CIDR mutation so the
  reverse zones for the new range are created. Idempotent for the zones
  that already exist.
- Forward A/AAAA and PTR records for IPs inside the old CIDR are *not*
  touched — their values and names are unchanged by a grow.

**UI.** A new **Resize…** button sits next to **Edit** on both the
subnet header (``IPAMPage.tsx`` subnet detail) and the block header.
The modal (``frontend/src/pages/ipam/ResizeModals.tsx``) runs a
preview → confirm flow with:
- Live preview of old → new network / broadcast / gateway / IP count.
- Collapsible lists of affected DHCP scopes / DNS records / leases.
- A big yellow banner reminding the operator that clients, routers,
  and documentation outside SpatiumDDI need to be updated by hand.
- A **type-to-confirm** gate: the confirm button only enables after the
  user has typed the new CIDR exactly into a text input. Conflicts
  surfaced by the preview hide the confirm button entirely; there is
  no force-commit.

**Out of scope** (deliberate non-goals):

- Shrinking — explicit 422 rejection with guidance (below).
- Cross-space moves — rejected; space is invariant.
- Chain-resizing parent blocks — rejected; the operator must resize the
  parent first.
- Auto-expanding DHCP pools into the new address space — pools stay
  where they are; the preview flags this as a warning.
- DNS record value mutations — a grow doesn't change any record's
  ``name``/``value``; only new reverse-zone coverage is backfilled.

### ✅ 15.11 IP Assignment Collision Warnings

Two non-fatal guardrails on IP create / update. Both fire at the API
layer (so Terraform, Ansible, and ad-hoc scripts get the same
treatment as the UI); both are confirmable — they're warnings, not
hard rejections. The user's options either way are "fix the input" or
"do it anyway".

| Collision | Trigger |
|---|---|
| **FQDN** | Same ``(lower(hostname), forward_zone_id)`` on another IP anywhere in SpatiumDDI, or a record IPAM still has published for one under that name. Common accident: two people naming a host ``web``. Occasionally deliberate: round-robin A records. |
| **MAC** | Same normalised MAC anywhere in IPAM. Usually means the MAC was cloned / moved and the old row should be decommissioned before re-use. |

**Server side.** ``_normalize_mac`` canonicalises colons / dashes /
dots / bare-hex input to 12 lowercase hex chars before comparison so
``AA:BB:CC:DD:EE:FF`` and ``aabb.ccdd.eeff`` collide as expected.
``_check_ip_collisions`` joins through ``DNSZone`` + ``Subnet`` to
return a list of warning dicts with the existing IP, subnet, and
(for FQDN collisions) the published FQDN.

A ``force: bool = False`` field is added to ``IPAddressCreate`` /
``IPAddressUpdate`` / ``NextIPRequest``. When ``force=false`` and a
collision exists the endpoint returns **409** with
``detail = {warnings: [...], requires_confirmation: true}``. Clients
re-submit with ``force=true`` to proceed.

On update, the check only runs for fields the client explicitly set
(``model_dump(exclude_unset=True)``), so editing an unrelated field
on an IP that happens to share an FQDN with another row won't surface
a warning. ``exclude_ip_id=ip.id`` keeps the row from colliding with
its own current state.

**UI.** Shared ``CollisionWarning`` type + amber
``CollisionWarningBanner`` in ``IPAMPage.tsx``. Both the allocate and
edit modals parse the 409 body, render one line per collision (FQDN +
existing IP + subnet, or MAC + existing IP + hostname + subnet), and
flip the submit button to "Allocate anyway" / "Save anyway". Editing
any collision-relevant field clears the pending warning so the next
submit re-checks fresh.

**The other paths that name an address** ([#6229](https://github.com/spatiumnorth/spatiumddi/issues/6229)).
A second address under one name is allowed on every one of them; what differs
is whether the path can ask first.

| Path | What happens with a taken name |
|---|---|
| Address create / edit, Next available | 409, `force` (above) |
| DHCP reservation create, and an edit that changes its name or address | 409 with the same body, `force` to reserve it anyway. An edit that leaves both alone is not asked |
| Copilot `propose_create_dhcp_static` | refused unless `force: true` |
| Request portal (a DHCP reservation) | refused at submit; `force` is not available on a request |
| IPAM address import | `name_warnings` in the preview and in the result; the import writes |
| Bulk edit, DNS zone | `POST /ipam/addresses/bulk-edit/preview` lists them and writes nothing; the edit returns `name_warnings` |
| Sync DNS | the preview marks a missing A / AAAA record `name_taken` |
| Restore a subnet or DHCP scope from Trash | listed in the restore's `warnings` |

The paths in the table other than the address form compare within one address
family: a dual-stack host's IPv4 and IPv6 address share a name on purpose.
A reservation for an address that already has the name is not a collision. On
those paths, a user who may not read the other address, or whose API token is
bound to other subnets, is told the name is taken, not where or by how many.

**What's intentionally not a collision.**

- Same FQDN in different zones (e.g. ``web.corp.example.com`` vs.
  ``web.staging.example.com``) — those are distinct records.
- PTR collisions — every IP gets at most one PTR, handled separately
  by the Sync DNS classifier.
- Empty MAC / empty hostname — nothing to collide with.

**A record an operator already wrote is adopted, not duplicated.** When an
address's A / AAAA or PTR would be identical (same zone, name, type and
value) to a record a person wrote by hand, IPAM links the address to that
row and creates no `auto_generated` copy ([#1867](https://github.com/spatiumnorth/spatiumddi/issues/1867)).
This is the same rule the record API applies with its 409 on a duplicate
(#1230), and it holds on every path that publishes records: allocation,
bulk-edit DNS zone, DDNS from a lease and Sync DNS. The adopted row stays the
operator's (`auto_generated` false, no `ip_address_id`), so deleting the
address or expiring the lease leaves it served. A record with the same name
but another value is a different record and still gets its own, and a
generated record belonging to another address is never adopted. Renaming
an address onto a name and value the operator wrote retracts IPAM's own row
and adopts theirs; renaming an adopted address away writes a new record for
IPAM and leaves the operator's alone. Sync DNS counts an adopted record as
present, not missing.

### ✅ 15.12 DHCP Pool Awareness in IP Listing & Allocation

The subnet IP listing now shows **where DHCP pools begin and end**,
and the allocation paths refuse to hand out IPs that live inside a
**dynamic** pool — those are owned by the DHCP server, not IPAM.

**IP listing.** The subnet table renders ▼ "Start of ``<type>`` pool"
and ▲ "End of ``<type>`` pool" rows interleaved with the IP rows,
computed client-side from the pool ranges. Colour by pool type:

| Pool type | Accent | Meaning |
|---|---|---|
| ``dynamic`` | cyan | DHCP server hands these out first-come-first-served |
| ``reserved`` | violet | Reserved for future static allocation |
| ``excluded`` | zinc | Carved out of the dynamic range — operator may manually allocate |

Pool markers render even when no IPs have been assigned inside the
range, so the operator sees pool extents as first-class structure.

**Backend gates.** Three helpers in ``backend/app/api/v1/ipam/router.py``:

- ``_load_dynamic_pool_ranges(db, subnet_id)`` joins
  ``DHCPPool → DHCPScope → Subnet`` and returns packed int ranges
  for every ``pool_type == "dynamic"`` pool on the subnet.
- ``_ip_int_in_dynamic_pool(ip_int, ranges)`` — cheap contains check
  used by both the write path and the preview endpoint.
- ``_pick_next_available_ip(db, subnet, strategy)`` — hoisted out of
  ``allocate_next_ip`` so the commit path and the new preview
  endpoint share the same "skip dynamic ranges" semantics.

**Allocation rules.**

| Path | Behaviour |
|---|---|
| ``POST /subnets/{id}/addresses`` (manual) | Allowed inside a dynamic pool, but returns a **force-overridable collision warning** (`409` with `{warnings, requires_confirmation}`, `kind: "dynamic_pool"`) so the operator confirms and knows to also pin a matching static reservation (#631). Excluded / reserved pools raise no warning. |
| ``POST /subnets/{id}/next`` | ``_pick_next_available_ip`` skips dynamic ranges during its linear search. |
| ``GET  /subnets/{id}/next-ip-preview?strategy=sequential\|random`` | Read-only peek. Returns ``{address, strategy}``; IPv6 subnets are previewed through the same picker as the commit, and `strategy` also accepts `eui64`. ``address: null`` means the subnet is exhausted, the caller holds no writable range in it, or a capped search found nothing (the sequential window of 65,536 hosts; 32 random draws). No lock, no write. |

**UI.** ``AddAddressModal`` in **next** mode fetches the preview on
open and shows ``Next available: 10.0.1.42 (skips dynamic DHCP
pools)`` as an emerald highlight, or a destructive "No free IPs in
this subnet" line with submit disabled when the subnet is exhausted.
In **manual** mode the typed address is checked client-side against
the dynamic ranges: an amber advisory says the address is inside a
dynamic pool and suggests a matching static reservation, and submit
stays enabled. The server's force-overridable `409` (the table above)
is the authoritative check — the modal shows its warning and turns the
button into **Allocate anyway**, which re-submits with `force: true`.

### ✅ 15.13 Subnet-Scoped IP Address Import

The space-scoped importer (§7) creates blocks + subnets from a
vendor export; it does not import *addresses*. The subnet-scoped
importer handles the far more common "dump IPs out of phpIPAM /
NetBox / Infoblox / a CSV and load them into SpatiumDDI" migration
case.

**Endpoints:**

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/ipam/import/addresses/preview` | Parse + dry-run validation |
| POST | `/api/v1/ipam/import/addresses/commit` | Apply with `fail` / `skip` / `overwrite` |

**Parser.** Auto-routes CSV / JSON / XLSX rows by header — ``address``
or ``ip`` columns make a row an **address**, ``network`` makes it a
**subnet** (rejected by the address importer; space-scoped importer
handles that case). Unrecognised columns drop into
``custom_fields`` so a raw vendor export works without rename passes.

**Validation per row.** Each IP must fall inside the targeted
subnet's CIDR. Rows outside are rejected at preview. The strategy
controls the collision behaviour when a row matches an existing IP
by ``(subnet_id, address)``:

| Strategy | On match |
|---|---|
| ``fail`` | Reject the whole batch (default). |
| ``skip`` | Leave the existing row untouched, count as skipped. |
| ``overwrite`` | Apply the import row's fields. |

**DNS sync.** Rows with a ``hostname`` route through
``_sync_dns_record(..., action="create")`` so A + PTR records publish
through the same RFC 2136 / WinRM path the UI uses. Reverse zones
are backfilled on commit. A row whose status is `orphan` (a deleted
address, §14.8), `network` or `broadcast` is written without records,
and the result says how many. A row the file changes to `orphan` loses
its records as Delete does, and one it changes back from `orphan` is
published again with its aliases, as Restore does. While an
address stays an orphan, renaming it publishes nothing, in a file or
over the API.

**Audit.** One ``AuditLog(action="import")`` row per commit with
counts of created / updated / skipped / failed.

**UI.** ``AddressImportModal`` + a combined **Import / Export**
dropdown on the subnet header (`SubnetImportExportButton`) replacing
the older single-purpose export button.

### ✅ 15.14 Per-IP role + reservation TTL + MAC observation history

Three IP enrichment columns landed in `2026.04.26-1` via migration
`f1c9a4d2b8e6_ip_role_reserved_mac_history`:

- **`ip_address.role`** (string, nullable) — `host` / `loopback` /
  `anycast` / `vip` / `vrrp` / `secondary` / `gateway`. Orthogonal
  to `status` — a row can be both `allocated` and a `vip`.
  `IP_ROLES_SHARED` (`anycast`, `vip`, `vrrp`) bypass MAC-collision
  warnings, since the same MAC legitimately appears on multiple IPs
  in load-balancer or HSRP/VRRP topologies. Surfaced in the IP
  table as a chip and in the create/edit modal as a picker.

- **`ip_address.reserved_until`** (timestamp, nullable) — soft TTL
  on `status="reserved"` rows. The new beat task
  `app.tasks.ipam_reservation_sweep.sweep_expired_reservations`
  runs every 5 min, finds rows whose TTL has passed, and flips them
  back to `available`. UI shows a relative-time chip ("expires in
  2 days") on the row + a datetime picker in the edit modal.

- **`ip_mac_history`** table — append-only record of every distinct
  MAC seen on or written to an IP (`source` says which), keyed
  `(ip_address_id, mac_address)` with `first_seen` + `last_seen`
  timestamps. Written on every IP create/update where a MAC is
  present; surfaced via `GET /ipam/addresses/{id}/mac-history`
  (newest-first, OUI vendor lookup attached). The IP detail toolbar
  gains a "MAC History" button that opens a modal listing the
  rows.

- **Address timeline (#4733)** — `GET /ipam/addresses/{id}/timeline`
  merges, newest first, the address's own audit rows (`ipam`), the
  audit rows of the DNS records published for it, including trashed
  ones (`dns`), its DHCP leases active and historic (`dhcp`), and its
  discovery sightings: `ip_mac_history` first / last seen plus the
  address's `last_seen_at` (`discovery`). It reads existing tables and
  stores nothing. Each source is returned only to a caller who may read
  it elsewhere (`dhcp` needs `read:dhcp_server`, `dns` needs
  `read:dns_record` or a read on the record's zone, the before / after
  values of an `ipam` change need `read:audit_log`); the response's
  `sources_available` says which. Filters: `source` (repeatable),
  `since`, `until`; paged with the keyset `cursor` / `next_cursor`
  (`limit` 1-200). `/timeline/export?format=csv|json` downloads up to
  1000 events. The Edit IP Address dialog has a "Timeline" button, and
  the Copilot tool `find_ip_timeline` is the same read. Not included:
  audit rows of other resources that merely mention the address.
  - **Derived DNS events.** Publishing from IPAM writes no `dns_record`
    audit row (the audit row is the address's), so for each linked record
    the timeline adds, from the record itself, `record_published` at its
    creation and, where no audit row reports it, `record_changed` at its
    last write or `record_trashed`. A record keeps only its current name
    and value: a publication changed since reads "published (now ...)",
    earlier changes are not listed, and a record that was purged, or
    removed and published again as a new one, is gone with its events.
  - **Lease ends.** A lease reported released, expired or declined shows
    a `lease_ended` event at the earlier of its end time and the last
    report, until lease history holds it. A new grant to the same client
    on the same server reuses the row, so that earlier end is not kept.
    An expiry the agent reports leaves no history, and both its events go
    when the expiry sweep removes the row.

### ✅ 15.15 Subnet operations — find-free / split / merge

Three endpoints. Find free is a read that mutates nothing; split and
merge are preview-then-commit, with typed-CIDR confirmation gates and pg
advisory locks held through commit:

- `POST /ipam/spaces/{id}/find-free` — walks the IPBlock tree for
  unallocated CIDRs of the requested prefix length. Optional
  `parent_block_id` scope (Find Free… on the block detail
  pre-restricts to that block) and a `min_free_addresses` filter.
  Each candidate carries `free_addresses` (its usable host count, as
  the subnet would hold) and the filter compares against it.
  "Create subnet here" files the subnet under the block the row names
  (which may be a child of the searched block).
  Opened from a block, the dialog's title, hint and empty state say it
  searches that block, not the space.
  Service layer in `app.services.ipam.free_space`.

- `POST /ipam/subnets/{id}/split/preview` + `/commit` — break a
  subnet into 2^k aligned children at a longer prefix, at most 1,024
  of them in one split (a /16 into /26, an IPv6 /48 into /58); more is
  refused, in the preview and the commit, before any is made. Preview
  reports the prospective children + any IP-address conflicts
  (rows that wouldn't fit cleanly into one child or the other);
  commit refuses if the typed CIDR doesn't match. A host sitting on
  a child's network or broadcast address (e.g. .127 / .128 of a /24
  split into /25s) is a `host_on_child_boundary` conflict naming the
  address, and the commit refuses it; the preview also warns that
  every client needs the new netmask. Children inherit
  the parent's compliance and discovery settings (PCI / HIPAA scope,
  internet-facing, role, do-not-probe, kind, customer, site, discovery
  and split-horizon); integration ownership and import provenance are
  not carried, and the preview warns when the parent has any. Service
  in `app.services.ipam.subnet_split`.

- `POST /ipam/subnets/{id}/merge/preview` + `/commit` — collapse
  contiguous siblings back into one supernet via
  `ipaddress.collapse_addresses`. Preview reports the prospective
  merged CIDR + any conflicts. Single-source gateways are
  preserved; for differing source gateways the merged subnet takes
  the one a new subnet of that size gets, or is left without one (the
  preview says which). PCI scope, HIPAA scope, internet-facing and do-not-probe
  are the safe union (true when any source has it, and the preview
  says so); sources that disagree on kind, customer or site are a
  conflict; any other disagreeing setting (role, discovery, tags, custom
  fields, VXLAN ID, domain, DNS servers, ...) is a
  preview warning naming each value and the target's value is kept. Service in
  `app.services.ipam.subnet_merge`.

  Merge takes **at most one DHCP scope** across the source subnets, in one
  server group or in several, and a scope cannot be moved or combined. So two
  subnets that both have DHCP cannot be merged without losing something: the
  extra scope's pools and settings. To keep its reserved addresses, with their
  host names and DNS names: (1) write down the scope's pools, settings and
  reservations, then in that subnet set the `static_dhcp` addresses
  to `allocated` with Bulk edit; (2) delete the scope, then delete it
  permanently in Administration → Trash; (3) merge; (4) set the addresses to
  `static_dhcp` again with Bulk edit, and add the pools again. A reservation's
  own description, options, client ID and tags are lost, and the devices have
  no reservation between steps 1 and 4. A scope deleted with its reservations
  still in it takes their addresses and DNS names with it. With a Windows DHCP
  server in the group, that server keeps the remaining scope's old range: after
  step 3, make the scope anew on the server at the merged size, as step 4 is
  refused until it is there. Windows takes one dynamic range per scope, so a
  second dynamic pool cannot be added again.

UI surfaces all three on the subnet-detail header, *and* via the
bulk-action toolbar on the block- and space-level subnet tables:
select 1 subnet to enable Split, select 2+ to enable Merge.
Free-space finder on the block detail header pre-scopes to the
block.

### ✅ 15.16 Soft-delete + Trash recovery

IPSpace, IPBlock, Subnet, DNSZone, DNSRecord, DHCPScope, and — since
#617 — a scope's DHCPPool and DHCPStaticAssignment children (which
ride the scope's `deletion_batch_id`, so one Restore brings the scope
back whole) inherit `SoftDeleteMixin` (`deleted_at`,
`deleted_by_user_id`, `deletion_batch_id`). A global `do_orm_execute`
listener injects
`deleted_at IS NULL` into every SELECT — opt out via
`execution_options(include_deleted=True)`. Cascade-stamping under
one `deletion_batch_id` lets a single Restore click bring back
every dependent row atomically (subnet → its DHCP scopes; zone →
its records).

- Subnet / block / space delete is soft by default — UI confirms
  "move to Trash. You can restore from Admin → Trash within 30
  days." Hard-delete is reachable via the Permanent button on the
  Trash row.
- A trashed subnet stops publishing: the auto-generated A / AAAA / PTR
  records IPAM wrote for its addresses (gateway PTR included) are
  retracted through the record-op queue and trashed under the same
  batch, so a Restore re-asserts them (#1906). Records in a reverse
  zone that goes to Trash with the subnet ride that zone; records in
  a zone that stays (a /24 reverse zone kept for a sibling /25, the
  forward zone) are what this covers. Hand-made records are untouched.
- While a subnet is in the Trash, the integrations leave its network
  alone (#6963), and a new network that would go into a block in the
  Trash waits too. A sync that made a new subnet or block there would
  stop the Restore; it says on the integration's page what it waits for
  (INTEGRATIONS.md, "Shared shape", rule 14).
- IP addresses are deliberately NOT soft-deletable — they
  cascade-delete with their parent subnet, and the parent subnet
  is the recoverable unit.
- Nightly `app.tasks.trash_purge.purge_expired_soft_deletes`
  hard-deletes rows past `PlatformSettings.soft_delete_purge_days`
  (default 30; set to 0 to keep forever).
- Admin UI at `/admin/trash` lists deleted rows newest-first,
  per-type filter + since-date filter + free-text search.
  Restore button opens a confirmation modal that surfaces conflict
  details when a live row would clash on the same uniqueness key.

Migration `c1f4a8b27d09_soft_delete`.

### ✅ 15.17 IPSpace VRF / route-domain annotation

Three new optional columns on `ip_space` (migration
`f1c8b2a945d3_subnet_ops_ipspace_vrf`):

- `vrf_name` — VARCHAR(64), nullable.
- `route_distinguisher` — VARCHAR(32), nullable. ASN:idx or
  IPv4:idx form; no validation since vendors disagree.
- `route_targets` — JSONB list of RT strings (`[]` is a legal
  value distinct from NULL).

Pure metadata — address allocation already supports overlapping
ranges via separate IPSpace rows; these columns give operators
somewhere to put the routing identity for reporting / export /
future BGP-EVPN integration. Surfaced as badges on the IPSpace
detail header when set, plus a "VRF / Routing" section in the
Edit Space modal (open by default since operators kept missing
it under a collapsed toggle).

### ✅ 15.18 NAT mapping cross-reference into IPAM

`nat_mapping` carries operator-curated 1:1 NAT, PAT, and hide-NAT
records. SpatiumDDI doesn't render or push these rules — purely
IPAM cross-reference. Migration `f5b9c1e8d472_nat_ip_fks` adds
optional FK columns `internal_ip_address_id` +
`external_ip_address_id` (`ON DELETE SET NULL`) auto-resolved on
create / update by looking up the typed string in `ip_address`.
Strings stay authoritative for addresses outside IPAM (a public
WAN IP, a peer's NAT endpoint).

- **Conflict detection** — create / update rejects 409 when an
  external IP+ports is already claimed by another `1to1` / `pat`
  rule on the same protocol (port-overlap aware, protocol-aware).
- **Per-IP listing** — `GET /ipam/nat-mappings/by-ip/{id}` returns
  every mapping touching an IPAM row (FK match + INET-string match
  on either side).
- **Per-subnet listing** — `GET /ipam/nat-mappings/by-subnet/{id}`
  uses Postgres `inet <<= cidr` containment to find every mapping
  whose internal or external IP falls inside a subnet's CIDR, plus
  every hide-NAT mapping pinned to the subnet as its source (#2617).

UI: clicking the NAT badge on an IP row opens a modal listing
every mapping for that IP; new "NAT" tab on the subnet detail
shows every mapping touching the subnet's CIDR.

**Feature module `ipam.nat` (#2100).** The whole surface (the
NAT Mappings page, the routes above, the Dashboard card and the
subnet / IP detail NAT tab, badges and dialog) can be turned off
under Features & Integrations. While it is off the routes answer 404,
but the rows are kept, and the PAN-OS / Fortinet / Meraki mirrors
keep writing them. The module ships off, but with no operator
override it resolves **on** whenever `nat_mapping` holds a row
(`ModuleSpec.default_on_if_rows_in`), so an install that already
uses NAT keeps it after upgrade without a seeded `feature_module`
row. An operator's choice always wins. Two consequences follow
from "on when there is data": on a fresh install a firewall
mirror's first NAT rule turns the surface on, and deleting the
last mapping on an install that never set the toggle turns it
off. The NAT Mappings page then says the feature is off and links
to Features & Integrations. Turning it on there pins it on.

### ✅ 15.19 VXLAN ID surface in the UI

`subnet.vxlan_id` (Integer, range 1–16 777 214, nullable) existed
in the schema and the frontend type but no UI ever read or wrote
it. Numeric input added to Create + Edit subnet modals next to the
VLAN picker; chip on the subnet detail header next to the existing
VLAN chip when set.

### ✅ 15.20 IPAM template classes (issue #26)

Reusable stamp templates for blocks + subnets. New `ipam_template`
table captures default tags / custom-fields / DNS / DHCP / DDNS
settings (plus an optional sub-subnet `child_layout`) and stamps
them onto blocks or subnets at apply time. ``applies_to`` locks
each template to one of the two carriers so apply-time semantics
stay unambiguous. ``force=False`` fills only empty/null target
columns; ``force=True`` overwrites unconditionally, except that
tags and custom fields are merged (the template's keys win, keys the
template does not hold stay, #4420), and is the path
``/reapply-all`` uses to refresh drift across every recorded
instance (at most 200 changed per call; instances come in a fixed
order and one that already matches the template does not count, so a
rerun reaches the rest and ``instances_remaining`` says how many,
#5106). ``IPBlockCreate.template_id`` /
``SubnetCreate.template_id`` add optional pre-fill on the create
paths; carrier rows now carry an ``applied_template_id`` SET-NULL
FK so a "reapply across instances" sweep can find every row touched.
A carrier gets that link only when the caller could make the forced
stamp themselves (and, for a block layout, the carve); otherwise the
apply or create still writes what it was allowed to and the apply
response says ``instance_recorded: false``.
Saving a template checks the editor's rights on what it names, changes
or removes: zones, server groups, DDNS settings and child layout (see
``docs/PERMISSIONS.md``).
Block templates with ``child_layout`` carve sub-subnets sequentially
on apply (and on create); idempotent — a child is skipped when the
block already holds a subnet at its CIDR, or the same template carved
one there that another block holds now. A child that overlaps any other
live subnet of the IP space, under whichever block, is refused (`422`)
as New Subnet would refuse it (#6623): nothing is created, and
Reapply to all skips that block with the reason. Admin → Platform → IPAM Templates page
with list + tabbed editor (General / Tags + CFs + DNS-DHCP / DDNS /
Child layout). New `manage_ipam_templates` permission seeded into
the IPAM Editor builtin role.

### ✅ 15.21 Block move across IP spaces (issue #27)

`POST /ipam/blocks/{id}/move/preview` + `/move/commit` accept a
target `space_id` + a typed-name confirmation. Pre-flight validates
target space exists, no CIDR overlap in the target tree, every
dependent row (DNS records, DHCP scopes, addresses with custom-field inheritance)
survives the move. `MoveBlockModal` walks the operator through
the consequences with a chevron-revealed list of affected resources
before the typed-name confirm unlocks Move.

### ✅ 15.22 Subnet classification tags (issue #75)

Four boolean columns on `subnet` for compliance flags:
`pci_scope`, `hipaa_scope`, `internet_facing`, `contains_pii`.
Tags inherit through the IP block tree (set on a parent block →
all descendant subnets get the tag) with an explicit override
toggle on the subnet. List filters across the IPAM page + the API.
Compliance card on Platform Insights shows rolled-up counts.

### ✅ 15.23 Split-horizon DNS publishing at the IPAM layer (issue #25)

An address is published in its forward zone and in each zone listed in
its `extra_zone_ids`. `Subnet.dns_split_horizon` (Edit Subnet; the
subnet's own value, a block's is not read) makes Allocate IP offer the
picker for them, with nothing ticked. `dns_additional_zone_ids` only
says which zones are offered: nothing is published to them on its own,
and there is no per-record override. A DHCP lease and a request from the
portal are published in the one forward zone. See `docs/features/DNS.md`
§16; DNS Views (#24) covers the recursive-resolver-side split.

## 16. Rules & constraints

Server-side validations that reject requests with a human-readable
error. Clients should surface the response `detail` — the IPAM UI
already wires this up for every delete / allocate / create flow.

### Delete guards

- **Space and block delete are soft by default.** The default
  `DELETE /api/v1/ipam/spaces/{id}` and `DELETE /api/v1/ipam/blocks/{id}`
  move the whole subtree to the Trash and never refuse for what the space or
  block holds. Only the permanent delete (`?permanent=true`, super-admin
  only) answers `409` while blocks or subnets remain, rows in the Trash
  included (*"Block 10.0.0.0/8 still contains 3 child block(s) and 5
  subnet(s)"*). Both kinds wait for a create or an import running in the same
  space, whose rows they cannot see yet (`423` after 20 s, retry).
  `backend/app/api/v1/ipam/router.py`;
  `backend/app/services/ai/operations_risky.py` (`delete_space`,
  `delete_block`).
- **A DHCP import keeps its subnets as they are.** While a DHCP import writes
  a scope, a delete, split, merge, resize or block move in that IP space waits
  for it, then checks again and does what it would do after the import (`423`
  after 20 s, retry). A merge of a subnet that now has a scope in a server
  group the other source does not share is refused, as at any other time.
- **Address writes and restructures take turns.** A delete, split, merge,
  resize or move of blocks and subnets waits for the address creates, edits and
  deletes running in the same IP space, a long bulk one included, and new ones
  wait behind it; "Next available" likewise waits for the writes in its subnet.
  Whoever waits more than 20 s gets `423` and can retry.
- **Re-provision a lease-mirror row to static (#1287).** A
  `auto_from_lease` row's context menu offers **Re-provision to static…**
  (superadmin): the same preview-then-commit move to a reserved-range
  address that the DHCP lease list offers; see
  [DHCP.md](DHCP.md#re-provision-a-lease-to-a-static-address-issue-1287).
- **Subnet delete refused when non-empty — permanent delete only.**
  The default `DELETE /api/v1/ipam/subnets/{id}` is a soft delete: it
  moves the subnet and its DHCP scopes to the Trash, where they can be
  restored, and never refuses, whatever the subnet holds. Only the
  permanent delete (`?permanent=true`, super-admin only) checks for
  contents: a subnet with user-owned IPs (anything other than
  `network`, `broadcast`, `orphan`, or DHCP-lease-mirrored
  `auto_from_lease` rows) or any DHCP scope attached is rejected with
  `409`. Pass `?permanent=true&force=true` to cascade; the same
  pre-delete cleanup (WinRM remove-scope, Kea bundle rebuild) still
  runs so nothing is orphaned on a running server. See also
  [Troubleshooting: Subnet delete is refused](../TROUBLESHOOTING.md#subnet-delete-is-refused).
  `backend/app/services/ai/operations_risky.py` (`delete_subnet`).

### Block hierarchy

- **Block cannot be its own parent.** `parent_block_id` must not
  equal the block's own id. `422` in
  `backend/app/api/v1/ipam/router.py`.
- **Reparenting can't create a cycle.** Moving a block into one of
  its own descendants is caught before commit; same rule applies via
  drag-and-drop in the UI (checked client-side too, but the server
  is authoritative). `422`.
- **Block must fit inside its parent block.** Child CIDR must be
  fully contained in the parent's CIDR. Enforced on create + on
  reparent. `422`.
- **Block overlap at the same level.** Sibling blocks in the same
  space cannot overlap or duplicate each other. Checked via
  `_assert_no_block_overlap`. `409`. The exception is a new block that is a
  strict supernet of siblings: it is accepted and the siblings move under it.

### Subnets

- **Subnet must fit inside its parent block.** `422`.
- **Subnet overlap within a space.** Two subnets in the same IP space
  cannot overlap, regardless of which block they sit under. Checked
  via `_assert_no_overlap`. `409`.
- **Gateway must be a valid IP inside the subnet.** Malformed IPs
  return `422`; a parseable IP outside the CIDR returns `422`.
- **VLAN reference must resolve.** A `vlan_ref_id` that doesn't
  point to an existing VLAN returns `404`.
- **VLAN ID must match the referenced VLAN.** If both `vlan_id` and
  `vlan_ref_id` are supplied, the tag must match the referenced
  VLAN's tag. `422`.

### IP allocation

- **IP must be inside the subnet's CIDR.** `422`. Same
  check applies in the import path.
- **IP inside a dynamic DHCP pool is a soft warning (#631).** Manual
  allocation inside an active `dynamic` pool is *allowed* — pinning a
  MAC in-range is the standard idiom on every driver we ship — but
  returns a force-overridable collision warning (`409`,
  `kind: "dynamic_pool"`) reminding the operator to also create a
  matching static reservation on the scope, since a bare IPAM row does
  not itself stop the DHCP server leasing the address. Re-submit with
  `force=true` to proceed. Auto-allocation (`next` / `next-ip-preview`
  / bulk) still *skips* dynamic ranges — only the explicit, typed path
  opens up.
- **IP already allocated in the subnet.** Duplicate address in the
  same subnet returns `409`.
- **Malformed IP.** Non-parseable address in create / import paths
  returns `422`.
- **`static_dhcp` status requires an identifier.** Creating an IP with
  `status="static_dhcp"` without a `mac_address` is rejected — a
  static reservation needs something to match on. `422`. On an
  **IPv6** address a `duid` serves instead (#3900): a DHCPv6 client is
  identified by its DUID, so the reservation mirrored onto the v6 scope
  is keyed on it and needs no MAC. A `duid` on an IPv4 address is a
  `422`. A dual-stack host is two rows, one per family, each mirrored
  to the reservation in its own scope; give both the same hostname so
  DNS publishes an A and an AAAA under one FQDN. The Add / Edit address
  dialogs show a DUID field on an IPv6 address, and the CSV importer
  reads a `duid` column.
- **Collision warnings are soft, not hard.** Duplicate hostname +
  forward zone, or duplicate MAC across subnets, returns `409` with
  `{"warnings": [...], "requires_confirmation": True}`; the client
  can retry with `force=true` to override. Unlike the rules above,
  this one isn't a permanent block.

### Enum validators

Pydantic field validators — all return `422` with the offending
value and the allowed set. Kept compact because the error messages
speak for themselves.

- `IPSpace.color` → `VALID_SPACE_COLORS` (same 8 swatches as zone
  colour). `backend/app/api/v1/ipam/router.py`.
- `Subnet.status` → allowed set (`active`, `deprecated`, etc).
- `Subnet.ddns_hostname_policy` → see `docs/features/DHCP.md` § 13.
- `NextIPRequest.strategy` → `sequential`, `random`, or `eui64`.
- Alias `record_type` → `CNAME` or `A`. Alias rows with no
  `name` are also rejected.

### CIDR form

- **Invalid CIDR notation.** Malformed CIDR strings are rejected.
- **CIDR with host bits set.** Non-strict CIDRs (e.g. `10.0.0.1/24`)
  are rejected with a message suggesting the normalised form
  (`10.0.0.0/24`).
- **Prefix length can't exceed the address family.** `/33+` for IPv4
  and `/129+` for IPv6 are rejected in the available-subnets query.
- **Available-subnets `prefix_len` must be strictly smaller than the
  block.** Asking for a `/24` inside a `/24` returns `422` — there's
  nothing to divide.

### Import / DNS linkage

- **IPAM import payload shape.** `POST /import/...` rejects requests
  without a top-level `payload` object. `422` in
  `backend/app/api/v1/ipam/io_router.py`.
- **DNS zone link must resolve.** Setting `dns_zone_id` on a subnet
  requires the zone to exist *in the subnet's configured view* —
  linking a zone from a different view returns `404`.

---

## 17. Network entities and discovery — reference summaries

_Moved here from the README feature tour (#3410), so the detail stays in the documentation. Each entry is the short operational description: what is stored, how it behaves, where the seams are._

### Hierarchical IP management

spaces, blocks, subnets, addresses in a visual tree.

- IPv4 + full IPv6 auto-allocation (EUI-64 / random /128 / sequential)
- Per-IP role: host / loopback / anycast / vip / vrrp / secondary / gateway
- Reservation TTL with auto-expiry
- Per-IP MAC observation history
- **Bulk allocate** a contiguous range with a name template
  (`dhcp-{n}` / `host-{oct3}-{oct4}` / `web-{n:03d}`) — preview
  → commit, capped at 1024 IPs, skips dynamic DHCP pools, detects
  FQDN collisions, optionally creates A + PTR records. The commit is all
  or nothing, one audit entry per address, written at the end so other
  writes and sign-ins do not wait for it (#6334); the bulk delete and the
  orphan purge work the same way. A second bulk allocate in the same
  subnet waits for the first, and so do a create, edit or delete of an address
  in it (Next available included) and an edit, delete, resize, split or merge of
  that subnet, a move of its block and a delete of its block or space. If the web server answers 504 before a bulk
  write finishes, the work goes on: the dialog says so and reads the list
  again
- **IP table polish** — sticky column headers, shift-click range
  select, "Seen" recency dot per row (alive / stale / cold /
  never, or a hollow
  [unknown](DHCP.md#unknown-reservations-and-unlimited-leases)), subtle gap markers between non-contiguous IPs so a
  deleted hole doesn't go unnoticed

### Subnet planner + planning tools

design CIDR hierarchies before applying them.

- `/ipam/plans` — draggable multi-level CIDR design surface (root + nested children, arbitrary depth)
- Saved as `SubnetPlan` rows, validated live as the operator edits, applied in a single transaction
- Per-node DNS-group / DHCP-group / gateway bindings (null = inherit, explicit = set + flip inherit off)
- CIDR calculator at `/tools/cidr` — pure client-side IPv4 + IPv6 breakdown
- Address planner — packs `{count, prefix_len}` requests into free space using largest-prefix-first ordering
- Aggregation suggestion banner — surfaces clean-merge opportunities (10.0.0.0/24 + 10.0.1.0/24 → /23)
- Free-space treemap toggleable from the Allocation map header — surfaces fragmentation hidden in the 1-D band

### NAT mapping cross-reference

operator-curated rules with FK links to IPAM.

- 1:1 / PAT / hide-NAT supported
- Per-IP modal lists every mapping that touches the address
- Per-subnet "NAT" tab uses Postgres CIDR containment to find every mapping crossing into the subnet's range

### Multicast group registry

IPv4 + IPv6 multicast groups as first-class entities.

- RFC 5771 IANA registry seeded as platform-provided rows (e.g. `224.0.0.1` All-Hosts, `224.0.0.5` OSPF, …)
- Operator catalog of business-defined groups (per-IPSpace) with description, owner, scope (link-local / admin-local / org-local / global)
- **PIM rendezvous-point domains** — `multicast_domain` table; each domain's rendezvous point is a network device
- **IPAM tree integration** — creating a group in an IPSpace auto-creates the enclosing `224.0.0.0/4` (v4) or `ff00::/8` (v6) IPBlock when none exists; a startup hook backfills blocks for pre-existing groups so the upgrade is seamless
- **Tree rendering** — multicast IPBlocks render with a violet 📡 Radio icon in both the tree row and BlockDetailView identity row; inside a multicast block, a "Multicast Groups" panel surfaces the streams whose addresses fall within the block's CIDR (queries `multicast_group` directly — no mirror IPAddress rows)
- **Click-through** opens the multicast page pre-scoped to the IPSpace via `?space=<uuid>`
- **Bulk-allocate** from RFC 2365 admin-scoped ranges with name templating
- Per-IP collision conformity check — flags addresses that overlap a known multicast registration before allocation

### ASN management

first-class autonomous-system entity.

- Data model: `asn` table with BigInteger `number` (full 32-bit range), auto-derived `kind` (public / private per RFC 6996 + RFC 7300), auto-derived `registry` (RIR — arin / ripe / apnic / lacnic / afrinic) from a hand-curated IANA delegation snapshot
- **RDAP holder refresh** — per-RIR routing via IANA bootstrap; per-row Refresh button + scheduled hourly task (`asn_whois_interval_hours`, default 24 h)
- **RPKI ROA pull** — Cloudflare or RIPE NCC source (operator-tunable via `rpki_roa_source`); cached for 5 min in-memory so a sweep of 50 ASNs makes one HTTP call; per-row Refresh RPKI button
- **Holder-drift diff viewer** — `previous_holder` persisted on every refresh so the WHOIS tab can render a side-by-side without consulting the audit log
- **Alert rules** — `asn_holder_drift`, `asn_whois_unreachable`, `rpki_roa_expiring`, `rpki_roa_expired`
- **BGP Footprint tab** — what the *rest of the internet* sees for this AS, alongside what you've recorded. RIPEstat supplies announced prefixes, prefix-overview and routing history; PeeringDB supplies the peering profile and IXP presence. Read-only, REST + MCP, with an in-process TTL cache (RIPEstat 6 h, PeeringDB 24 h) so an open tab doesn't hammer either service
- Detail page tabs: WHOIS · RPKI ROAs · **BGP Footprint** · BGP Monitoring · Learned Routes (only when the Looking Glass module is on) · BGP Peering · Communities · IP Spaces / Blocks · Alert History

### BGP peering + communities

operator-curated relationship graph + community catalog.

- **Peerings** — `bgp_peering` table with `peer | customer | provider | sibling`; both endpoints FK ON DELETE CASCADE; unique on `(local, peer, relationship_type)`. Form lets the operator pick either side as "local"; modal normalises to canonical shape on submit
- **`Router.local_asn_id` FK** — stamps which AS a router originates routes from
- **Communities catalog** — 7 RFC 1997 / 7611 / 7999 well-knowns seeded as platform rows (no-export, no-advertise, no-export-subconfed, local-as, graceful-shutdown, blackhole, accept-own); per-AS catalog with `kind` validation (`standard` / `regular` `ASN:N` / `large` `ASN:N:M`)
- "Use on this AS" button per standard row pre-fills the form with the well-known value

### VRFs as first-class entities

replaces the freeform `vrf_name` / `route_distinguisher` / `route_targets` text fields on IPSpace.

- Data model: `vrf` table with name, description, optional `asn_id` FK, RD (with format validation), split import / export RT lists, tags, custom_fields
- `ip_space.vrf_id` + `ip_block.vrf_id` FKs ON DELETE SET NULL
- **Cross-cutting RD / RT validator** — each `ASN:N` entry whose ASN portion does not match `vrf.asn.number` produces a non-blocking warning; `vrf_strict_rd_validation` toggle escalates to 422
- `IPBlock.vrf_warning` flags when a block's pinned VRF differs from its parent space's VRF (intentional in hub-and-spoke designs but worth a heads-up)
- **VRF picker** on the New / Edit IPSpace and Create / Edit IPBlock modals (replaces the freeform text inputs)
- Migration backfills existing freeform values into VRF rows so nothing is lost

### Domain registration tracking

distinct from DNSZone (records SpatiumDDI serves vs. registry-side metadata).

- Data model: `domain` table tracking registrar / registrant / expiry / DNSSEC status / nameservers
- **RDAP refresh** — TLD → RDAP-base lookup driven by the IANA bootstrap registry (`data.iana.org/rdap/dns.json`), cached 6 h; routes `.com` → `rdap.verisign.com/com/v1/`, etc.
- **Registries IANA lists no RDAP server for** (#6190) — the registry's own RDAP server (`.io`, `.de`) or port-43 WHOIS: see below
- **Never looked up** — until a registry has answered, the list and the domain's page say *Not checked* rather than "Unsigned" (the Domains dashboard card counts such rows apart from the healthy ones). The API's `dnssec_status` is `signed`, `unsigned` or `unknown`; `dnssec_signed` stays a boolean and is `false` both for unsigned and for unknown, so read `dnssec_status`. A lookup that fails later keeps the earlier answer
- **Nameserver drift** — operator-pinned expected list vs. registry-advertised list, with a side-by-side diff panel
- **Alert rules** — `domain_expiring` (severity escalation around `threshold_days`), `domain_nameserver_drift`, `domain_registrar_changed`, `domain_dnssec_status_changed`
- Per-row expiry countdown badges (green > 90 d / amber 30–90 d / red < 30 d / dark-red expired)
- **Explicit `dns_zone.domain_id` linkage** with sub-zone suffix-match fallback — `test.example.com` shows up under `example.com`'s linked-zones tab; `example.com.au` correctly does NOT

#### Registries IANA lists no RDAP server for (#6190)

IANA's bootstrap lists no RDAP server for about 230 delegated TLDs. Two of those registries run one anyway, and SpatiumDDI asks it over HTTPS:

| TLD | Server |
|---|---|
| `.io` | `rdap.identitydigital.services` |
| `.de` | `rdap.denic.de` |

If IANA lists either TLD later, IANA's server is used instead. When the registry's server cannot be reached, is too slow, refuses the query or sends an answer that is not a whole record, the same refresh asks over WHOIS. A definite "no such domain" from it is final. `HTTP_PROXY` is not used for these two servers, and redirects are not followed. `.us` also has an RDAP server, but its terms forbid copying or otherwise using the answers, so `.us` is asked over WHOIS only.

For every other such TLD the refresh asks `whois.iana.org` (about the TLD alone) for the registry's WHOIS server, and then that server, over TCP 43. WHOIS, including the `.io` / `.de` fallback, needs outbound TCP 43 from the api and worker containers. All of it follows the `network.domains` switch, like the RDAP refresh.

WHOIS answers are free text, so SpatiumDDI reads them per registry. What is read, over either protocol:

| TLD | Registrar | Registrant org | Registered | Expires | DNSSEC |
|---|---|---|---|---|---|
| `.edu` | not published | yes | yes | yes | not published |
| `.io`, `.me` | yes | yes, unless redacted | yes | yes | yes |
| `.us` | yes | yes | yes | yes | yes |
| `.de` | not published | not published | not published | not published | yes |

Name servers and the last change date are read for all of them.

`.co` is not read: its registry does not allow storing WHOIS data. A `.co` domain reads `n/a` (`whois_na_reason` = `whois_terms_forbid`) and nothing is sent.

##### `.edu`: only when you ask

The `.edu` registry does not allow automated lookups, so a `.edu` domain is looked up only when a person presses *Refresh WHOIS* on it (or calls `POST /api/v1/domains/{id}/refresh-whois`). The hourly sweep, adding the domain and the Copilot's `lookup_whois_domain` tool (also over MCP) send nothing. *Bulk refresh WHOIS* skips `.edu` domains and says how many (`refresh-whois?bulk=true` does the same for a script): a batch is not a question about one name.

Such a row has `manual_refresh_only` true and no `next_check_at`. The page shows when the data was last read and how long ago. Nothing reports the missing daily check as a fault; the state still moves to `expiring` or `expired` as the stored date draws near, and a `domain_expiring` or drift alert says on which day the facts were read. After a renewal, press *Refresh WHOIS* to clear the alert. Renaming a domain to a `.edu` name drops what was recorded for the old name, since no sweep would replace it. A field a registry never publishes shows *Not published by the registry*; no expiry alert can be expected for `.de`. `.edu` publishes days without a time, and the page shows the day as the registry prints it, in any browser time zone. Any other TLD without RDAP reads `n/a` ("answers WHOIS in a format SpatiumDDI does not read"), and its domain names are not sent.

The page and the API say where the facts came from (`data_source`: `rdap` or `whois`, with `lookup_server` naming the server for the registries in this section) and when (`data_fetched_at`). A lookup that fails sets `whois_state` to `unreachable` with a `lookup_error`, and keeps the previous registrar, expiry and name servers:

| `lookup_error` | Meaning |
|---|---|
| `connect_timeout`, `connect_refused`, `connect_failed` | TCP 43 could not be opened, usually an outbound firewall |
| `timeout`, `empty`, `too_large` | the server was too slow (10 s), closed without answering, or sent more than 64 KiB |
| `unreadable` | the answer was not a whole record in the expected layout |
| `not_found` | the registry has no registration for the name (over WHOIS, or a "no such domain" from its own RDAP server) |
| `rate_limited` | refused for rate reasons; that server is left alone for 1 h, doubling up to 24 h |
| `blocked_address` | the server name did not resolve to a public address |
| `invalid_name` | the stored name is not a valid domain name and was not sent |
| `deferred` | other lookups were waiting for that server; the next sweep runs it |

Registries forbid bulk querying. A row of a TLD in this section is asked at most daily by the sweep (`.edu` never, see above) whatever the refresh interval, a *Refresh WHOIS* within a minute of the last query for that name sends nothing and leaves the row as it is, queries to one server are 3 s apart, and one hourly sweep asks at most 20 names per TLD, so a large estate is spread over the day. Contact names, phone numbers and addresses are never stored, and neither is the answer text.

### Customer / Site / Provider

three first-class logical ownership rows that cross-cut IPAM / DNS / DHCP / Network.

- **`Customer`** — soft-deletable; account number / contact info / status (active / inactive / decommissioning) / tags
- **`Site`** — hierarchical via `parent_site_id`; unique-per-parent `code` (NULLS NOT DISTINCT for top-level deduping); kinds (datacenter / branch / pop / colo / cloud_region / customer_premise) + free-form region label
- **`Provider`** — kinds (transit / peering / carrier / cloud / registrar / sdwan_vendor) + optional `default_asn_id` FK
- **Cross-reference FKs** added on subnet / ip_block / ip_space / vrf / dns_zone / asn / network_device / domain / circuit / network_service / overlay_network — every column is `ON DELETE SET NULL` so re-tagging is safe and operators never lose data
- Shared `CustomerPicker` / `SitePicker` / `ProviderPicker` (with optional kind filter) + matching Chip components plug into every IPAM / DNS / circuit / overlay create + edit modal

### WAN circuits

carrier-supplied logical pipe distinct from the equipment that lights it up.

- Data model: `circuit` table with `provider_id` (RESTRICT), optional `customer_id` (SET NULL), 4 endpoint refs (a/z-end site + subnet, all SET NULL), `transport_class` enum (mpls / internet_broadband / fiber_direct / wavelength / lte / satellite / direct_connect_aws / express_route_azure / interconnect_gcp), asymmetric `bandwidth_mbps_down` / `bandwidth_mbps_up`, `term_start_date` / `term_end_date`, `monthly_cost` + 3-letter ISO 4217 currency
- **Soft-deletable** — `status='decom'` is the operator-visible end-of-life flag; row stays restorable for "what carrier did Site-X use in 2024?" audits
- List page at `/network/circuits` with bulk-action table + tabbed editor modal (General / Endpoints / Term + cost / Notes) + colour-coded term-end badge
- **Alert rules** — `circuit_term_expiring` (severity escalates around `threshold_days`), `circuit_status_changed` (only fires on `suspended` / `decom` transitions; auto-resolves after 7 d)

### Service catalog

bundles network resources into a customer-deliverable.

- `NetworkService` is one row per thing the operator delivers; polymorphic `NetworkServiceResource` join row binds to VRF / Subnet / IPBlock / DNSZone / DHCPScope / Circuit / Site / OverlayNetwork
- **Kinds in v1**: `mpls_l3vpn` (with hard at-most-one-VRF rule + soft warnings for missing VRF, fewer than 2 edge sites, edge subnet's enclosing block in a different VRF) and `custom`. `sdwan` lit up alongside the SD-WAN overlay roadmap. Future kinds reserved in the column: `mpls_l2vpn` / `vpls` / `evpn` / `dia` / `hosted_dns` / `hosted_dhcp`
- **Kind-aware `/summary` endpoint** — L3VPN view returns canonical VRF + edge sites + edge circuits + edge subnets + warnings
- **Reverse lookup** — `GET /by-resource/{kind}/{id}` returns every service referencing a given resource
- **Alert rules** — `service_term_expiring` (mirrors circuit shape), `service_resource_orphaned` (sweep over join rows whose target was deleted; auto-resolves on detach)
- List page at `/network/services` (bulk-action table) + tabbed editor modal (General / Resources / Term + cost / Notes / Summary)

### SD-WAN overlays

vendor-neutral source of truth for overlay topology and routing-policy intent.

- Vendor config push (vManage / Meraki Dashboard / FortiManager / Versa Director) and real-time path telemetry are **explicitly out of scope** — those stay NCM / observability concerns
- Data model: `overlay_network` (six kinds: sdwan / ipsec_mesh / wireguard_mesh / dmvpn / vxlan_evpn / gre_mesh), `overlay_site` (m2m binding sites with role hub / spoke / transit / gateway, edge device, loopback subnet, ordered `preferred_circuits` jsonb — first wins, fall through on outage), `routing_policy` (priority + match-kind + match-value + action + action-target + enabled), `application_category` (curated SaaS catalog seeded with 33 well-known apps — Office365 / Teams / Zoom / Slack / Salesforce / GitHub / AWS / Azure / GCP / SIP voice / OpenAI / Anthropic / …)
- **`/topology` endpoint** — nodes (sites + roles + device + loopback + preferred-circuits) + edges (site pairs whose `preferred_circuits` lists overlap; `shared_circuits` is the intersection so the UI can colour by transport class) + policies
- **`/simulate` endpoint** — pure read-only what-if; body specifies `down_circuits`, response shows per-site fallback resolution + per-policy effective-target with `impacted` flag and human-readable note
- List page at `/network/overlays` + detail page with five tabs: Overview / Topology (SVG circular layout with role-coloured nodes + transport-coloured edges) / Sites / Policies (priority-ordered with per-kind editors) / Simulate

### SNMP discovery

v1 / v2c / v3 polling via standard MIBs.

- MIBs walked: IF-MIB, IP-MIB, Q-BRIDGE-MIB, LLDP-MIB
- Surfaces interfaces, ARP, FDB, LLDP neighbours
- Per-IP switch-port + VLAN visibility in IPAM
- Neighbours tab on each device

### Nmap scanner

on-demand scans from the browser.

- Per-IP "Scan with Nmap" launcher · per-subnet "Scan with nmap"
  in the IPAM Tools dropdown (pre-fills CIDR target +
  `subnet_sweep` preset) · standalone `/tools/nmap` page for
  ad-hoc targets
- A subnet is scanned in parts, within the neighbour-table budget discovery
  uses (see *Pacing: the neighbour table* above)
- Presets: quick, service+version, **service+OS**, OS,
  default-scripts, **subnet_sweep** (-sn ping sweep capped at
  /16 worth of hosts), UDP top-1000, aggressive, custom
- Live SSE output streams while the scan runs; results render
  single-host or multi-host (CIDR) summaries
- An IPv6 address or range gets `-6` by itself (a name that resolves
  to IPv6 too). A scan in which nmap scanned no address is marked
  failed (#6371): an IPv6 target on a worker with no IPv6 route, as on
  the default Compose network, or `-6` against an IPv4 target
- A single address that does not answer reads host state **down** (under
  `-Pn`, which probes nothing first, it can read **unknown**). Stamp alive
  hosts skips an address a `-Pn` scan listed as up that never answered
- An IPv4-mapped target (`::ffff:a.b.c.d`) is refused; scan the IPv4 address
- A multi-host summary shows nmap's own count of addresses probed,
  up and down. Only the hosts that answered are listed. A scan that
  did not complete says what its counts cover, or that they are not
  known, and a scan stored before the counts were kept shows only how
  many answered
- **Stamp alive hosts → IPAM** action on a CIDR scan claims
  responding IPs as `discovered` rows with `last_seen_at` set;
  `Copy alive IPs` for clipboard handoff
- History page with bulk-delete (cancels in-flight scans + drops
  terminal ones) and a 3-tab right panel (Live / History / Last
  result) that auto-switches as a scan completes

### Device profiling

answer "what kind of device is on every IP" without

asking. Two layers feeding one consolidated panel in the IP detail modal.
- **Passive — DHCP fingerprinting.** scapy `AsyncSniffer` thread on the DHCP
  agent reads option-55 / option-60 / option-77 / client-id from every
  DISCOVER + REQUEST, batches per-MAC, ships to the control plane
- **Enrichment — fingerbank.** Optional API key in Settings → IPAM →
  Device Profiling turns raw signatures into Type / Class / Manufacturer
  (`HP iLO`, `Aruba AP`, `Cisco IP Phone 8841`, `iOS device`, …); 7-day
  cache; works offline-degraded
- **Active — auto-nmap on new DHCP lease.** Per-subnet opt-in toggle picks a
  preset; refresh-window dedupe (default 30 days) means churning Wi-Fi
  leases don't fan out; per-subnet 4-scan concurrency cap
- **"Re-profile now"** button on the IP detail modal for ad-hoc rescan
- Default-off everywhere — IDS-aware (nmap is loud; passive collection
  needs `cap_add: NET_RAW`)
