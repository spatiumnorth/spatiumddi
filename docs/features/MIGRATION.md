# Migration — importing existing DNS + DHCP + IPAM estates

> **One-shot import, not ongoing sync.** These importers exist so an
> operator can load a real DNS / DHCP / IPAM estate into a sandbox
> SpatiumDDI without retyping every zone, record, scope, pool,
> reservation, prefix, and address. Once imported, **SpatiumDDI is the
> source of truth** for the imported objects. There is no
> conflict-resolution loop and no scheduled re-pull. Operators who want
> to keep the existing servers running are served by the Windows DNS /
> Windows DHCP drivers and the integration shelf instead.

Three sibling importers (plus the phpIPAM sibling of the NetBox one, below) share one design — a per-source parser feeding
a shared canonical intermediate representation (IR), then a
source-agnostic two-phase **preview → commit** pipeline. Each lives
behind a togglable feature module so operators who don't need the
surface can hide it (Features & Integrations).

The fourth column below is **not** an importer. The Windows cutover
(#756) picks up where they stop — the estate is already in
SpatiumDDI, the Windows server is still the one clients talk to, and
what is left is proving the two agree and then moving the traffic. It
shares the family's superadmin posture, provenance columns and
preview → commit idiom, so it sits in the same table.

| | DNS importer (#128) | DHCP importer (#129) | NetBox / IPAM importer (#36) | Windows cutover (#756) |
|---|---|---|---|---|
| Feature module | `dns.import` | `dhcp.import` | `ipam.import.netbox` | `migration.cutover` |
| Admin surface | Import → DNS | Import → DHCP | Import → NetBox | Import → Windows cutover |
| Sources | BIND9 archive · Windows DNS live-pull · PowerDNS REST · Technitium REST · Cloud DNS live-pull (Cloudflare / Route 53 / Azure DNS / Google Cloud DNS / DigitalOcean / Hetzner / Linode / Vultr) | Kea JSON file · Windows DHCP live-pull · ISC `dhcpd.conf` | NetBox REST live-pull (v3.x–4.6+) | live Windows DNS + Windows DHCP over WinRM |
| Target | DNS server group (+ optional view) | DHCP server group (+ IPAM linkage) | native IPAM rows (space / block / subnet / address + VRF / VLAN / Customer / Site) | zones + scopes that already exist here — it creates none |
| Provenance columns | `dns_zone` / `dns_record` `import_source` + `imported_at` | `dhcp_scope` / `dhcp_pool` / `dhcp_static_assignment` / `dhcp_client_class` `import_source` + `imported_at` | IPAM / network rows `import_source` + `imported_at` + `netbox_id` (in `custom_fields` / `tags`) | `dhcp_static_assignment` `import_source="windows_cutover"` + `imported_at` (lease handover only) |
| Conflict actions | skip / overwrite / rename (per zone) | skip / overwrite (per scope) | skip / overwrite (per entity) | — parity report + readiness blockers instead |
| API prefix | `/api/v1/dns/import/{source}/…` | `/api/v1/dhcp/import/{source}/…` | `/api/v1/ipam/import/netbox/…` | `/api/v1/migration/cutover/…` |
| RBAC | superadmin | superadmin | superadmin | superadmin |

The provenance columns are nullable + non-default: pre-existing,
hand-created rows look "not imported" to the matcher, so a re-import
never claims ownership of a row it didn't create.

---

## Shared shape

1. **Configure source.** File upload (BIND9 archive, Kea JSON, ISC
   `dhcpd.conf`) or a connection (a pre-registered Windows server, a
   PowerDNS or Technitium REST endpoint). Plus the **target** — which
   server group the import lands in.
2. **Preview.** `POST …/{source}/preview` parses the source into the
   canonical IR and returns the would-create plan plus per-object
   conflict status. Side-effect-free — no DB writes, no audit rows.
   The operator can re-upload / re-pull while iterating.
3. **Commit.** `POST …/{source}/commit` replays the previewed plan
   (the UI hands the plan back in the request body, so the server stays
   stateless between the two calls) and writes the IR. Each object
   commits in **its own savepoint** — a failure on object N never rolls
   back objects 1..N-1, and the result ledger carries one row per
   attempted object so partial success is visible.

Anything the source carries that SpatiumDDI can't model surfaces in the
preview: per-object `parse_warnings`, a top-level `warnings` list, and
a **"didn't import"** panel (`unsupported`) for whole subsystems we
deliberately don't translate (DNSSEC keys, Kea hook libraries, ISC
failover / TSIG keys, classifier DSL).

The DNS preview also carries a **Scope** column per zone
(`ImportedZoneOut.name_scope`, #986) — *Public* / *Private* /
*Undelegated* / *Reverse*, classified against IANA's root-zone list. A
bulk import is where an estate full of `.lan` zones first becomes
visible, and the preview is the last point before they are committed.
It is advisory: nothing about the scope blocks an import. See
[`DNS.md` §22](DNS.md).

---

## DNS importer (#128)

Five sources, all reducing to canonical `ImportedZone` + `ImportedRecord`:

- **BIND9 archive** — upload a `.zip` / `.tar(.gz|.bz2|.xz)` containing
  `named.conf` + the referenced master files. The parser walks every
  `zone "…" [class] { … }` declaration (including those nested in
  `view {}` blocks), resolves the `file "…"` directive inside the
  archive, and parses each master file. Only class `IN` zones import;
  `hint` / `mirror` / `redirect` / `static-stub` / `delegation-only`
  zones, unquoted zone names and `include`d files are not read, and
  each is named in the preview's warnings. ACL / controls / logging / key declarations
  stay out of scope; DNSSEC records (DNSKEY / RRSIG / NSEC* / DS) are
  stripped with a warning — re-sign post-import via the zone DNSSEC tab.

  *How to pack the archive.* Keep the paths that `named.conf` uses, for
  example `tar czf bind.tar.gz /etc/bind /var/cache/bind`. A zone's file
  is first looked for at its own path (absolute, under `directory`, or
  relative to `named.conf`). If it is not there, the file of the same name
  whose path fits best is taken and the preview names it; if several fit
  equally, or the only one fits another zone's path better, none is taken
  and the preview says so (#6669).

  *Signed zones (#6670).* A zone that `named` signs itself
  (`dnssec-policy` other than `none`, `inline-signing`, `auto-dnssec`, at
  zone, view or `options` level) has an unsigned file, so the preview
  names it from those statements; `dnssec-policy insecure` is reported as
  signing being removed. Statements in `include`d files and `template`
  blocks are not read.
- **Windows DNS live-pull** — pick a registered `windows_dns` server
  with WinRM credentials; the importer walks `Get-DnsServerZone` +
  `Get-DnsServerResourceRecord`. Records of a type the read cannot carry
  (LOC, HTTPS, SVCB, WINS, …) are named in the preview and counted as
  skipped (#6160). A conditional forwarder is imported with its
  forwarders, or left out and named if they cannot be read (#6161).
- **PowerDNS REST** — paste an API URL + key (read once, never
  persisted); the importer walks `/api/v1/servers/{server}/zones`.
- **Technitium REST** *(issue #744)* — paste a console URL + API token
  (read once, never persisted); the importer walks `/api/zones/list`
  and resolves each zone's full record set. Endpoints are
  `POST /dns/import/technitium/{test-connection,preview,commit}`.
  Two behaviours differ from the PowerDNS source and are deliberate:
  **only `Primary` zones import** — secondary / stub / forwarder /
  catalog zones are reported as warnings, because a secondary is a copy
  of another server's data and importing one would mint rows SpatiumDDI
  then serves authoritatively — and **disabled zones and records are
  skipped** rather than silently re-enabled. Technitium also returns
  structured `rData` whose field names do not match its own *write* API
  and which renders numeric rdata as enum names, so the importer
  inverts that back to wire form — a TLSA whose rdata comes back as
  `DANE-EE` / `SPKI` / `SHA2-256` is stored as `3 1 1 <digest>`.
  Unknown enum members pass through unchanged, so a future Technitium
  release degrades to one odd record rather than an exception mid-import.
- **Cloud DNS live-pull** *(issue #37)* — pick a registered cloud DNS
  server (driver in `{cloudflare, route53, azure_dns, google_dns,
  digitalocean, hetzner, linode, vultr}`)
  that has its provider credentials configured. The control plane
  pulls every hosted zone + its records through the agentless driver's
  `pull_zones_from_server` / `pull_zone_records` reads — the same
  method names Windows DNS uses, so this source is a near-clone of the
  Windows live-pull. Cloud providers own the SOA + apex NS on their
  side, so the importer applies standards-compliant SOA defaults
  (rewritten from the zone's own `primary_ns` / `admin_email` at push
  time) and surfaces a per-zone warning; a DNSSEC-signed source zone
  warns that signing state isn't imported and must be re-established on
  the destination driver after commit. Cloudflare (`DNS Read`), Route 53
  (`route53:GetDNSSEC`), Azure DNS (Reader), Google Cloud DNS and Vultr
  are asked whether each zone is signed; where the answer cannot be had,
  the preview says once which zones it could not tell for. DigitalOcean,
  Hetzner and Linode do not sign zones. Windows DNS, PowerDNS and
  Technitium report signing too.
  **What is not imported** is named in the preview and in the result,
  with name and type: an Azure DNS alias record set, or a type the Azure
  driver does not read; a Route 53 alias of any type but CNAME (a CNAME
  alias comes in as a CNAME to its target); and a Hetzner secondary zone.
  Make those by hand before you change name servers. **Overwrite** keeps
  what SpatiumDDI already has at a named record set.

Endpoints: `GET /dns/import/cloud/servers` (the credentialled
server picker), `POST /dns/import/cloud/preview`, and
`POST /dns/import/cloud/commit` — same preview → commit shape, same
per-zone conflict actions (below). This is also the engine behind a
cloud DNS server's **Sync from provider** button.

Per-zone conflict actions: **skip** (default — never trample an
existing zone), **overwrite** (bring the existing zone up to date, see
below), **rename** (create under an operator-typed FQDN).

**Overwrite (#6662).** The zone stays, with the same id. Subnets, blocks,
spaces and addresses stay bound to it; its DNS pools, dynamic-update grants,
scheduled changes, ACME accounts, DNSSEC signing and keys, view, group and
access settings stay. What changes:

- **Records**: the records an operator or an earlier import wrote are made to
  match the source (added, TTL / priority updated, removed). Records that
  IPAM, DHCP / dynamic updates, a DNS pool, ACME or an integration keep are
  left alone, as in a zone-file import (#2167). A source record that would add
  a different address to a name one of those keeps is not imported, and the
  result says so. Apex NS rows are kept when the source lists none.
- **Settings**: zone type, forwarders, primaries, and, from a source that has
  a real SOA (BIND9, PowerDNS, Technitium), the SOA timers, default TTL,
  primary name and admin email. Windows and cloud sources have no SOA to give,
  so those stay. The serial never goes backwards. In a DNSSEC-signed zone on
  BIND9, TTLs above one day are imported as one day.
- **Refused**, with the reason and nothing changed: a primary zone with
  records or anything bound to it that the source now has as a forward,
  secondary or stub zone; a source that gave no records for the zone (file not
  found, pull failed) when that would remove records; a zone an integration
  maintains.

The preview shows, on each conflicting zone, the records it would add, change
and remove by type, those left to their owners, and what stays bound; the
result shows the same with the numbers written. The changes reach the servers
as record updates, like any edit.

**Per-provider provenance.** Unlike the other DNS sources (which stamp
a single `bind9` / `windows_dns` / `powerdns` / `technitium` label), the cloud source
stamps the **provider name** — `cloudflare`, `route53`, `azure_dns`,
`google_dns`, `digitalocean`, `hetzner`, `linode` or `vultr` — into every created row's `import_source` column, so
provenance stays queryable per provider. The plan's `source` field
must match the endpoint or the commit is rejected.

**Apex NS (#1892).** The BIND9, PowerDNS and Technitium sources carry the
source server's apex NS (`@ NS tech1.example.`) into the zone's records, and
the group's agents serve those rows as the zone's whole NS set (#1153), so the
managed zone stays delegated to the host it was migrated off and goes lame once
that host is retired. Preview therefore lists, per primary zone, any apex NS
whose target is not a server of the target group (matched on the server's name
or host), in the zone's `foreign_apex_ns` and as a warning. A group with no
servers yet is not compared. Nothing changes unless the operator asks: an apex
NS outside the group can be deliberate, for example a hidden primary whose
public name servers are a provider's. The review step shows the affected zones
with an unticked **Replace them with the target group's servers** box; the
commit API's `apex_ns_policy: "replace"` (and the Copilot's
`commit_dns_import`) does the same. Replacing drops the foreign apex NS rows,
adds every enabled server in the group whose host is a DNS hostname (not an IP,
not a single label) as an apex NS, and moves a SOA primary name that named a
foreign host. Delegations below the apex are never touched, the change is
recorded in the zone's audit row (`apex_ns_replaced`), and a group with no such
server keeps the imported rows with a warning rather than falling back to the
agent's loopback placeholder. Existing zones are not rewritten.

**CNAME beside other data (#2089).** A CNAME must be the only record at its
name and never sits at the apex (RFC 1034 §3.6.2, RFC 2181 §10.1). The record
API refuses both (#1381), and so does every importer, with the same rule
(`services/dns/cname_conflict.py`). A source that holds such a pair (a
PowerDNS, Windows, Technitium or cloud zone; a zone file with one is already
refused by the parser) imports without the offending row, rather than as a zone
the server then refuses to load. Which side is kept:

- within one imported zone, the non-CNAME data is kept and the CNAME skipped;
  of several CNAMEs at one name the first in the source's order is kept; an
  apex CNAME is skipped;
- in a zone-file import into an existing zone, the records already there win,
  in both directions. Records in the trash do not count, IPAM-generated records
  do, and records match per view (a row with no view meets every view). A
  `replace` frees the names of the records it deletes, so the preview takes
  `conflict_strategy` as the commit does.

**BIND check-names (#4155).** BIND refuses to load a zone whose A / AAAA / MX
owner, or MX / NS / SRV target, is not a host name (an `_` label, say), so the
zone answers SERVFAIL; the record API 422s such a record and the zone-file
import skips it (#2912). The configuration importers (BIND9, Windows DNS,
PowerDNS, Technitium, cloud) apply the same rule
(`app.core.dns_names.bind_check_names_error`): the preview lists each such
record as a `Name rule:` warning, and the commit skips it and names it in the
result's warnings, while the zone and its other records import.

The preview lists each such record as a warning (or under **Will not be
imported** for a zone file), the commit's warnings repeat it, and the zone's
audit row names it (`records_skipped_unsafe`, or `skipped` for a zone file).

See `docs/drivers/DNS_DRIVERS.md` for parser + agentless-driver
internals.

---

## DHCP importer (#129)

Three sources, all reducing to canonical `ImportedScope` +
`ImportedPool` + `ImportedReservation` + `ImportedClientClass` +
`ImportedMACBlock`:

- **Kea JSON** *(Phase 1)* — upload a `kea-dhcp4.conf` /
  `kea-dhcp6.conf` from a non-managed daemon. Cleanest source: it's
  exactly the shape SpatiumDDI's own Kea driver renders. The parser
  strips Kea's JSON-with-comments extensions (string-aware), accepts
  either a wrapped (`{"Dhcp4": {…}}`) or bare (`{"subnet4": […]}`)
  body, and maps `subnet4` / `subnet6` → scopes, `pools` and `pd-pools`
  → pools, `reservations` → reservations, `option-data` → canonical
  options, and top-level `client-classes` → client classes (Kea `test`
  expressions are SpatiumDDI's native class shape, so they import
  verbatim). See [What a Kea file becomes](#what-a-kea-file-becomes).
- **Windows DHCP live-pull** *(Phase 2)* — pick a registered
  `windows_dhcp` server with WinRM credentials; the importer reuses the
  Path A read driver (`Get-DhcpServerv4Scope` + option values +
  exclusion ranges + reservations). IPv4 only. The options set for the
  whole server (**Server Options**) are read too: each scope takes those
  it does not set itself, and the preview names them on the scope. A
  target group served by Windows only takes no copy, because a Windows
  server gives its own options to every scope; the preview says which.
  Options in policies, on reservations, or for a vendor or user class are
  not read, and the preview says so. If the server options cannot be
  read, the preview says that too.
- **ISC `dhcpd.conf`** *(Phase 3)* — upload a `dhcpd.conf`. A hand-rolled
  tokeniser + walker maps `subnet` / `subnet6` → scopes, `range` /
  `range6` / `prefix6` / `pool {}` → pools, `host` → reservations (a
  global `host` attaches to the subnet whose CIDR contains its
  `fixed-address`), and `option` statements → canonical options. See
  [What a `dhcpd.conf` becomes](#what-a-dhcpdconf-becomes). ISC classifier
  expressions don't translate to SpatiumDDI's constrained class model, so
  `class` declarations are surfaced for **manual review**
  (`supported=false`) and never auto-created; `failover` / `key` / `zone` /
  `include` are listed in the "didn't import" panel.

### What a Kea file becomes

| In the file | What is stored |
|---|---|
| A shared network | one scope per member subnet. A member takes the network's `option-data`, lease times, `ddns-send-updates`, `relay` and class limit; its own value wins |
| `valid-lifetime`, `min-` / `max-valid-lifetime` at any level | the scope's lease time and limits |
| An option, by `name` or by `code` | the same option under its SpatiumDDI name. A code SpatiumDDI has no name for is kept as `code:NN` where the target group can serve it |
| A pool's `option-data` | the pool's options (address pools only) |
| `pd-pools` | prefix delegation pools, with the excluded prefix |
| `client-class` / `client-classes` on a pool | the pool's class |
| The same on a subnet or shared network | put on each of its pools, as a scope has no class limit |
| A global reservation with an address | a reservation of the subnet that holds the address, when `reservations-global` is on there |
| A DHCPv6 reservation by DUID | a reservation by DUID |
| `relay` | the scope's **Relay agents** |
| A class `DROP` that lists MAC addresses only, or a reservation in `DROP` | group-wide MAC blocks. A block the group has switched off or expired stays so, and the preview says that client is answered |

A limit that cannot be held never widens who is served:

- A pool holds one class. With a list, it is limited to one of its classes,
  and the preview names the others. When the pool, its subnet and its shared
  network allow no class in common, the pool is left out.
- A pool limited to a class with `only-in-additional-list` is left out.
- A `DROP` class with any other rule than a list of MAC addresses (a
  `template-test` among them) leaves out every pool of that family: without
  the rule, the clients it refuses would be served from them. The
  reservations are still imported, so a client the rule matches is answered
  from one. SpatiumDDI keeps the name `DROP` for its MAC blocklist, so the
  rule cannot be stored under it.
- A class list of more than 100 names is not read, and its pools are left out.
- A client whose reservation is not imported was known to Kea and is unknown
  here. The preview says so where a pool serves unknown clients only.
- An option limited to a class (`client-classes` on the option) is left out.
  Everyone keeps the general value. A device policy's own tags, in a file
  SpatiumDDI rendered, are skipped as before.
- An option with `never-send` is left out, whatever level states it.
  `never-send` on a pool, a reservation or a class cannot be held, and the
  preview says so.
- DHCPv4 `routers`, `domain-name-servers` and `domain-name` are different:
  Kea 3.2.1 sends them although they are marked `never-send`. It takes the
  first entry of the most specific level and sends its data, or an empty
  option when it has none. The import does the same: with data the option is
  imported and the preview says so; without data it is left out, and only the
  values of the levels above it are lost.
- A limit to Kea's `HA_<server>` classes on a pool is not kept: a server group
  shares its pools between its servers itself.

The preview names everything else it does not store: `always-send`, options of
another option space or written in hexadecimal (`csv-format: false`),
`next-server`, `server-hostname`, `boot-file-name`, the classes of a
reservation, identifiers other than MAC or DUID, `renew-timer`,
`rebind-timer`, `interface`, `preferred-lifetime`, other `ddns-*` settings and
any key the importer does not read. A reservation whose address is not an IP
address, is the wrong family, or lies outside its scope's subnet is dropped
with a warning, and the scope is still imported.

An imported scope takes an option of the top of the file as its own, and Kea
takes a scope's option before a class's. When a class and the top of the file
both set one option, the preview says so.

### What a `dhcpd.conf` becomes

Statements are inherited as `dhcpd` reads them: top of the file,
`shared-network`, `group`, `subnet`, `group`, `pool`, `host`, and the
innermost one wins (#6665). That covers options, `default-` / `min-` /
`max-lease-time`, `filename` (the `bootfile-name` option) and the rules below.
A `dhcp6.` option applies to the IPv6 scopes only. A pool that a shared network
keeps beside its subnets goes to the member subnet that contains its range. A
pool's own options become the pool's options.

A `host` becomes a reservation (#6666): a MAC address may write its octets with
one digit; a host in a `group` gets the group's settings as reservation
options; a DHCPv6 host is reserved by its DUID (`host-identifier option
dhcp6.client-id`); a `dhcp-client-identifier` of the form `1:<mac>` gives the
MAC. A MAC address has one reservation in a server group, so of
`fixed-address a, b` one is reserved.

Who is served (#6668) is never widened in silence:

| In the file | After the import |
|---|---|
| `deny unknown-clients`, `boot-unknown-clients off` | the pools it applies to (all of the subnet's, or the one that says it) limited to Kea's class `KNOWN` |
| pool `allow known-clients` / `deny unknown-clients` | pool limited to `KNOWN` |
| pool `allow unknown-clients` / `deny known-clients` | pool limited to `UNKNOWN` |
| pool `allow members of "c"` | pool limited to `c`; the preview says nobody gets an address from it until the group has that class |
| a pool rule that cannot be stored (`deny members of`, `deny all clients`, bootp or authenticated clients, `after`), known or unknown clients *and* a class (a pool holds one class), or rules that together allow nobody | the pool is left out, and named with its range |
| `deny booting` on a `host` (or a group around it) | a MAC block in the server group |
| `deny booting` on a subnet or higher | the scope is imported disabled |

Kea counts a client as *known* only when the scope has a reservation for it,
and such a client gets its reserved address. So a `KNOWN` pool gives an address
to nobody else, and a host without a fixed address, which `dhcpd` counted as
known, is not. The preview names those hosts.

Everything else is named on the preview, on its scope or in the warnings, with
what the clients will notice: hosts that cannot be a reservation (no fixed
address, identified only by a client identifier), `next-server` and
`server-name`, lease times of a pool or host, `authoritative`, `if` blocks,
`include`, options of your own, the `temporary` flag of a `range6` (its
addresses are given to ordinary clients) and any other statement the importer
does not read. Of many lines of one kind the first 20 are shown and the rest
counted. A string, comment or block the file leaves open is named.

Kea refuses its whole configuration for two address pools that overlap, or for
a delegated prefix that holds addresses of an address pool, so neither is
stored: the later address pool, or the delegated prefix, is left out and named.
A `temporary` range that overlaps another range, or that names one address, is
left out too.

### IPAM linkage (the DHCP-specific wrinkle)

A `DHCPScope` must bind to an IPAM `Subnet`. For each imported scope the
commit either:

- **links** to an existing IPAM subnet whose CIDR matches the scope, or
- **auto-creates** a subnet under the operator-chosen **IP space +
  block** (containment + non-overlap validated). It gets the rows New
  Subnet makes (#6663): the network and broadcast address and, when the
  scope has a `routers` option, the first router as the subnet's gateway
  with its reserved `Gateway` row. Further routers get reserved rows too.
  When the file reserves a router's address, that reservation holds it
  instead. A scope without a router leaves the subnet without a gateway.

Leave the IP space + block blank for **link-only** mode: scopes with no
matching subnet report an actionable per-scope error rather than
silently creating something. The auto-created (or linked) subnet gets
its `dhcp_server_group_id` set so IPAM reflects DHCP ownership.

A linked subnet keeps its gateway and rows. When its gateway is not the
scope's router, or the router's address is free in it, the preview and the
result say so. They also name a router that lies outside the subnet or on its
network or broadcast address, and one inside a dynamic pool.

While a scope is being written, a delete, split, merge, resize or block move of
subnets and blocks in its IP space waits (`423` after 20 s, retry). A scope
whose subnet was deleted, merged or split before the import got to it fails
with a message saying so, or is matched like any scope whose subnet does not
exist yet.

Per-scope conflict actions when the target group **already serves a
scope on the matched subnet**: **skip** (default) or **overwrite**.
Client classes are group-scoped and created once. One whose name the group
already has is not created; the preview and the result name it and say
whether its rule differs, and which pools follow the kept rule (#6672).
MAC blocks are group-scoped too: one the group has is kept and named, also when
it is switched off.

**Overwrite** keeps the scope and replaces what the file states (#6677). The
preview lists, per scope, what changes and what stays:

| Scope setting | Kea | ISC | Windows |
|---|---|---|---|
| Pools, reservations | replaced | replaced | replaced |
| Options | replaced (an option the file lacks is removed) | replaced | replaced |
| Lease time | the file's, or the source server's default | same | the server's |
| Pool options | the file's, else kept | the file's, else kept | kept |
| Minimum / maximum lease time | the file's | the file's | kept (cleared if the new lease falls outside) |
| Name | the file's `comment`, else kept | kept | the server's, else kept |
| Description | kept | kept | the server's, else kept |
| DDNS flag | the file's `ddns-send-updates`, else kept | kept | kept |
| Enabled / disabled | kept | kept | kept, unless enabling on commit |
| Relay agents | the file's `relay`, else kept | kept | kept |
| Phone and PXE profiles, tags, router advertisements, IPv6 address mode, lease cache, host-name sync, DNS drift tracking, DDNS host-name policy | kept | kept | kept |

A pool or reservation that the file states again (same range, or same address
and MAC or DUID) keeps what the source does not state: the pool's name, lease
time and options,
the reservation's description and tags. A reservation whose host name or options
the file changes is listed in the preview.

Only a Kea file states a relay address.

### Lease times, duplicate reservations

Kea refuses its whole configuration for a scope whose lease time is above its
maximum or below its minimum (#6674). `dhcpd` takes such a set and holds the
lease between the limits, so that is what is stored: the lease capped by the
maximum, then raised to the minimum. A lease without end (`-1`, `infinite`,
`4294967295`) is stored as 86400 seconds, or as the maximum or minimum when
that bounds it. A file with no lease time gets its source server's default:
43200 seconds for `dhcpd`, 7200 for Kea. The preview says each of these.

A scope holds one reservation per MAC address (or DUID) and per IP address. A further
one (a second network card on the same address, say) is not imported; the
preview and the result name it and the reservation it collides with.

### Reservations and IPAM addresses

Each imported reservation gets the IPAM address the static reservation form
would give it: status `static_dhcp`, the reservation's host name and MAC, a
link to the reservation, an audit entry, and, for a named reservation in a
subnet with a DNS zone, its A (or AAAA) and PTR records. These records are in
SpatiumDDI's zones; a server you are migrating from is not touched. The
preview says per scope how many addresses will be recorded and how many get
DNS records, and the result says how many were.

The import does not take over an address IPAM already records as something
else: another host name or MAC, status `reserved` / `deprecated` / `orphan`,
an address an integration manages, or the subnet's network or broadcast
address. That address is left exactly as it is and named in the warnings. The
reservation is still imported, and editing it later makes IPAM follow it. An
address that agrees (same MAC or none, same host name or none) is marked as
the reservation's and keeps its description, tags and custom fields.

A live reservation holds its address with or without an IPAM row: Allocate IP,
next-available, bulk allocate and the request portal will not give it out. A
row for it can still be made by hand with the reservation's MAC. The subnet
page may still draw such an address as free, and the utilisation count does
not include it.

**Imports made before this** stored the reservations without IPAM rows. No
migration adds them. Editing a reservation and saving a change (its
description is enough) creates its row and DNS records.

**Large files** take time: each reservation costs some tens of queries, so
thousands of them run for minutes (5,000 took about six on a busy
development box). The page commits **in the background** (#6152): the commit
answers at once, the page shows how far it is, and the import goes on if the
page is reloaded or closed. **Recent imports** at the top of the page lists the
last runs by anyone, with how each ended.

While a scope is being written, its subnet and DNS zone rows are locked, so a
change there (and a named address in any other subnet that uses the zone) waits
and is refused with a message naming the running import. The preview says so
for a scope of 500 reservations or more.

Each scope is one transaction: if the import stops, the scopes already written
are kept and the one being written leaves nothing. An api restart stops it; the
run then reads **failed** (at once after a normal stop, within two minutes if the
process was killed), and a new preview shows what is left. A Redis outage does
not stop an import: how it ended is written when Redis is back (tried for an
hour), and until then the run cannot be read, or reads failed with no end time.

For API clients, `POST …/{source}/commit` is unchanged and answers with the
result when done; a proxy may give up first (the bundled web server waits ten
minutes) while the commit runs on. Send `"background": true` to get **202** and
a `run_id`, then poll `GET /api/v1/dhcp/import/runs/{run_id}`
(`GET …/runs` lists the last twenty). Starting the same scopes into the same
group while they are still being imported is refused with **409**. Runs are
kept in Redis for a week; the audit log stays the durable record. Without
Redis a background commit is refused (503).

**Overwrite** of a live scope decides for each IPAM address of the old
scope's reservations (#6000, #6078). The preview lists, per scope, what will
happen to each, and the commit decides again on the state it finds:

- An address that a reservation the file does not make again had **taken
  over** from another host goes **back to that host**, with its host name,
  MAC, status, aliases and DNS records, as deleting the reservation by hand
  does (#6488, #6786). The gateway, network and broadcast addresses go back
  to being those. This does not apply where another scope on the subnet
  reserves the address: that reservation takes it, and gives it back in its
  turn.
- An address the file reserves again for the **same MAC** is **kept**: the row
  itself stays, with its aliases, custom fields and links, and takes the
  file's host name.
- So is an address with a DNS alias, OT device, BACnet/IP device, multicast
  membership, DICOM AE or E911 location binding. If the file reserves it for
  another MAC, the new reservation takes it over, and its host name and MAC
  come from the file. Otherwise, unless it goes back to an earlier host, it
  stays as an `allocated` address with no reservation.
- So is an address the file does not reserve and another scope on the subnet
  does (a subnet served by two server groups, #6079). That reservation takes
  it, with its own MAC and host name, and the DNS records follow.
- A kept address that takes a new host name from the file takes its DNS
  records and CNAME aliases with it (#6028). A file that gives it no name
  sends its CNAME aliases to the Trash. A file that names it after one of its
  own aliases leaves its DNS as it was, and the result says so.
- The exception: an address only an **E911 binding** names, which nothing
  reserves any more and no reservation had taken over, is **freed** and the
  binding deactivated (#3964).
- Any other address the file's reservations do not take over is **deleted**, with the DNS records published for it,
  and its custom fields and links. That includes an address you recorded by
  hand that an earlier import took over, so check those before overwriting
  with a trimmed file. If the file reserves it for another MAC, a new address
  row is made for that reservation.

The result, and the scope's audit entry, count what was deleted: the old
scope's pools, reservations and the IP addresses, each address named. The
addresses given back to what they were are named apart from them.

A scope in the Trash cannot be overwritten (#5815).

An Overwrite replaces the pools and reservations the scope had when the commit
began to work on it. One added while it runs is kept, and the result names it
(#6829); a pool added that way which overlaps one of the file's, or a
reservation added that way at an address or MAC the file reserves, fails the
scope, and nothing is written for it. A change to a reservation that is being
replaced waits for the import: it then answers 404, or, if the import takes
longer than the change may wait, says that an import holds the rows (#6828).

### A Windows DHCP server or a FortiGate in the target group (#7576)

These have no agent, so the commit writes each enabled scope it made or
overwrote to them, with its pools, exclusions and reservations, after the scope
is stored. An overwritten scope that is disabled is written too when the server
already has it, and the reservations the Overwrite removed are removed there.
A Windows import into the Windows server's own group does not write to Windows:
the scopes were read there.

A scope that cannot be written is left **switched off** and named in the result,
with the reason; if the server still serves what it had before, it stays on here
and the result says so. The writes run one scope at a time. A commit that is
waited for starts no write after 40 seconds, and after three failures in a row
the rest are not tried; those scopes are reported the same way. A commit with
`background: true` has no time limit.

### Whether imported scopes are enabled (#6197)

A Windows DHCP server is read live and is still serving its scopes, so a
Windows import creates them **disabled**: nothing reaches Kea until a scope
is enabled, and two servers never answer one subnet by accident. Enable each
scope once Windows has stopped answering it, or let the
[guided cutover](#windows--spatiumddi-cutover-756) do both: it expects the
imported scope to be disabled.

To enable them on commit instead, tick **Enable the imported scopes on
commit**, or send `enable_scopes: true` to
`POST /dhcp/import/windows/commit`; do that only if no client can reach both
servers. A scope that is disabled on Windows stays disabled either way. A Kea
or ISC file import keeps each new scope's state from the file, as before;
unticking the box (`enable_scopes: false`) imports them disabled.

**Into the group the Windows server is in**, each scope keeps the state it has on
Windows and the box is not offered: a scope stored as disabled there would be
switched off on Windows by its next save. `enable_scopes: false` is not used
there, and the result says why. Into the group of another Windows server, the
scopes arrive disabled as described above, since the next save of a scope
creates it on that server too.

**Overwrite** keeps the scope's enabled or disabled state. The exceptions are a
Windows import with enabling asked for, or one into the Windows server's own
group, where the scope takes the state it has on Windows: a `dhcpd.conf` or Kea
file has no such state.

### Not imported

- **Live leases** — transient, unrelated to config, and would race with
  the running daemon. They repopulate from the running daemon once a
  real Kea server is attached to the target group.
- **Kea hook libraries** (HA / host-cache / lease-cmds), **ISC
  failover** — SpatiumDDI's HA is implicit at the server-group level;
  configure it server-side post-import.
- **ISC / Kea classifier DSL** beyond the directly-modellable subset,
  **TSIG / failover keys**, **`include` files** (inline them before
  upload).

See `docs/drivers/DHCP_DRIVERS.md` § "Importing existing daemon
configs" for parser internals.

---

## NetBox → IPAM importer (#36)

A one-shot **migration** importer — *not* a continuous reconciler.
There is no `netbox_target` row, no beat sweep, and no absence-delete:
the operator live-pulls a NetBox install once, reviews the plan, and
commits it into native IPAM. (Operators who want an ongoing read-only
mirror belong on the integration shelf, not here.) The service package
is `backend/app/services/netbox_import/`; the router lives at
`/api/v1/ipam/import/netbox/`.

### What it imports

| NetBox source | → SpatiumDDI |
|---|---|
| `/api/ipam/vrfs/` | `VRF` (name / rd / import + export targets / tenant→customer) |
| `/api/tenancy/tenants/` | `Customer` (ownership FK, **not** the space boundary) |
| `/api/dcim/sites/` (+ regions) | `Site` (region is the single parent axis; site-groups fold into `tags`) |
| `/api/ipam/aggregates/` | top-level `IPBlock` |
| `/api/ipam/prefixes/` | `IPBlock` (status `container`, or a smaller prefix inside it) **or** `Subnet` (every other one) |
| `/api/ipam/ip-addresses/` | `IPAddress` (mask stripped, `dns_name` → fqdn) |
| `/api/ipam/vlans/` | `VLAN` under a synthesized router |

DCIM devices / racks / cables / interfaces, circuits, and write-back to
NetBox are **out of scope** — the `assigned_object` on an IP is read
for hostname enrichment only, never imported as its own row.

**Addresses without a subnet.** A block holds no addresses. When a prefix
becomes one because of a smaller prefix inside it, its addresses that are in
none of the smaller ones have no subnet to go to. An office `/24` with one
`/32` in it is such a prefix. An address that is in no prefix at all has none
either. The preview leaves these addresses out of the plan and says how many
there are, prefix by prefix. To import them too, make a subnet for them in
that block, or a prefix for them in NetBox, and import again.

The preview does not foresee one more case: a prefix that overlaps another
subnet that is here already, such as a `/24` over your own `/25`. The commit
refuses the prefix and names the subnet. It also refuses the addresses of the
prefix that are not in that subnet, though the preview has counted them.

### Flow — test → preview → commit

1. **Test connection.** `POST …/test-connection` probes
   `GET /api/status/`, validates the token (NetBox 4.5+ exposes a cheap
   `authentication-check`), and returns the daemon version + object
   counts so the operator confirms scale before a large pull.
2. **Preview.** `POST …/preview` live-pulls every in-scope endpoint,
   maps onto the canonical IR, and flags every entity whose key already
   exists in the target. Side-effect-free — no DB writes, no audit
   rows. Optional `filters` (vrf / tenant / status / family /
   within-include) slice a large NetBox; re-run freely while iterating.
3. **Commit.** `POST …/commit` replays the **unmodified** previewed
   plan (the UI hands the same `PreviewOut` shape straight back as
   `CommitIn.plan`, so the server is stateless between the two calls).
   Conflicts are **re-detected fresh** against current state; each
   entity writes in its **own savepoint**, so a FK / overlap error on
   entity N never rolls back 1..N-1, and the result ledger carries one
   `created` / `overwrote` / `skipped` / `failed` row per attempt. Each
   committed entity gets one `audit_log` row tagged
   `import_source=netbox`. There is **no agent wake** — NetBox seeds
   IPAM rows only and touches no DNS / DHCP config bundle.

**What the filters hold for.** Each of them holds for prefixes and IP
addresses, and so for the limit of 25,000 of the two together.

- **Within (CIDR)** takes the prefixes and addresses in that network, and
  the aggregates in it or around it.
- **Status** is one status as NetBox writes it, such as `active`.
  `container` is a status of prefixes only, `dhcp` and `slaac` are ones of
  IP addresses only. The import then has nothing of the other kind, and the
  preview says so. IP addresses that come without their prefixes need a
  subnet that is here already.
- **Tenant** goes by the tenant of each row itself. An address in NetBox
  often has none, because its prefix has one. Such addresses are left out,
  and the preview says how many there are in the tenant's prefixes. For a
  tenant with very many VRFs or prefixes it counts a part, and says "At least".

### Space strategy — `per_vrf` vs `single`

The crux decision is which IP space each prefix / address lands in:

- **`per_vrf`** (default) — synthesise one `IPSpace` per NetBox VRF
  (named after the VRF), plus a **Global** space for everything with no
  VRF. Each block / subnet / address resolves its space from its VRF.
- **`single`** — collapse every imported row into one operator-chosen
  `target_space_id`; no `ImportedSpace` rows are synthesised. The
  preview **warns** and the commit **422s** if `target_space_id` is
  missing under this strategy.

**VRFs of one name.** NetBox asks only the route distinguisher (RD) of a
VRF to be unique, so every tenant may have its own `MGMT`. SpatiumDDI
tells VRFs and IP spaces apart by name. The oldest of such VRFs (the
lowest NetBox id) keeps the name. Each of the others gets its RD behind
it, `MGMT (65010:2)`, or without an RD its id, `MGMT (NetBox id 9)`, for
the VRF and for its IP space. The same goes for a VRF whose name another
VRF has here already, for example from the import of another tenant.
`Global` is the IP space for what is in no VRF, so a VRF of that name
gets an IP space such as `Global (65010:9)`. The preview says so in its
warnings, and lists the IP spaces as they will be called.

A second import finds a VRF by its RD, else by its name, and its IP space
by the name and the link to that VRF. What it does with something that was
changed since the last import:

- **A VRF that was renamed here** is found by its RD. Without one it is
  found by its IP space, as long as that has the old name, and by its id in
  NetBox. Nothing comes twice.
- **A VRF that has another RD here than in NetBox** is taken for a new one,
  and its networks come again under a longer name. That is right for two
  VRFs, and wrong when the RD was corrected on one side. So the preview
  lists such VRFs with both RDs. If it is one VRF, give it the right RD on
  both sides and preview again.
- **An IP space that was linked to another VRF here** is left alone. The
  networks go into a new one, and the preview says so. When neither an RD nor
  an id tells that VRF apart from the one in NetBox, the preview also says
  what to do if the networks belong in the IP space that is here: take its
  link off for the import.
- **An IP space that was renamed here** is made again. Rename one only after
  the last import.

**Two NetBox installs, or one that was set up anew.** Every NetBox counts its
ids from 1. Two installs can have a VRF of one name and one id. When one of
the two has no RD, they are taken for one VRF, and the preview does not warn
of it. A NetBox that was set up anew has other ids for the same VRFs. Those
without an RD are taken for new ones then, and their networks come again. So
give such VRFs an RD, in NetBox and here, before you import from the second
NetBox or from the new one.

Where neither an RD nor an id can tell, a VRF is taken for the one of its
name. The preview lists those too, with what to do first when one of them is
another VRF.

A plan in which a name has gone to another VRF since the preview is refused
(422): preview again. When that happens during the commit, because two people
import at the same time, that VRF fails with its IP space and its networks,
and the next preview gives it a name of its own.

With the tenant filter, a VRF that is not the tenant's comes along when a
prefix or an address of the tenant is in it.

**After an import with an older release** that joined two VRFs of one name,
import again: the second one gets its own VRF, IP space, subnets and hosts.
An import deletes nothing, so look for these and put them right by hand:

- The IP space that the two shared. It still has the subnets, blocks and
  hosts of both. Delete those of the VRF that has a new one now.
- The networks of a VRF called `Global`. They stay in the IP space `Global`,
  and come a second time in that VRF's own. `Global` also stays linked to
  the VRF: take the link off.
- After an import with the tenant filter, networks in `Global` that belong
  to a VRF which is not the tenant's. They come again in that VRF's IP space.
- phpIPAM: a section that has only the second VRF, and the second of two VRFs
  that have one RD. The IP space stays linked to the first VRF, so link it to
  the second.

### Provenance + idempotent re-run

Every created (or overwritten) row is stamped `import_source="netbox"`
+ `imported_at` + the NetBox primary key (`netbox_id`, carried in
`custom_fields` for rows that have a custom-fields column, or `tags`
for those that don't — `Site` / `VLAN`). On a re-run a row is matched by
its own key (block / subnet by space + CIDR, address by subnet + address,
VRF by RD or name), not by `netbox_id`, so a second commit re-detects
conflicts against the live DB and defaults every conflicting entity to
**skip** — a double-"Commit" never duplicates or tramples. To
intentionally refresh, set the entity's per-conflict action to
**overwrite**. A skipped row is left untouched; an overwritten one, hand
made or not, is stamped as imported.

**What overwrite takes over** on a block or a subnet: the description and
name, customer, site, subnet role and custom fields, and for a NetBox subnet
its status. NetBox tags are not imported. A field the source leaves empty
keeps the value here, and a subnet keeps a VLAN it is linked to; one that has
only a VLAN tag gets the source's VLAN and its tag. An address takes status, role, name,
description and custom fields, and a MAC only where it has none.
A block or subnet that an integration mirrors is left as it is and reported as
skipped; an address that one mirrors is overwritten, and the integration's sync
then keeps your values. A block or subnet name is the source's description cut to
255 characters; the description keeps the whole text, and the result warns.

An imported subnet's total is its usable size, as for one made by hand. An
address the source holds on an IPv4 network or broadcast address is imported
and counts as used, so such a subnet can read over 100%.

### Connection + token

The NetBox `base_url` + API `token` (v1 `Token` or v2 `Bearer nbt_…`,
auto-detected) are supplied **in the request body** on every call and
**read once — never persisted**. The token should be read-only on the
NetBox side; an advisory SSRF guard logs the resolved target IP (a
co-located / LAN NetBox is a legitimate source, so it is not
hard-blocked). The surface is superadmin-only; the feature module
`ipam.import.netbox` is **default-on** (importers are default-on for
discovery per non-negotiable #13/#14 — only continuous integration
*mirrors* default off).

---

## phpIPAM → IPAM importer (#4734)

The NetBox importer's sibling for phpIPAM, and the same kind of tool: a
one-shot **migration**, no `phpipam_target` row, no beat sweep, no
absence-delete. It reads a live phpIPAM through its REST API and builds
native IPAM rows through the **same canonical IR and the same commit
pipeline** as the NetBox importer, so preview, conflict handling,
audit, provenance and re-run behave identically. The reader is
`backend/app/services/phpipam_import/`; the router is
`/api/v1/ipam/import/phpipam/`; the feature module is
`ipam.import.phpipam` (default-on, like the other day-one importers).
There is no UI page yet — drive it through the REST API or the Copilot
tools (`find_phpipam_import_preview`, `propose_commit_phpipam_import`).
TeemIP is out of scope.

### What it imports

| phpIPAM source | → SpatiumDDI |
|---|---|
| `/sections/` | `IPSpace`, one per section (see *Spaces* below) |
| `/vrf/` | `VRF` (name / rd / description) |
| `/sections/{id}/subnets/` | `IPBlock` (a subnet that encloses another) **or** `Subnet` (a leaf); folders are skipped |
| `/subnets/{id}/addresses/` | `IPAddress`: hostname + FQDN, description (+ note), MAC, `is_gateway` → role `gateway`, state → status |
| `/vlan/` | `VLAN` under a synthesized router; a subnet's `vlanId` links to it |
| `/{subnets,addresses}/custom_fields/` | `CustomFieldDefinition` (typed: text / number / boolean / date / select) plus the values on each row |

Address **state** goes through the `/tools/tags/` table: *Reserved* →
`reserved`, a deprecated / decommissioned tag → `deprecated`, anything
else (Used, Offline, DHCP, custom) → `allocated`. The integration-owned
`dhcp` status is never produced. The source's own state name, the
owner and a MAC that is not a MAC are kept in `custom_fields`
(`phpipam_state`, `phpipam_owner`, `phpipam_mac`).

### Spaces

- **`per_section`** (default) — one `IPSpace` per phpIPAM section.
  An `IPSpace` has one VRF, so a section whose subnets sit in more than
  one VRF (or in a VRF and out of any) is split: the VRF-less subnets
  stay in `<section>`, the others go to `<section> / <vrf>`, which links
  that VRF. Overlapping CIDRs in different VRFs therefore stay apart.
  Two VRFs of one name are told apart as in the NetBox importer:
  `<section> / MGMT` and `<section> / MGMT (65010:2)`. At the next import
  each keeps its IP space, also when the other one was deleted or renamed
  in phpIPAM. A VRF without an RD that has another id than last time is
  taken for a new one, and its networks come again. Two VRFs with one RD,
  which phpIPAM allows, are two VRFs here as well.
  Nested sections are flattened (the preview says how many).
- **`single`** — everything into one operator-chosen `target_space_id`.
  Preview warns, and commit refuses with 422, when it is missing.

### What does not map (the preview says so)

Folders; nested-section parentage; VLAN domains (VLANs from every
domain go under one router, so a VID used in two domains is imported
once); VLAN and VRF custom fields (SpatiumDDI has no custom fields on
those rows); devices, locations, circuits, NAT, scan / ping / DNS
settings; an address in a container subnet that falls in none of its
leaf subnets; a duplicate CIDR in one space; a VID outside 1–4094.
Each lands in `warnings` rather than being dropped silently.

### Flow, safety and idempotency

1. **Test connection** (`POST …/test-connection`) authenticates and
   returns the section / VRF / VLAN counts.
2. **Preview** (`POST …/preview`) pulls, maps and flags conflicts.
   **It never writes** and writes no audit row. `filters`
   (`section_ids`, `family`, `within_include`) slice a large install.
3. **Commit** (`POST …/commit`) takes the unmodified preview as `plan`.
   Conflicts are re-detected against current state and **default to
   skip**; `overwrite` is chosen per conflict key and never replaces a
   custom-field definition. A block or subnet takes what *What overwrite
   takes over* above lists (phpIPAM has no subnet status, so it is kept).
   Each entity writes in its own savepoint with
   one audit row (`import_source=phpipam`, `phpipam_id`). A re-run is a
   no-op. A plan stamped `netbox` is refused by this endpoint (400) and
   the reverse.

Every created row carries `import_source="phpipam"`, `imported_at`, and
the phpIPAM id in `custom_fields["phpipam_id"]` (the IR field is still
called `netbox_id`, the #36 wire name).

**Trash.** Nothing is imported into, or parented under, a space, block
or subnet in the Trash, and a trashed row is neither a conflict nor a
match: the import creates a fresh live row beside it. A `target_space_id`
in the Trash is refused (422).

### Connection and credentials

`base_url` (the site root; `/api` and `/api/<app_id>` are stripped),
`app_id`, and **either** the API app's `token` (the *SSL with app code
token* security mode) **or** `username` + `password` (exchanged once for
a session token) travel in the request body, are used for that request
and are **never stored, logged or echoed**. The phpIPAM API must have
`mod_rewrite` enabled (`/api/<app_id>/…` URLs). **TLS is verified;**
`verify_tls=false` is an explicit opt-out that logs a warning on every
connect. A redirect is never followed, so the credential cannot be
sent to another host. phpIPAM has no pagination, so a pull is bounded
by a 64 MiB response cap, the 25 000 prefix + address ceiling, and a
per-subnet address pull; over the ceiling the preview refuses and asks
for a narrower filter. The surface is superadmin-only; the URL is
operator-typed and documented in `docs/PRIVACY.md` (off until you run a
preview). An advisory SSRF guard logs the resolved address.

---

## Commercial DDI live mirror — rehearse a cutover (#4729)

The importers above take a snapshot; a snapshot of a busy estate is out of date
before the cutover is rehearsed on it. The **DDI mirror** keeps a read-only copy
of a commercial DDI estate current, so the rehearsal runs against what the old
system is serving *now*. It is migration tooling, behind the
`migration.ddi_mirror` feature module (**ships disabled**), at **Configuration
→ Import → DDI mirror** (`/api/v1/migration/ddi-mirror/…`). Writes are
superadmin-only; reads need `read` on `ddi_mirror_target`.

**Vendors.** **Infoblox NIOS (WAPI)** is built. BlueCat and EfficientIP are
named in the API (`GET /vendors`) and refused with a clear 422 until they land:
each is one provider module implementing `DDIProvider`
(`backend/app/services/ddi_mirror/base.py`) plus one line in `registry.py`;
the store, reconciler, rehearsal, API, UI and Copilot tools are vendor-neutral.

**What is mirrored** (IPv4): network views' networks and containers, DHCP
ranges, fixed addresses, host / A / PTR records, authoritative zones and DNS
views. Not mirrored yet: IPv6 objects, CNAME / MX / TXT / SRV and other record
types, DHCP options beyond the network's own, leases, members / grid topology.

**Where it goes.** Into its own tables (`ddi_mirror_target`,
`ddi_mirror_object`), keyed `(target, kind, source object ref)` so a repeated
pull updates rather than duplicates and removes what vanished. It never writes
live IPAM, DNS or DHCP, and never writes to the source (only `GET` is sent).
Deleting a target deletes its mirror and nothing else.

**Safe by default.** The password is Fernet-encrypted at rest and never
returned; changing the URL or username, turning TLS verification off, or
changing the CA bundle requires re-entering it. TLS is verified
(optionally against a pasted CA bundle); turning verification off is an explicit
per-source setting. Pulls are paged (`page_size` 50–1000), one request at a
time with a short pause between pages, a 30 s request timeout, a per-kind object
cap, and `Retry-After` is honoured on HTTP 429. The sync interval defaults to
15 minutes (minimum 60 s). The connection is to the one URL you enter and is
listed in [PRIVACY](../PRIVACY.md).

**Failure handling.** A bad credential stops the run (error shown on the source,
an error audit row, and the Integrations dashboard). A single object type that
cannot be read is reported and its mirrored rows are kept, never swept on the
strength of an incomplete pull. Each run stores a report: per-kind counts and
the objects that could not be mapped.

**The rehearsal** (`GET …/targets/{id}/rehearsal`) compares the mirror with the
live, non-Trashed rows and reports, per object, what an import would do:
`create`, `exists` or `differs` (with the differences spelled out). Containers
match IPAM blocks by CIDR, networks match subnets (a different name or
description is a difference), ranges match DHCP pools, fixed addresses match IP
addresses (MAC / hostname differences), zones and views match by name, and
host / A / PTR records match DNS records. It is computed on request, changes
nothing, and is the input to the parity and parallel-run checks of the Windows
cutover flow when the source is another estate. It does **not** promote
anything: promotion into live IPAM / DNS / DHCP is a deliberate later step, not
part of this feature.

---

## Windows → SpatiumDDI cutover (#756)

The importers land a *copy* of the Windows estate. They prove nothing
about what happens next: the Windows server is still running, still
authoritative, and still the thing clients actually talk to. This
surface is the other half — verify the two sides agree, run them in
parallel, perform the switch, and track the decommission.

It is emphatically not a fifth importer. It creates no zones, scopes,
pools or records. Its only writes are TTL reductions on a zone
SpatiumDDI already owns, reservations synthesised from live Windows
leases, and the `is_active` flag on a managed scope.

Behind the `migration.cutover` feature module, which ships **disabled**
(Features & Integrations, group **Tools**) — unlike the three importers, which
stay on because a fresh install is exactly when an estate gets imported. A
cutover is the far end of that journey: it happens after a parity check and a
parallel run, only on installs leaving Windows
([#1069](https://github.com/spatiumnorth/spatiumddi/issues/1069)). Router at
`/api/v1/migration/cutover`,
**superadmin on every endpoint**. That matches the three importers, on
the grounds that a cutover is strictly more dangerous than an import —
inventing a grantable permission for it would be a *weaker* posture
than the surface it extends. Four MCP tools ship with it:
`find_cutover_plans`, `find_cutover_plan_status` and
`count_cutover_blockers` (DB-only, default-enabled) plus
`find_cutover_parity_check`, which is default-**off** because it runs a
live WinRM pull.

### The plan

The unit of work is a **plan**: a name, a source Windows DNS and/or
DHCP server, a target DNS and/or DHCP server group, and a list of
**items**. One item is one zone or one scope
(`kind = dns_zone | dhcp_scope`). Items are independent — they can be
cut over on different days, and each one rolls back on its own. There
is no big-bang step anywhere.

`POST …/plans/{id}/discover` live-pulls both source servers and hands
back pickable candidates already matched against the target group
(zones by name with the trailing dot and case normalised away, scopes
by canonical subnet CIDR) with their readiness blockers pre-computed,
so nobody types a zone name. The two halves are independent: a WinRM
failure on the DHCP side is reported as an `error` string on that side
while the DNS candidates still come back.

A zone or scope that is imported or created after its item was added is
linked by running Discover again: every item without a target (or whose
target is gone) takes the match in the plan's target group, the answer
names them in `linked`, and the plan's timeline records it. An item that
is not cut over yet starts over from `pending`, without the TTL snapshot,
lease handover or parity report of an earlier target. `POST …/items` with
a `zone_id` / `scope_id` does the same for one item.

Every mutating endpoint writes an `audit_log` row *and* a per-plan
timeline event (`GET …/events`) — the audit row is the compliance
record, the timeline is the operator's narrative of what was done to
this plan and by whom. `GET …/runbook` renders the whole plan as
markdown for a change ticket, built from persisted state so it does
not re-pull the source.

Plan status walks `draft` → `verifying` → `parallel` → `cutting_over`
→ `completed`, with `rolled_back` and `abandoned` as terminal states.
Item stage walks `pending` → `parity_checked` → `preflight_done` →
`cut_over` / `rolled_back`.

### Phase 1 — parity

*Do we answer the same as Windows does right now?*

`POST …/items/{id}/parity` runs one item; `POST …/plans/{id}/parity`
runs every item on the plan. The fan-out is **sequential** on purpose:
one `AsyncSession` cannot serve concurrent operations, and every parity
computation reads from the DB before it touches the wire. A slow
Windows box makes the request slow; it does not corrupt the session.
Each report is persisted onto the item and refreshes its blockers.

**DNS** diffs the live `pull_zone_records` result against the zone's
`DNSRecord` rows. Identity and value normalisation are reused verbatim
from `app.services.dns.pull_from_server._key`, so relative-vs-FQDN
storage and TTL-only noise never register as failures. Records bucket
on `(name, type)` **first**, which is the delta over the #61 drift
report: a changed record surfaces as one difference rather than the
missing+extra pair keying on `(name, type, value)` produces. TTLs are
the pre-flight's business, not parity's.

**DHCP** diffs `get_scopes()` against the managed scope — lease time,
the pool set as `(start, end, type)` triples, reservations keyed by
MAC, and options by canonical name. The Windows side is what a client of
the scope gets: the scope's own options over the server's (**Server
Options**), so a server option missing here is a difference. The subnet's
domain name counts as option 15 for a Kea target, which serves it. If the
server options cannot be read, the report is `unverified`. Options in
policies, on reservations, or for a vendor or user class are not compared,
and the report says so. A DHCP report stored by an earlier release
compared scope options only and has to be run again before the switch.
Activation posture is
reported as a *warning*, never as a difference: through the parallel
run the two sides are deliberately never both active, so a mismatch
there is the expected posture, and recording it as a difference would
make "in parity" structurally unreachable.

Every difference is classified by *why* the two sides differ, because
during a migration that is the decision, not the fact that they do:

| Classification | What it means |
|---|---|
| `in_sync` | Both sides hold the same record or fact. Carried as the report's `in_sync` **count**, not as a difference row. |
| `value_mismatch` | Same `(name, type)` on both sides, different data. One difference, not an add plus a remove — "the value changed" is a different decision from "a record appeared". |
| `drifted_since_import` | Windows has it, SpatiumDDI doesn't, **and** the SpatiumDDI object carries import provenance. It came across once and Windows has moved on since; re-import or add it here. |
| `never_imported` | Windows has it, SpatiumDDI doesn't, and there is no import provenance. Nothing drifted — it was simply never brought across. |
| `intentionally_diverged` | SpatiumDDI has it, Windows doesn't. Almost always an operator addition made after the import; it starts being served at cutover. Surfaced, never auto-reconciled. |

Report `status` is one of `ok`, `unmatched` (the object exists on one
side only, so there is nothing to diff), `error` (the pull failed — a
per-item failure never raises, so one dead host cannot take down a
whole-plan run), or `unverified`. That last status, and the
`not_compared` counter beside it, both exist because the *reader* can
be wrong about the source — and saying so beats guessing.

**`not_compared` — records the reader physically cannot see.** The
Windows DNS driver picks its read path from whether the server has
WinRM credentials, and the two paths are blind to different things.
Path B (`Get-DnsServerResourceRecord`) maps only the types in
`_PULL_RECORD_TYPES`; anything else reaches the parser as a raw
`.ToString()` it refuses to guess at, so a CAA / TLSA / SSHFP / NAPTR /
LOC row held here would read as "Windows does not have it" purely
because the PowerShell walker cannot emit it. Path A (AXFR) has no
type allowlist but strips DNSSEC artefacts. Both drop the SOA and the
apex NS set, which SpatiumDDI models as zone-level fields rather than
as records. Those rows are counted into `not_compared` and surfaced as
a warning instead of falling out as `intentionally_diverged` — a
difference there says something about the reader, not about the two
servers, and chasing it means "fixing" records that are already
correct on both sides. A record Windows serves that the read cannot
carry, with nothing under that name and type in SpatiumDDI, is reported
as a difference: it stops answering at cutover (#6160).

**`unverified` — the pull returned, and the answer cannot be trusted.**
`WindowsDNSDriver._parse_records` logs a warning and returns an **empty
list** when the PowerShell output does not parse, which is
byte-identical to a genuinely empty zone. So a pull that comes back
with no records at all while SpatiumDDI holds some gets
`status="unverified"` rather than reporting every row as
SpatiumDDI-only: calling that "everything diverged" would be actively
misleading, and calling it "in parity" would be dangerous. Readiness
treats `unverified` exactly like never-checked — a hard block.

### Phase 2 — parallel run (shadow queries)

Parity proves the two *configurations* agree. That is necessary and not
sufficient: a zone can be byte-identical in the database and still
answer differently on the wire — a view that matches on the control
plane's source address, a stale zone file an agent never reloaded, a
name served from a forwarder rather than from the zone.

`POST …/items/{id}/shadow` (DNS items only; a DHCP item 422s) replays a
sample of real questions at the Windows source **and** at every
enabled, queryable server in the target group, then compares the
answers.

Names come from the BIND9 query log (`dns_query_log_entry`, scoped to
the zone's own group, over a 24 h window matching what
`prune_log_entries` retains). Those are questions clients actually
asked, and that is what makes this a *shadow* run rather than a second
look at our own rows. When the log is empty — query logging off, or the
managed side not receiving traffic yet — it falls back to the zone's
`DNSRecord` names. `sample_source` on the report says which, and it
matters: parity demonstrated against production traffic is a
materially stronger claim than parity against the rows being tested.
The fallback also emits a warning telling the operator to enable query
logging and re-run during the parallel window.

Mechanics worth knowing:

- Queries go to an **IP literal**; hostnames are resolved first. Every
  low-level dnspython entry point resolves the nameserver itself and
  raises a bare, message-less `ValueError` for anything that is not an
  address — one of the two reasons #61's drift report failed 100% of the
  time against hostname-addressed servers (the other was the unsigned
  transfer, #734).
- Recursion is disabled (RD=0). Both sides are supposed to be
  authoritative, and letting either recurse would let a cached answer
  from somewhere else stand in for the server under test.
- Answers compare as sorted, de-duplicated, lower-cased,
  trailing-dot-stripped sets — RRset order is not meaningful on the
  wire, and round-robin makes it actively unstable.
- Sample size 1–200 (default 25), 3 s per query, at most 8 in flight.
- Cloud-hosted DNS drivers are skipped with a warning: their `host` is
  a display label reached over a provider API, not a resolver.

Per-sample verdicts are `match`, `mismatch`, `source_error` and
`target_error`. A target that could not be reached outranks a mismatch
that was seen — the comparison is incomplete, and reporting it as a
clean mismatch would understate how much is still unknown.

### Readiness blockers — and the GSS-TSIG refusal

Every reason an item is not ready is a **blocker** with a stable code
and one of two severities. `warn` is advisory and can be acknowledged
by passing `force=true`; `block` refuses the cutover outright and
**cannot be forced, ever**. Unacknowledged warnings also refuse, so
`force` is an explicit "I have read these" rather than a bypass.

Blockers are re-derived against **live** source state at the moment of
the switch, not read from the last parity run. A report from twenty
minutes ago is a claim about the past, and the whole guard is worthless
if an operator can flip a zone on Windows afterwards and still be
allowed through.

> **The one that matters is `ad_secure_dynamic_update`.** A Windows
> zone set to Active Directory **"Secure only"** dynamic updates
> accepts registrations exclusively over GSS-TSIG. SpatiumDDI does not
> implement GSS-TSIG (#444), so the moment that zone is served from
> here instead, every domain controller and domain-joined client
> silently fails to register — no error the operator will see, just an
> Active Directory that stops resolving itself. That is the difference
> between a DNS migration and a domain outage, so it is a hard block
> and there is no flag anywhere that turns it off. Fix it on the
> Windows side (set the zone to "Nonsecure and secure"), or leave that
> zone on Windows and migrate the rest.

The detection **fails closed**. Windows' `DynamicUpdate` arrives from
`ConvertTo-Json` either as a string (`None` / `NonsecureAndSecure` /
`Secure`) or as the raw enum integer (`0` / `1` / `2`), depending on
the build, and both shapes are decoded — case-insensitively, and with
punctuation squashed. An **AD-integrated** zone whose mode cannot be
interpreted at all is treated as `Secure` and blocked, because "we
could not tell" must not read as "it is fine".

The rest, in brief. Blocking: no source server; the source zone /
scope could not be read (so it is unverified — the message is rewritten
to name the transport error when that is what happened); no target zone
/ scope linked; the target group has no servers; the source DHCP server is
itself a member of the target group (writing the scope there would switch it
on again, #7574); parity never verified or not trustworthy; and `managed_scope_active`, which refuses a DHCP
item whose managed scope is already active while Windows is still
serving — the parallel run must be structurally unreachable to clients.
With the Windows scope already inactive it is a warning instead (see
Phase 3c).
Warnings: parity differences, a missing reverse zone, nonsecure dynamic
updates, an AD-integrated source zone, a view-scoped target zone, an
already-inactive source scope, and a pending lease handover.

### Phase 3a — TTL pre-flight (DNS)

The DNS switch is a delegation or forwarder change made outside
SpatiumDDI, so its blast radius is governed entirely by how long
resolvers keep serving the old answers — the TTL. A zone sitting on the
common 3600 default means a bad cutover stays visible for an hour after
it is reverted; lowered to 300 well ahead of the window, the same
mistake clears in five minutes. Nothing else in the cutover buys as
much safety for as little effort.

`POST …/items/{id}/ttl-preflight/preview` describes the change;
`…/commit` applies it; `…/restore` puts it back. `target_ttl` is
bounded 30–86400 s (default 300) — the ceiling exists so an operator
cannot quietly *raise* every TTL in the zone through a screen labelled
"lower TTLs".

Commit snapshots the zone SOA (`ttl` / `minimum` / `refresh` / `retry`)
and **every** record's TTL into `cutover_item.ttl_snapshot`, then
lowers `zone.ttl`, `zone.minimum` and every record above the target.
Records with `ttl IS NULL` inherit the zone TTL, so they are given an
explicit value and snapshotted as `null` — that is what lets a restore
put the *inheritance* back rather than pinning them to whatever the
zone default happened to be. Changes ride the ordinary record pipeline:
one `bump_zone_serial` for the whole batch, then
`enqueue_record_ops_batch`. The snapshot is written **once**; a second
apply at a lower target still lowers TTLs but keeps the pristine
snapshot, so a restore always returns the true pre-migration values.

> **SpatiumDDI does not lower the TTLs on the Windows side, and that is
> deliberate** — even though those are the values resolvers are
> actually caching today, and therefore the ones that matter. Record
> writes to a Windows DNS server without credentials ride RFC 2136, where "change the TTL"
> is expressed as a **delete of the rrset followed by an add**, and
> SpatiumDDI will not issue an unattended delete against a zone that is
> still live and authoritative for production. The WinRM Path B
> alternative is no better here: it is a clone-and-`Set` per record
> against that same live zone. So the preview and commit responses both
> carry `source_side_instructions` — a copy-pasteable PowerShell block
> for the operator to run there — and the runbook repeats it. **A TTL
> drop applied to only one side is worse than none at all**: it looks
> done and buys nothing, which is why the instructions are part of
> every response rather than an optional extra.

The Windows script writes each record's old TTL to a file under
`%ProgramData%\SpatiumDDI` on the machine that runs it, before it
changes anything. The way back is a second script
(`source_side_restore_instructions`) that reads that file, so it does
not depend on the TTL a record has now. A value already in the file is
never replaced: a second run, or one that stopped half way, keeps the
first values. After a full restore the file is renamed, and running the
restore again changes nothing. Both scripts are for Windows PowerShell
5.1, and each is pasted as one block.

It leaves two kinds of record alone: those Windows makes itself to sign
a zone, and dynamically registered ones, because setting a TTL turns such
a record into a static one that is never scavenged again. For the second
kind it prints how many there are and their longest TTL: resolvers can
hold those answers that long after the switch.

Both sides then need waiting out. The Windows script prints how long:
the longest TTL that Windows handed out for the zone. SpatiumDDI's copy
can hold other values, so its own warning speaks for its side only. The
drop has to happen at least that long before the window.

### Phase 3b — DHCP lease handover

The DHCP importer deliberately skips live leases (see "Not imported"
above) — they are transient state, and an importer that invented
reservations out of them would be lying about operator intent. A
cutover is the one moment where that trade flips.

At the instant the managed scope starts answering, **Kea's lease
database is empty**. The first client to renew is handed a fresh
address out of the pool while it is still using, and still answering
on, the one Windows gave it. On a busy subnet a naive switch is
therefore a wave of duplicate-address complaints during the exact
window an operator is least able to absorb them.

`POST …/items/{id}/lease-handover/preview` reads the live leases of the
item's Windows scope, and of no other (`get_scope_leases` already filters
to the states Windows considers live), and classifies every one; `…/commit` writes the `create`
entries as `DHCPStaticAssignment` rows on the managed scope, so a
renewing client is offered **the address it already holds**. Same
stateless preview → commit contract as the importers: the plan comes
back from the client, and every entry is re-classified against live DB
state on the way in.

- `create` — becomes a reservation.
- `skip` — outside the managed scope's subnet, or already reserved with that
  address. A lease outside the
  subnet means the Windows scope is wider than the subnet: that client gets
  no reservation, and both the preview and the commit warn about it.
  A lease whose client id is not a MAC gets no reservation either, and the
  preview does not list it yet
  ([#6194](https://github.com/spatiumnorth/spatiumddi/issues/6194)).

  A scope with no live lease previews empty; committing that empty plan still
  records the handover.
- `conflict` — the MAC is already reserved to a *different* address on
  this scope, or the address is already reserved to a different MAC.
  Never overwritten; resolve those by hand.

Rows are stamped `import_source="windows_cutover"` + `imported_at`,
which is distinct from the importer's `windows_dhcp` on purpose: these
were synthesised from *leases* at cutover, not read from the server's
config, and an operator who later wants the addresses back in the
dynamic pool can find and drop exactly this set. Each row is written in
its **own savepoint** together with its IPAM mirror, so one failure
fails exactly one entry — the same ledger idiom the importers use — and
the rollup lands on `cutover_item.lease_handover`.

**A Windows DHCP server or a FortiGate in the target group** has no agent, so
the commit also writes the managed scope to it, with its exclusions and every
reservation (#7574). The scope stays switched on or off as that server has it,
and a server that did not have it gets it switched off. A reservation the
server refuses is reported `failed` and is not stored here; when the server
cannot be written at all, none is stored.

### Phase 3c — the switch, and rollback

`POST …/items/{id}/cutover` re-evaluates blockers first and returns
**409** with the blocker list when it refuses (409 rather than 422:
the request is well-formed, the *state* is what refuses it).

**DHCP is a real switch, and the order is the entire point.** The
Windows scope is deactivated **first**
(`Set-DhcpServerv4Scope -State InActive` over WinRM), and only then is
the managed scope activated. Between the two steps the subnet has *no*
DHCP server, which costs renewing clients nothing — they hold their
lease until half its lifetime elapses — and lasts about one WinRM
round-trip (a Windows or FortiGate target takes one write more). The reverse order would leave **both** servers answering
the same subnet, which hands two clients the same address within
seconds. If activating the managed scope then fails, the Windows scope
is put back (best-effort, logged); if that compensation also fails, the
log says in so many words that the subnet may currently have no active
DHCP server.

**A Windows DHCP server or a FortiGate in the target group is written at both
presses** (#7574). Cut over reads it before Windows is deactivated, and refuses
with nothing changed when it cannot be read. It then writes the whole scope. If
that fails, the new server is switched off and read back, and only then is the
Windows scope activated again; if it cannot be confirmed off, the Windows scope
stays off and the answer says which server stands how. Roll back switches the
new server off first and activates the Windows scope only once it reads off.
While it cannot be read, Roll back is refused: switch the scope off there, or
take a server that is gone for good out of the group.

The item's stage, its time and the timeline entry are stored with the
switch. When Windows does not change its scope (access denied, service
stopped, host not answering), the answer is **502** with what Windows
said and which side serves now, the timeline and the audit log record
the failed attempt, and the item keeps its stage. On the way back the
item reads `rolled_back` only after Windows has activated its scope. One
DHCP scope takes one switch or way back at a time: a second request gets
**409** while the first runs.

A way back that fails puts the SpatiumDDI scope on again unless Windows
reads active. If Windows cannot be read at all and the SpatiumDDI scope
was serving, it is activated all the same, and the answer says to make
sure that the Windows scope is not active too: a change whose answer was
lost may have applied, and then both are answering. If the SpatiumDDI
scope was already off (after an interrupted way back) and Windows cannot
be read, or the group has a Windows or FortiGate server of its own, it stays off and the answer says that the subnet may have no
active DHCP server.

SpatiumDDI 1.1.0 and 1.1.1 switched a DHCP scope without storing the
stage. Such an item still reads `parity_checked` or `preflight_done`
while SpatiumDDI serves. **Do not deactivate the SpatiumDDI scope.** Run
the parity check again, then **Cut over** and acknowledge the warnings:
with Windows already inactive this changes neither server and records
the switch, with the time of this second press.

**DNS is not switched here at all**, because there is no server-side
flag SpatiumDDI owns: which server answers for a zone is decided by the
delegation at the parent (or by what the resolvers forward to), and
both live outside SpatiumDDI. So the DNS path stamps the transition,
returns the operator instructions — repoint the delegation, repoint
conditional forwarders and stub zones, update DHCP option 6, leave the
Windows zone serving as the fallback — and **never touches the Windows
zone**. Deleting or disabling it before the delegation has actually
moved removes the thing that is still serving.

`POST …/items/{id}/rollback` reverses it. DHCP: deactivate the managed
scope, re-activate the Windows one — the mirror image of the cutover
ordering, with its own compensation. DNS: restore the TTL snapshot and
return the revert instructions.

A DHCP way back is not invisible to clients. A device that got its
address after the switch is unknown to Windows, which has the address as
free; so is, once its Windows lease has run out, a device that the lease
handover reserved on the SpatiumDDI scope. The answer lists them in
`clients_to_check`: every active SpatiumDDI
lease of the scope for which Windows has no lease or reservation with the
same address and MAC, or all of them when Windows cannot be read, or
not within 45 seconds. The plan's timeline in the console lists them
too. For
each, renew its address on the device, or reserve it on Windows after
checking that nobody else has it by now.

Rollback deliberately does **not**
re-evaluate blockers — it is the escape hatch, and gating it on
readiness would mean the state that made the switch go wrong is also
the state that stops you undoing it.

Both cutover and rollback return `recovery_estimate_seconds`, so the
recovery-time expectation is a number rather than a hope: the zone's
current TTL for DNS (which is exactly what the pre-flight exists to
shrink — cutting over without it earns a warning saying a rollback will
propagate at the zone's full TTL), and the scope's lease time for DHCP,
on the way back too.
The generated runbook states the same figure in prose per item, derived
from that item's real pre-flight TTL or lease time, and says so
explicitly when it is falling back to an assumed default.

### Phase 4 — decommission checklist

The switch is the visible part of a migration; the decommission is the
part that bites weeks later. A Windows DNS server left running with
scavenging on quietly deletes the fallback copy of the zone. A DHCP
server left *authorized in Active Directory* starts answering again the
first time it is patched and rebooted, racing the managed scope for the
same subnet. A conditional forwarder on one resolver in one branch
office keeps a whole site resolving from a box everybody believes is
retired.

None of that is discoverable from the cutover state, so it is a
checklist. `GET …/plans/{id}/checklist` seeds it on first read from a
static catalog and returns it; `PATCH …/checklist/{key}` ticks an item
or annotates it. Fifteen entries across four categories — `ad`, `dns`,
`dhcp`, `general` — covering DC SRV re-registration, forced Netlogon
re-registration, scavenging, dynamic-update sources and permissions,
AD deauthorization of the DHCP server, conditional forwarders and stub
zones, reverse-zone ownership, zone-transfer ACLs, WINS / GlobalNames,
the Windows DHCP failover relationship, DHCP option 6, monitoring and
alerting, a retained final export, and stopping (not uninstalling) each
Windows service.

A plan shows the steps of what it moves (DNS zones, DHCP scopes) and
the general ones; a step that was already ticked or annotated stays. The
runbook's last chapter is the same: it has the commands for the services
the plan moved, and no other. Each of those commands acts on a whole
server, so both say to run it only when no zone or scope in use is left
there, the ones outside the plan included.

The catalog is versioned code and the ticks are data: seeding is an
idempotent upsert on `(plan, key)` that refreshes an item's wording and
ordering while leaving `is_done` / `done_at` / notes strictly alone, and
a key dropped from the catalog keeps its row rather than silently
discarding an operator's tick.

**Three items are auto-evaluated, and none of them is ever
auto-ticked.** `dc_srv_registration` looks for `_ldap._tcp` /
`_kerberos._tcp` / `_gc._tcp` / `_kpasswd._tcp` SRV records still
living in the plan's zones; `reverse_zone_ownership` derives the `/24`
`in-addr.arpa` companions implied by those zones' A records and reports
which are missing from the plan or absent from SpatiumDDI entirely
(IPv6 is deliberately not derived — an AAAA record's reverse boundary
is a site convention, so guessing it would report companions that were
never supposed to exist); `zone_transfer_acls` resolves each zone's
effective `allow-transfer` (zone value, else the server group's
default, the same precedence the renderer uses) and flags anything that
lands on `any`. Each comes back as `ok` / `attention` /
`not_applicable` / `manual` with a detail line beside the item. Every
other entry is `manual`, because it is about the state of a Windows
box, a resolver in a branch office, or a monitoring system — none of
which SpatiumDDI can see. **A checklist that ticks itself is a
checklist nobody reads**, so the operator is always the one who decides
an item is done.

---

## Re-running an import

All three importers are safe to re-run. A second commit of the same
source re-detects conflicts against the live DB and defaults every
conflicting object to **skip**, so a fat-fingered "Commit" twice
doesn't duplicate or trample. To intentionally refresh an imported
object, set its conflict action to **overwrite** (for a DNS zone this updates
it in place and keeps what IPAM and others put there; DNS also offers
**rename**; NetBox matches IPAM rows by CIDR / address / name, not by
`netbox_id`).

---

## DNS configuration importer — reference summary

_Moved here from the README feature tour (#3410), so the detail stays in the documentation._

### Sources, preview and commit semantics

one-shot migration tool that turns existing zone data into native SpatiumDDI zones + records.

- Five sources, one canonical IR + commit pipeline:
  - **BIND9** — upload a `.zip` / `.tar.gz` of the `named.conf` tree; the parser reads `named.conf` itself (an `include`d file is not read, and the preview names each include so you can paste its zone declarations into `named.conf`), resolves each zone file at its own path, else the best-fitting file of that name, named in the preview, tolerates `view {}` blocks, reads a secondary / stub zone's `masters` / `primaries` list (addresses, `port`, IPv6, named lists; a `key` / `tls` clause is not carried) and imports that zone with its masters and no records (they come from the masters, #4259; one with no readable master is skipped with a warning), and feeds the same canonical-zone shape the other sources do
  - **Windows DNS** — live pull over WinRM via the existing `WindowsDNSDriver`; honours system zones (TrustAnchors / `_msdcs.*`) by routing them through a dedicated branch instead of trying to migrate them
  - **PowerDNS** — live pull over the authoritative REST API (`X-API-Key` auth, hard cap of 5000 zones / 60 s socket timeout); hoists SOA from rrset content, splits MX / SRV priority into the dedicated columns, drops disabled records + DNSSEC records with distinct warnings; SVCB / HTTPS / DNAME always import, and ALIAS / LUA import only when every server in the target group runs the PowerDNS driver (otherwise they are dropped with a warning naming the target's driver)
  - **Technitium** — live pull over the console REST API (token auth); only `Primary` zones import, with secondary / stub / forwarder / catalog reported as warnings rather than minted as rows SpatiumDDI would then serve authoritatively. Technitium returns structured `rData` whose field names differ from its own *write* API and which renders numeric rdata as enum names, so the importer inverts that back to wire values (`DANE-EE` / `SPKI` / `SHA2-256` → `3 1 1 <hex>`), passing unknown enum members through unchanged
- Preview-before-commit on every source — operator sees the conflict picker (skip / overwrite / rename) before any rows are written
- Per-zone savepoint commit so a failure on zone N rolls back N but keeps zones 1..N-1 — no all-or-nothing import abort
- Provenance stamping — `import_source` + `imported_at` columns on `dns_zone` + `dns_record` flag everything that came in from the importer (UI surfaces a chip)
- Tabbed admin page at `/admin/dns-import` (the Import hub is at `/admin/import`) — one tab per source (plus a Cloud tab that pulls from a registered cloud-DNS server row), all rendered by a shared preview panel + commit-result panel
- Once imported, SpatiumDDI is the source of truth — there is no continuous two-way mirror
