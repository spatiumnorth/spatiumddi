# DNS Feature Specification

> **Implementation status:** Full CRUD for groups / servers / zones / records / views / ACLs / trust anchors; BIND9 driver with TSIG + RFC 2136 dynamic updates; agent auto-registration and long-poll config sync with ETag; RPZ blocklists actively rendered by the agent (nxdomain / sinkhole / redirect / passthru; wildcard + exceptions); **curated 19-source RPZ blocklist catalog** with one-click subscribe, plus built-in **templates** (SafeSearch enforcement) and one-click **profiles** (Family filter) — issue #878; per-entry `reason` and `is_wildcard` toggles; zone import/export (RFC 1035); **conditional forwarders as a first-class zone type**; **zone delegation wizard** (auto-stamps NS + glue records in the parent zone); **four starter zone-template wizards** (Email / Active Directory / Web / k8s external-dns target); **operator-managed TSIG keys** with Fernet-encrypted secrets and one-shot reveal modal; query logging + **clickable analytics strip** (top qnames + top clients + qtype distribution); **multi-resolver propagation check** (Cloudflare / Google / Quad9 / OpenDNS in parallel); **BIND9 catalog zones (RFC 9432)** published by the group's primary for external secondaries; per-server zone serial reporting + drift pill; health checks; IPAM ↔ DNS drift detection & reconciliation (`Check DNS Sync` on subnet/block/space); reverse-zone auto-create + backfill; **Windows DNS driver shipped** — Path A (agentless, RFC 2136) and Path B (agentless, WinRM + PowerShell for record writes, primary zone create / delete and a zone-record pull that sidesteps AXFR); group-level "Sync with Servers" button performs bi-directional zone reconciliation; **BIND9 Response Rate Limiting (RRL) + amplification toggles** (responses-per-second / window / slip / qps-scale / exempt-clients / log-only dry-run + minimal-responses / tcp-clients / clients-per-query; group-level, default-off — issue #146 Phase 1); **BIND9 + PowerDNS DNSSEC** — inline-signing policies, DS export, manual rollover on BIND9 (issue #49 — see §3.3a); **Technitium driver shipped** — REST-API-driven authoritative agent with primary / secondary / stub / forward zones and native DoT / DoH / **DoQ** listeners plus encrypted upstream forwarding over all three, with no dnsdist-style sidecar (issues #746 / #740 / #741 / #743 / #744 — see §0 and [`DNS_DRIVERS.md` §4B](../drivers/DNS_DRIVERS.md)); **encrypted transports shipped** — DoT / DoH served and forwarded, per-group and default-off (issue #50 — see §20). **Deferred:** Technitium query-log shipping (issue #742), secondary-zone (AXFR/IXFR) full support, GSS-TSIG (Kerberos-signed RFC 2136).

## Overview

SpatiumDDI manages DNS servers as first-class resources. It acts as the **authoritative source of truth** for all DNS configuration, pushing changes to backend DNS servers via their respective drivers. The DNS subsystem supports:

- Forward and reverse zones organized in a **tree hierarchy**
- **Multiple DNS server groups** (e.g., internal, external, DMZ)
- **DNS views** (split-horizon) per server group
- **Dynamic DNS (DDNS)** — automatic record creation from DHCP leases
- **Incremental record updates** — no server restarts for record changes
- **Blocking lists** — integrated ad/malware blocking similar to Pi-hole
- **Per-zone assignment** to IP ranges/subnets
- Role-based access control on zones

---

## 0. Driver choice — BIND9, PowerDNS, Technitium, or Windows DNS

SpatiumDDI ships five DNS drivers (Technitium in two shapes — see below). All five serve authoritative zones; a BIND9 or Technitium group can also be a caching resolver whose recursion SpatiumDDI manages ([§3.2](#32-recursion)). Eight cloud providers are in §0a. Pick **per server group** — every server inside a group runs the same driver, but mixed installs (one group on BIND, another on PowerDNS, a third on Technitium, a fourth on Windows) are first-class. The driver registry is in [`drivers/dns/__init__.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dns/__init__.py); the per-driver internals are in [`docs/drivers/DNS_DRIVERS.md`](../drivers/DNS_DRIVERS.md).

| Capability | BIND9 | PowerDNS | Technitium | Windows DNS |
|---|:---:|:---:|:---:|:---:|
| Authoritative zone serving | ✅ | ✅ | ✅ | ✅ |
| Recursive resolver | ✅ | — (recursor is a separate daemon) | ✅ (own daemon; the agent applies the group's recursion policy + ACL, #1761) | ✅ |
| Record CRUD wire protocol | RFC 2136 + rndc | REST API (PATCH rrsets) | REST API (per-record add/delete) | RFC 2136 (Path A) / WinRM (Path B) |
| Zone CRUD wire protocol | rndc addzone / delzone | REST API | REST API | WinRM (Path B only) |
| ALIAS records (CNAME at apex) | — | ✅ | — (has ANAME/APP instead — deferred) | — |
| LUA records (computed responses) | — | ✅ | — | — |
| Online DNSSEC signing | ✅ inline-signing (#49) | ✅ one-toggle | ✅ one-toggle (#740) | manual |
| Native DoT / DoH (no sidecar) | ✅ (issue #50) | — (needs dnsdist sidecar) | ✅ + DoQ (issue #741) | — |
| Encrypted *upstream* forwarding | DoT only (no client-side HTTP) | — | DoT / DoH / DoQ (#741) | — |
| Catalog zones (RFC 9432) — producer | ✅ | ✅ | ✅ (agent-managed `technitium` only, #1766; `technitium_api` refused) | — |
| Catalog zones (RFC 9432) — consumer | — (producer-only in a group, #3764; external BIND secondaries consume, §1) | — | — (producer-only, #3764) | — |
| First-class views / split-horizon | ✅ | — (refused, #4565) | — (refused) | — (refused) |
| RPZ blocklists | ✅ | — (recursor feature only) | native blocking, not RPZ (#744) | — |
| AD-integrated zones | — | — | — | ✅ |
| Agent shape | sidecar agent + named | sidecar agent + pdns_server | sidecar agent + DnsServerApp.dll | agentless (control plane → WinRM) |

**Default driver: BIND9.** It is the reference implementation, ubiquitous in operator muscle memory, and runs the catalog-zone producer + RPZ paths SpatiumDDI ships.

**Pick PowerDNS when** you need ALIAS records (CNAME-at-apex without the BIND-side workaround), LUA records (geo-routing / weighted answers / `pickrandom` / `ifportup`), or the simpler one-toggle online DNSSEC story. The shipped image (`ghcr.io/spatiumnorth/dns-powerdns`) bundles `pdns 5.0 + pdns-backend-lmdb` for an agent-isolated zone store with no external Postgres dependency. See [issue #127](https://github.com/spatiumnorth/spatiumddi/issues/127) for the full driver rationale.

**Pick Technitium when** you want a minimal-footprint REST-driven authoritative host and don't need ALIAS/LUA. It covers primary / secondary / stub / forward zones, TSIG-authenticated zone transfer, and the standard record types (A/AAAA/CNAME/MX/TXT/NS/PTR/SRV/CAA/TLSA/SSHFP/NAPTR/SVCB/HTTPS/DNAME; `LOC` is refused on Technitium groups and `URI` is not modelled, so the importer reports it as skipped — [#1778](https://github.com/spatiumnorth/spatiumddi/issues/1778)). Catalog zones work as a **producer** on the agent-managed driver ([#1766](https://github.com/spatiumnorth/spatiumddi/issues/1766)): the agent configures the catalog zone's transfer and notify and has every member zone override the catalog's own settings, so enabling the catalog no longer undoes the #734 transfer grant — see [`docs/drivers/DNS_DRIVERS.md` §4B.3a](../drivers/DNS_DRIVERS.md). Its real differentiator is native DNS-over-TLS/HTTPS/QUIC with no dnsdist-style sidecar (PowerDNS's approach), *and* encrypted upstream forwarding over all three — BIND9 forwards over DoT only, and PowerDNS does not forward at all. That wiring shipped in [#741](https://github.com/spatiumnorth/spatiumddi/issues/741); see §20 below. The live-pull importer ([#744](https://github.com/spatiumnorth/spatiumddi/issues/744)) shipped too (DNSSEC signing is supported on agent-managed Technitium since #1767, not on the agentless `technitium_api` driver). The one thing still outstanding is query-log shipping — [#742](https://github.com/spatiumnorth/spatiumddi/issues/742) — so a Technitium group's queries don't reach the Logs page's DNS Queries tab yet.

**Pick `technitium_api` when the Technitium server already exists** and should stay where it is. It is the same daemon and a different *ownership* model: agentless, nothing deployed, and the control plane drives Technitium's HTTP API directly with an operator-supplied bearer token — the same shape as Windows DNS Path B. Zones and records only; DNSSEC, encrypted transports, forwarders and blocklists stay managed in Technitium's own console, because those are the agent-managed driver's surface. **Experimental in 1.0.** Supported: one server per group, Primary zones SpatiumDDI creates (an existing zone of the same name is adopted only if it is an empty Primary), records on them, and each zone's SOA (Primary NS, Admin Email, timers, TTL), apex NS set and serial, which are written on create and on every change to them. Not supported, and refused with a 422 rather than accepted and ignored: DNS pools, zone ACLs / transfer / notify, group options, catalog zones, and blocklists. An existing group that already breaks these limits keeps serving and shows a warning ([#1784](https://github.com/spatiumnorth/spatiumddi/issues/1784); full support is tracked for 1.1.0). Add it under **Add DNS server → Technitium (agentless, remote API)** with the API URL (`https://host:53443`, or `:5380` for plain HTTP) and a permanent token from Administration → Sessions → Create Token. Technitium **15.0 or later** is required (earlier versions have no Bearer auth). Create that token against a dedicated user that is a member of the **DNS Administrators** group rather than the admin account — it inherits that user's permissions, including per-zone ACLs. "Zones: Modify" alone is not enough: it cannot delete zones and sees no zone created before the user existed, so the connection test reports 0 zones. Shipped in [#810](https://github.com/spatiumnorth/spatiumddi/issues/810); internals in [`DNS_DRIVERS.md` §4C](../drivers/DNS_DRIVERS.md).

> A group is single-driver, so `technitium` and `technitium_api` servers live in separate groups. If you want SpatiumDDI to run the daemon, use `technitium`; if it is already running, use `technitium_api`.

**Pick Windows DNS when** the zone is AD-integrated and operators expect to keep using DNS Manager / `Add-DnsServerResourceRecord` directly. Path A (RFC 2136 + AXFR) works without admin credentials; Path B (WinRM + PowerShell) writes records and zones over WinRM, secure-only zones included, and pulls records as JSON, which sidesteps AXFR ACL configuration.

Driver-gated features are enforced server-side by the API's `_DRIVER_GATED_RECORD_TYPES` and `_DRIVER_GATED_OPERATIONS` maps. Calling one against a group with no member on a supporting driver returns 422 with a remediation message — move the zone to a group on a supporting driver, or add such a server to the group, before retrying. The current gates:

| Gated thing | Allowed drivers |
|---|---|
| `ALIAS`, `LUA` records | `powerdns` |
| `SVCB`, `HTTPS`, `DNAME` records | `bind9`, `powerdns`, `technitium` |
| `dnssec_sign` | `bind9`, `powerdns`, `technitium` (`technitium_api` refused with a 422, #3806) |
| `dnssec_unsign` | `bind9`, `powerdns`, `technitium` |
| `dnssec_rollover` (manual key rollover) | `bind9`, `technitium` |

Manual rollover is BIND9 and Technitium only. PowerDNS does not roll keys at all: pdns-auth has no scheduled rollover and the agent starts none, so a PowerDNS zone keeps the keys it was signed with until it is unsigned and signed again (which changes the DS the parent holds; see [Unsigning a zone](#unsigning-a-zone) for the order). Technitium's ZSK rolls automatically (`zskRolloverDays`, from the policy's ZSK lifetime) but its KSK `rolloverDays` defaults to 0 (never), so a KSK rolls only through the manual rollover (`rolloverDnsKey`, #1767).

The Operator Copilot's `propose_create_dns_zone` tool accepts an explicit `driver_hint` argument (`bind9` / `powerdns` / `technitium` / `windows_dns`) so the LLM can route a zone to a matching group without operators having to specify the group UUID by hand. See `app.services.ai.operations.CreateDNSZoneArgs`.

Its `dnssec_enabled=true` path reads the same `dnssec_sign` row of the table above rather than restating it, with the same subset rule — *every* server in the group must run a signing driver, and an empty group passes — so the tool accepts exactly the groups the REST API accepts (issue #798; a test asserts the two agree for every driver, because they had drifted once).

Creating a zone with `dnssec_enabled=true` signs it in the same request ([#811](https://github.com/spatiumnorth/spatiumddi/issues/811)): both `POST /api/v1/dns/groups/{id}/zones` and the Copilot tool enqueue the same `dnssec_sign` op the zone's **Sign** action does. BIND9 ignores the op and converges from the rendered config alone (inline-signing). PowerDNS signs in response to it and also structurally (#4566): on every apply the agent signs a primary zone the bundle flags signed when PowerDNS holds no active key for it (a re-created zone, a lost LMDB volume, a replaced node), and reports the new DS; the zone's DNSSEC card then shows a "DS records changed" warning to re-publish the DS at the parent. Technitium signs structurally too (#1767): the agent compares each signed-flagged zone with the daemon on every apply and signs it if unsigned (a new server, a re-created zone or a lost volume), maps the zone's policy onto Technitium's sign parameters, and reports key state back on every apply and periodic refresh. The agentless `technitium_api` driver is refused (422); a zone already signed there keeps serving, shows a "DNSSEC not managed" warning, and can still be unsigned. Flipping `dnssec_enabled` through the generic zone-update endpoint behaves identically. The one caveat is a group with no servers yet: the create succeeds (nobody to disagree) but there is no agent to queue against, so signing starts from a manual **Sign** once servers join. Turning the flag **off** is allowed on any group — a zone flagged on a group that could never have signed has nothing to unsign, and clearing the stale flag must stay possible.

#### Unsigning a zone

While the parent zone holds a DS record for a signed zone, validating resolvers expect signatures. Unsign the zone under that DS and they answer SERVFAIL for every name in it, while resolvers that do not validate keep answering. The order is:

1. Note the DS records on the zone's DNSSEC card.
2. Remove the DS record at the parent (the registrar, or the parent zone).
3. Wait for the DS record's TTL to run out of the caches.
4. Unsign.

SpatiumDDI does not query the parent, so it cannot tell whether a DS is there and nothing is refused on it: the console's **Unsign** asks for a tick first, and `POST …/dnssec/unsign` (and `dnssec_enabled: false` on a zone update) act at once. The DS set the zone had is kept on the audit row and in `GET …/dnssec/info` (`unsigned_ds_records`), and the card shows it on the unsigned zone ([#7391](https://github.com/spatiumnorth/spatiumddi/issues/7391)). Every record an Unsign cleared stays listed, not only the last one's (older ones also in `earlier_ds_records`), until you say it is gone from the parent (`POST …/dnssec/ds-removed`) or, once the zone is signed again and the server has reported its DS, the record's key is in use ([#7605](https://github.com/spatiumnorth/spatiumddi/issues/7605)). On a zone signed again the card heads them as DS records handed out before, for keys that are being replaced or are gone (BIND9 still publishes an old key, and signs with it, while it replaces it): take the old DS away at the parent.

**One signing server per group ([#1762](https://github.com/spatiumnorth/spatiumddi/issues/1762)).** Every agent engine signs per server with keys that server generated (BIND9 inline-signing, PowerDNS LMDB cryptokeys, Technitium), and there is no shared key custody, so a signed zone on a group with two agent servers is served with two different DNSKEY sets against one published DS (SERVFAIL on whichever server the DS does not match). **Disabled servers count:** `is_enabled` only pauses record-op delivery — a disabled agent still receives the bundle, so a disabled BIND9 server still renders `inline-signing` with its own keys, and a disabled PowerDNS / Technitium server still signs a flagged zone it holds no key for, with its own keys. Agentless drivers are outside the rule (cloud providers hold one key set per zone; the others cannot sign). Therefore `dnssec_sign`, `dnssec_enabled` on zone create/update, and both Copilot paths (`create_dns_zone`, `sign_zone_dnssec`) 422 when the group has more than one agent server; adding or moving a server into a group that holds signed zones — server create, move, a Fleet group change, the Copilot `assign_appliance_role` — is a 422, as is moving a signed zone into a multi-server group. These checks lock the group row, so two concurrent requests cannot both pass. An agent that auto-registers into a signed group (`AGENT_GROUP`) is **not** refused — that would leave it re-bootstrapping forever, and there is no safe "don't sign" mode (unsigned under a DS is equally bogus) — but it is logged, audited (`dns.agent.register.dnssec_multi_signer`) and surfaced. Zones already signed on a multi-server group are not touched; they are flagged `dnssec_multi_signer: true` on the zone and on `GET …/dnssec/info` (with `signing_servers`), shown as a red **DNSSEC: multiple signers** badge on the zone header and a warning on the DNSSEC card, and raise the default-on, critical `dnssec_multi_signer` alert. Re-signing them is refused until the group is back to one server. The agent's DS/key report is matched within the reporting server's group (a same-named zone in another group is never touched), and on a multi-server group only one server's report is stored — the primary's, or the oldest signer's when no signer is primary — so the DS no longer flaps. After the group drops to one server, PowerDNS and BIND9 re-report after their next apply; re-publish the DS if it changed. Technitium servers count towards the rule like BIND9 and PowerDNS: each holds its own keys. Shared keys are future work.

### 0a. Cloud DNS providers — Cloudflare / Route 53 / Azure DNS / Google Cloud DNS (issue #37)

**Add DNS server** also offers four cloud-hosted authoritative-DNS providers as driver choices: **Cloudflare**, **Amazon Route 53**, **Azure DNS**, and **Google Cloud DNS**. Once added, their zones and records are managed exactly like a local BIND9 / PowerDNS / Technitium zone — same Zones / Records / group surfaces, same CRUD — but the control plane drives the provider's REST/SDK API directly instead of an agent (an *agentless* driver, the same shape as Windows DNS Path B). A cloud DNS server lives in a normal `DNSServerGroup`; credentials are a provider-specific dict (Cloudflare API token, Route 53 access keys, an Azure service-principal triple + subscription / resource group, or a GCP service-account JSON + project id) entered in the Add DNS server modal and Fernet-encrypted in `DNSServer.credentials_encrypted`.

A zone in a hosted provider's group is a **primary** zone: that is the only kind SpatiumDDI creates at a provider. A forward, stub or secondary zone is refused there ([#7086](https://github.com/spatiumnorth/spatiumddi/issues/7086)) when it is created, changed to that type, imported, moved in or restored from the Trash, and a provider cannot be added to a group that holds one. One stored by an older release can still be edited and deleted; SpatiumDDI deletes nothing at the provider for it on upgrade, and **Sync with Servers** reports an error for it instead of creating it where it is missing. Before deleting such a zone, look at the provider: it may be a zone that was there before.

**A zone that is at the provider already.** Use **Import**  to bring it in. **Add Zone** refuses a zone that holds records ([#7080](https://github.com/spatiumnorth/spatiumddi/issues/7080)), and takes only an empty one. A zone is never deleted at the provider while it holds a record SpatiumDDI does not have: *Delete permanently* and the nightly purge fail and keep it in the Trash, naming the records. Remove them at the provider (or bring them in with **Sync with Servers** before deleting). At Google Cloud DNS a private or forwarding zone of the same name is left alone: SpatiumDDI works on the public one.

The same holds for zones made in the background ([#7266](https://github.com/spatiumnorth/spatiumddi/issues/7266)). A DNS file import says in its preview which zones are live at a hosted provider of the target group, or could not be checked, and its commit does not create them. An automatic reverse zone, or the zone a Tailscale or NetBird integration makes, is not written into a live zone: the zone stays in SpatiumDDI and shows the refusal, the address save answers with it, and no record is sent. **Sync with Servers** takes the zone over, and the waiting records are then sent.

**Aliases and routing policies.** A Route 53 or Azure DNS alias, and a Route 53 weighted, latency, failover, geolocation or multivalue record, is read-only here. Adding a record at the name of an alias keeps the alias and reports that the record was not published. Deleting or editing a Route 53 alias or routing-policy record is refused and the record stays listed; change it at the provider. Azure aliases are not listed.

**TXT records after an upgrade.** Run **Sync with Servers** on each hosted zone, before changing other records at a name that holds TXT. Drift does not show two records with the same text at one name: look for them, above all SPF, DMARC and DKIM, where two records count as none (or are undefined). Sync with Servers (also as a preview) names the pairs it can tell in a note beside its result, until one of the two is deleted. A note is not an error, and the scheduled sync does not list them. At Google Cloud DNS the extra one is the cut value, such as `"v=DMARC1;" "p=reject"` beside `v=DMARC1; p=reject`; at Azure DNS and Hetzner it is the joined one ([#7309](https://github.com/spatiumnorth/spatiumddi/issues/7309)).

**Values added at the provider's console.** Cloudflare, DigitalOcean, Linode and Vultr keep one row per value. When SpatiumDDI adds or changes a record there, by hand or through IPAM, it removes any other value at the same name and type that it does not hold itself (the provider's own apex name servers excepted). Deleting a record removes only that value. To keep a value made at the provider, bring it in with **Sync with Servers** (§12) before the next change; the zone's Drift lists such values as extra on the server.

The modal renders a per-driver **in-modal setup guide** for the required credential fields and a **Test** button that does a cheap auth + list-zones probe before save. No cloud driver advertises *online* DNSSEC sign/unsign — cloud DNSSEC is a provider-level zone toggle, not the per-record online signing SpatiumDDI's `dnssec_sign`/`unsign` ops model, so those operations stay gated to BIND9 / PowerDNS (#29 follow-up). Full per-driver internals (credential shapes, capability matrix, per-provider wrinkles) are in [DNS_DRIVERS.md §4A](../drivers/DNS_DRIVERS.md).

**TXT values** are typed as on any other server: without quotation marks for one string (SPF, DMARC, a DKIM key of any length), or as several quoted strings where the record needs them. SpatiumDDI quotes, escapes and cuts them as each provider expects ([DNS_DRIVERS.md §4A.4](../drivers/DNS_DRIVERS.md)).

**Bringing existing zones in.** A cloud account that already hosts zones imports through the DNS importer's cloud source (preview → commit; see [MIGRATION.md](MIGRATION.md)). After that, ongoing drift is reconciled the same way as any other server — the **sync-from-server** path pulls the provider's live zone/record state via the driver's `pull_zones_from_server` / `pull_zone_records` reads.

A **token-only tier** (DigitalOcean / Hetzner / Linode / Vultr, issue #327) ships alongside the four headline providers as agentless first-class drivers with the same import-existing-zones flow.

These cloud-DNS drivers are distinct from the *Cloud (AWS / Azure / GCP)* read-only **infrastructure** mirror (issue #37 Part A — VPCs / subnets / instance IPs into IPAM; see [INTEGRATIONS.md](INTEGRATIONS.md)). One is authoritative-DNS management; the other is an IPAM reconciler. They share a provider vocabulary, not a code path.

---

## 1. DNS Server Groups

DNS servers are organized into named **groups** representing logical server clusters (not just individual servers). This reflects real-world deployments where you may have multiple resolvers per role.

### Group Model

```
DNSServerGroup
  id, name, description
  type: enum(internal, external, dmz, custom)
  default_view: str           -- which view clients in this group see by default
  is_recursive: bool          -- whether servers in group act as resolvers
  servers: [DNSServer]        -- one or more physical/virtual servers

DNSServer
  id, group_id, name
  driver: enum(bind9, powerdns, windows_dns, cloudflare, route53, azuredns, googledns, digitalocean, hetzner, linode, vultr)
  host, port
  credentials (encrypted)
  roles: [enum(authoritative, recursive, forwarder)]  -- server can have multiple roles
  status, last_sync_at, last_health_check_at
```

### Example Topology

```
Groups:
  "internal-resolvers"  → 2x BIND9 servers, recursive, serves internal view
  "dmz-resolvers"       → 1x BIND9, forwarder for DMZ hosts
```

A server may belong to only one group but may have **multiple roles** (e.g., both authoritative and recursive).

For an agent-managed server (BIND9 / PowerDNS / Technitium agent) the roles are **reported by the agent** (`AGENT_ROLES`, default `authoritative`) at registration and are read-only: the Edit dialog shows them with a hint, and `PUT …/servers/{id}` answers 422 for a `roles` value that differs from the stored one (an unchanged value is accepted, so a GET body can be sent back). They are informational and drive no rendering: recursion is decided by the group's recursive setting and the options' recursion switch. Agentless drivers (Windows, cloud, `technitium_api`) have no agent to report them, so the operator-set value stays editable there (#5336).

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
(Windows DNS, `technitium_api`, the cloud providers). An older agent may be fine for a while, so this is information;
the `agent_version_skew` alert rule, disabled by default, turns it into an
alert after a set number of days (see
[OBSERVABILITY.md](../OBSERVABILITY.md#9-alerting)).

### Moving a server between groups (#934)

An auto-registered agent lands in the group its `AGENT_GROUP` names, or in
`default` when it names none — which is rarely the group the operator wants
it in permanently. Send `group_id` on
`PUT /api/v1/dns/groups/{current_group_id}/servers/{server_id}`, or use the
**Server group** picker in the server's edit modal. Note the URL names the
group the server is *leaving* and the body the one it is joining; addressing
it under the target group is a 404.

Re-sending the server's current `group_id` is a no-op, so an idempotent PUT
that echoes the whole row back is safe.

**A server that applies no blocklists** (PowerDNS, Windows DNS, cloud DNS,
`technitium_api`) may be moved or added into a group that has lists, and then
answers for the listed names there
([#6052](https://github.com/spatiumnorth/spatiumddi/issues/6052)). Such a group
is one with no server, or whose servers already run that driver: a move or a
create that would mix drivers is refused, and an agent registering itself (an
appliance role, a new container) is the way a group still ends up mixed. The
blocklists alone never refuse the server, but they are said:

* the Edit / Add Server dialog, and the Fleet role form when the save moves an
  appliance's DNS server, warn before saving. They ask
  `GET /api/v1/dns/groups/{group_id}/blocklist-coverage?driver=…`;
* the Operator Copilot's `assign_appliance_role` preview carries the same line;
* the `PUT` answer lists it in `move_warnings`, and each server row carries
  `applies_blocklists`;
* the group's **Blocking Lists** tab names the servers that do not apply them.

The warning counts enabled lists assigned to the group or to one of its views,
and is empty for a user who may not read blocklists.

The move is not just a column write. It also:

* **Purges the server's `DNSServerZoneState` rows and its pending
  `DNSRecordOp`s.** Both reference the *old* group's zones — left behind, the
  Zone Sync pill reports convergence for zones this server no longer serves,
  and the queued RFC 2136 updates would be shipped to a daemon that has never
  heard of those zones. Already-applied ops are history and stay.
* **Clears the `config_apply_*` verdict (#882).** `ok` means "the live config
  is the saved one"; a move changes the saved one, so carrying it across is
  false at the instant of commit. NULL is UNKNOWN, never ok.
* **Re-elects primaries on both sides.** Moving a group's primary out elects
  the oldest enabled, unpaused survivor — a group with none silently drops
  every record write to its zones. In the target the server is elected only
  if there is no primary already; an existing one is never demoted, because
  two primaries in one group is not a tie-break, it raises inside the agent
  long-poll and stops the whole group converging.
* **Generates the target group's TSIG key if it has none.** A group created
  in the UI has never been through agent registration, where that key was
  historically generated.
* **Wakes both groups and the server's own channel.** The server channel is
  what reaches an agent already parked in a long-poll — its subscription was
  built from the old group, so a group wake alone would not reach it.

Two refusals: a **name collision** in the target group (409 — server names are
unique per group), and a move that would leave the target **mixed-driver**
(422). The second fails closed here even though a mixed group is still
reachable by other paths: a group is single-driver (see
[`DNS_DRIVERS.md` §5.1](../drivers/DNS_DRIVERS.md)) and the driver-gated
operations only notice at DNSSEC-sign / ALIAS time, long after the mistake.
Moving into an *empty* group is always allowed, whatever its driver — that is
the common case.

The move survives agent re-registration, on both deployment shapes — but for
two different reasons, and the difference matters if you are debugging one.

On a **standalone agent** (Docker / Kubernetes), the group comes from the
container's own `AGENT_GROUP`. `/register` resolves an existing row by
`agent_id` first, with no group filter, and never writes `group_id` on a row
it finds — so a stale `AGENT_GROUP` neither drags the server back nor forks a
second row in the old group. There is no need to edit the agent's environment
after moving it, though leaving it accurate is tidier.

On an **appliance** (#170), the agent is not configured from its own
environment at all: the supervisor derives both `AGENT_GROUP` and the per-role
nftables ports from `Appliance.assigned_dns_group_id`. The move therefore
**repoints that field too**, and wakes the supervisor's heartbeat so it
re-applies rather than waiting out its interval. Without that the firewall
would keep the *old* group's DoT/DoH/DoQ ports open while the agent listens on
the new group's — a failure that leaves every config valid and the listener
simply unreachable. The pointer is only moved when it currently names the
group being left; an appliance deliberately assigned elsewhere is not
redirected on the strength of one server row moving.

**Leaving a group with no server asks first ([#7379](https://github.com/spatiumnorth/spatiumddi/issues/7379)).** A move or a disable that takes away the only working agent server of a group with zones is a `409` (`detail.code` `group_left_without_server`) unless the request carries `acknowledge_service_loss`; the dialogs ask. The same holds for a Fleet save or a Copilot role assignment that moves that server or drops its role. A working server is one whose agent has registered and is let in, that is enabled and not being removed. Windows, FortiGate and cloud servers keep what they were sent, so nothing is asked for them.

### Moving a zone between groups (#935)

Zones are group-bound too, but a zone is a much sharper thing to move than a
server: it holds references **into** its group, and the sharpest of those is
the view. Preview → commit rather than a single call, at
`POST /api/v1/dns/groups/{gid}/zones/{zid}/move/{preview,commit}` or the
**Move** button on the zone detail. The preview writes nothing and is safe to
re-run; the commit re-derives the same plan inside an advisory lock, so a view
or key created in between changes the answer rather than being applied against
a stale reading.

**Clearing a view widens exposure — this is the property to understand.**
Under split-horizon a record with a view set renders in exactly that view; one
with no view is *shared* and renders in **every** view. So when the target
group has no view of the same name, dropping the reference does not remove the
zone from a view, it adds it to all of them. A zone that answered only on
`internal` starts answering on `external`, with no operator-visible symptom.
Views are therefore remapped **by name** wherever the target has a match
(a view called `internal` in each group is the operator's own statement that
the two mean the same thing), and where it does not, the move refuses until
the operator acknowledges the widening explicitly.

Four acknowledgements exist, each its own checkbox rather than one blanket
"I understand", so the DNSSEC warning cannot be accepted by someone who only
read the view one:

| Key | When | Why it is not just a warning |
|---|---|---|
| `view_widening` | a view reference cannot be resolved in the target, which renders views | the zone or record goes from answering in one view to answering in all of them |
| `dnssec_rollover` | the zone is signed | the private keys live on the **current** group's servers and do not move; the target signs from scratch, so the DS at the registrar is wrong until republished and validation fails in the interval |
| `lost_update_grants` | a dynamic-update grant names a TSIG key absent from the target, or a named ACL of the zone's lists lets a key in here and the target's ACL of that name does not (#7604) | the grant row cannot be kept (`num_nonnulls(tsig_key_id, ip_cidr) = 1` forbids clearing the key) so it is deleted, and the clients using it lose the ability to update the zone; a key the target's ACL does not name is refused by its servers (negated entries grant nothing and ask for nothing) |
| `tsig_key_differs` | a key the zone uses exists in the target under the same name with another secret or algorithm (#7392) | the target's servers accept only their own key, so whatever holds the current one is refused (BADSIG) |

**TSIG keys can travel with the zone** (#7392). A key of the same name is the
same key only with the same secret and algorithm. The preview lists, by name
and never with key material, `keys_differ` (needs `tsig_key_differs`) and
`keys_copyable` (the zone uses them, the target lacks them). With
`copy_tsig_keys: true` on preview and commit the move creates those in the
target group with the same secret and algorithm, which needs read on the source
`dns_group` and write on the target, and writes an audit row per key. It never
overwrites a key of the target group, and the group's generated `spatium-` key
cannot be copied.

The commit also requires the zone name typed back, the way the IPAM block move
requires a typed CIDR.

**BIND9 targets and host names (#7387).** BIND9 does not load a primary zone
in which an A, AAAA or MX record has a name that is not a host name, such as
`print_server`, or an MX, NS or SRV record points at one (`check-names`).
Windows DNS and the hosted providers take such names. The move preview and
commit refuse, naming the records, and so does putting a first BIND9 server
into a group that holds them. Rename or delete them first.

What the move does besides reassigning the row:

* **Views and TSIG keys remap by name**, per the above. Dynamic-update grants
  matched to a same-named key in the target stay on that key; clients keep
  working with no action only if its secret and algorithm are the same as here
  (see `tsig_key_differs` above).
* **Pools follow the zone.** They are attached by `zone_id` and their health
  checks run from the control plane rather than the group's agents, so nothing
  about them is bound to the old group.
* **Per-server zone state and queued record updates are purged** — both
  describe the old group's servers.
* **DNSSEC key state is deleted.** It is a read-only mirror of what the old
  group's agents reported; leaving it would show the operator keys that no
  server holds.
* **Both group channels are woken** so each side converges immediately.

Refusals, none of them waivable by acknowledgement — each would leave a state
the operator could not inspect and fix afterwards:

* a **name collision** in the target (409), checked against the *resolved*
  view rather than the original: the constraint is `(group_id, view_id, name)`,
  so a zone whose view is cleared lands at `(target, NULL, name)` and can
  collide with an unviewed zone a `(group, name)` check would have missed —
  while the same name in two different views is not a collision at all;
* a move to the group the zone is already in (422);
* a **signed zone onto a group that cannot sign** (422). The row would keep
  reporting `dnssec_enabled` while the zone is served unsigned, indefinitely,
  with nothing to notice — the same driver gate every other path into a signed
  zone goes through;
* a **named ACL** cited in the zone's `allow_query` / `allow_transfer` /
  `also_notify` that the target group does not define (422). `DNSAcl` is
  per-group, so the name becomes an undefined symbol — and BIND rejects the
  file *whole*, which stops the entire target group converging rather than
  just this zone;
* a **TSIG key** cited as `key <name>` in those same lists that the target
  group does not define (422, #1316). Keys are per-group too, so it is the same
  undefined symbol and the same whole-group failure (`copy_tsig_keys` takes
  the key along);
* a **forwarders-less forward zone onto a Technitium group** (422), the same
  #743 guard every create and update runs.

A zone owned by an integration reconciler (Tailscale, NetBird) cannot be moved
at all — the next sync would recreate it in the group the integration is bound
to. That one is refused on the *preview* as well, so it is learned before the
modal is filled in.

**Agentless groups are driven at both ends.** When either side runs
`windows_dns`, a cloud driver or `technitium_api`, the zone lives in a system
the ConfigBundle never reaches, so the move creates it on the target's servers
and deletes it from the source's. Create runs first: if either call fails the
whole move rolls back, and a failed create leaves nothing changed where a
failed delete would have removed the zone from the old server while the
database still said it lived there.

A **driver change warns rather than refuses**, unlike the server move: a zone
is data, not a driver-bound thing, so moving one from a BIND9 group to a
PowerDNS group is a legitimate migration — but driver-specific features
(ALIAS, DNSSEC signing, per-driver record types) may not survive, so it says
so. An **ACME DNS-01 delegation** on the zone is also flagged: its TXT records
will be written by the target's servers while the NS delegation at the
registrar still points at the old group's, so issuance fails until repointed.

### Designating the group primary (#934)

`is_primary` marks the one server per group that DDNS and record writes are
applied at. It is auto-elected on create and on first agent registration when
the group has none; send `is_primary: true` on the same PUT to move it, which
demotes whichever server currently holds it. **Clearing the last primary is
refused (422)** — it would not stick, because a group without a primary has
one re-elected automatically (below). Promote a replacement instead; that
demotes the incumbent as a side effect.

**Deleting the primary elects a successor (#2276)** in the same transaction:
the oldest enabled, unpaused survivor, or any survivor if every one is disabled
or paused. Revoking an appliance that owned the primary does the same, and never
elects another server of that appliance. The delete's audit row names the server
elected. A group that is still left with
no primary (one that lost it on an older build) keeps receiving record writes:
agent-based groups fan out to every enabled server regardless, an agentless
group writes through the server the election would pick, and a 60 s beat
sweep marks that server primary. Only a group with no servers at all queues
nothing, and nothing is lost there: a server added later receives the zone's
records in its bundle.

**A worker finishes the delete of a server (#4173).** The request marks the
server and is answered at once. The server stays listed as **Removing…** until
the worker has taken its logged queries and RPZ hits off it, which takes minutes
when there are millions. They are kept, with the server's name. Meanwhile the
server's agent is refused, no record change is queued for it, and an agent that
registers under the same name in the group is told to try again. Revoking an
appliance removes its DNS servers in the same way (#6943). When a removal has not
come to its end after five minutes, because the worker or Redis was away or an
error stopped it, a sweep starts it again every minute, and it resumes where it
stopped. After an hour the "server unreachable" alert names the server.

### Catalog zones (RFC 9432) — published for external secondaries (#3764)

With **Publish a catalog zone** on, the group's primary (`is_primary`)
publishes an RFC 9432 catalog zone (default name `catalog.spatium.invalid.`)
listing every primary zone in the group. BIND9 and PowerDNS producers render
the same records.

**Members of the group do not consume it.** Every agent in a group already
receives every zone in its own config bundle and serves it as its own
primary, so a member that also loaded the catalog held each zone twice, and
BIND then refused the next `rndc reconfig` ("zone … already exists"). Before
#3764 the other members were sent a consumer block; now only the primary gets
a catalog block at all. An agent that still receives a consumer block from an
older control plane ignores it and logs `bind9_catalog_consumer_ignored` (or
`technitium_catalog_consumer_ignored`).

The catalog exists for **BIND secondaries outside the group**, an operator's
own servers that should pick up every zone SpatiumDDI adds without per-zone
config. The catalog is the group's whole zone inventory, so on both BIND9 and
PowerDNS it carries the same grant as its member zones (§3.6): the group's
TSIG key plus whatever the operator put in the group's `allow_transfer`. A
PowerDNS primary grants a key only when `allow_transfer` names it
(`key <name>`), the group key included (#4568). On BIND9 the same list is also
the catalog's `allow-query`, since a secondary's SOA refresh check is a query.
The external secondary therefore signs with the group's TSIG key (shown under
**Group TSIG key** in the group editor) or comes from a key or address the
operator added to `allow_transfer`.
Before #3578 the BIND9 catalog was transferable by any client; a secondary
that pulled it unsigned from an address `allow_transfer` does not list now
gets REFUSED and keeps its last copy of the catalog, until it is given the
key or the address. On the external BIND (9.18 or later):

```
key "<group key name>" { algorithm hmac-sha256; secret "<group key secret>"; };

options {
    catalog-zones {
        zone "catalog.spatium.invalid."
            default-masters { 192.0.2.10 key "<group key name>"; }
            in-memory yes;
    };
};

zone "catalog.spatium.invalid." {
    type secondary;
    primaries { 192.0.2.10 key "<group key name>"; };
};
```

`192.0.2.10` is the primary's address as the external server reaches it;
`default-masters` takes addresses only, not hostnames. The producer sends no
NOTIFY for the catalog zone (its only NS is `invalid.`), so the external
server sees new zones at the catalog's SOA refresh (24 h) or on
`rndc refresh catalog.spatium.invalid.`. Catalog zones are skipped on a BIND9
group with views (the flat render only; named refuses a top-level zone next
to views), and the group editor shows a warning when both are on (#3578).
They are refused on Technitium (#1782).

### Control-plane memory for large groups (#2227)

Every DNS agent's config is rendered once per change by the Celery worker
(the `bundles` queue) and stored; the long-poll serves the stored bytes (see
"Stored bundles" in [`DNS_AGENT.md`](../deployment/DNS_AGENT.md)). The
render used to hold the whole group at once: a row per record as fetched, a
dict per record, then three whole serialisations (the body, the ETag payload,
the structural payload). Since #2227 it reads the records a batch of zones at
a time, writes each batch into the gzipped body as it goes, and hashes the
two ETags from spool files, so what it holds no longer grows with the group's
record count. The stored bytes and both ETags are unchanged, byte for byte.

Measured on a synthetic group of 20,000 zones (a forward and a reverse zone
per site, the scale-lab shape), one render and store, peak RSS of the worker
process (about 127 MB before the render starts):

| Records in the group | Before #2227 | After |
|---|---|---|
| 1,000,000 | 1,016 MB | 227 MB |
| 2,000,000 | 1,799 MB | 231 MB |
| 2,000,000, two views (4M record copies) | 2,810 MB | 244 MB |
| 2,000,000, one view, 813,000 queued ops for the server | 3,768 MB | 231 MB |

Before, that was about **850 MB per million records** on top of the process,
for every render (most of it the fetched rows, about 700 B each). After, a
render of a group without views needs about:

- 130 MB for the worker process itself;
- about **4 kB per zone** in the group (the zones are still read whole);
- one batch of records (`RECORD_RENDER_BATCH`, 20,000 rows), about 15 MB;
- twice the **compressed** body while it is stored: the stored bytes and the
  copy the database driver sends. `dns_agent_bundle.body_gzip_bytes` is that
  size; per record it is a few bytes, not hundreds.

Under split-horizon views a zone's copies are cut from all of its records at
once, so a render also holds the **largest zone** whole: roughly 1 - 1.5 kB
per record in that zone, per view it renders into.

The two spools move to a temporary file once they pass 8 MB (`TMPDIR`, the
container's writable layer by default). Together they are a little larger
than the uncompressed body, so rendering a two-million-record group needs a
few hundred MB of scratch disk while it runs.

A render the worker still cannot survive (killed mid-render by the OOM
killer, or by the task's hard time limit: 960 s, more for a large group
since #2240) no longer takes the fleet with it. Its lease on the
fleet-wide render slot lapses within
`dns_agent_bundle_render_lease_seconds` (60 s). After two renders of one
server have died that way, the next one records the reason on the server
(`bundle_render_status = failed`, which raises the
`agent_bundle_render_failed` alert) and holds that server for five minutes,
then lets one more render through. Before, the broker redelivered the dead
render's task and the sweep re-enqueued it, so it killed one worker process
after another and nothing on the server row said why.

**Renders at once, and fairness.** Renders used to run one at a time across
the whole fleet, and a server whose group kept changing re-rendered in place
up to 50 times while every other server waited. Now up to
`dns_agent_bundle_render_slots` (`DNS_AGENT_BUNDLE_RENDER_SLOTS`, default 2)
run at once, and a server that changed again while it rendered hands its
slot to any render that is waiting before it renders again. Measured on the
same 2,000,000-record group with seven servers: about 40 s per render, so a
full pass took 283 s one at a time and 170 s two at a time (on a 6-core
host; renders are CPU-bound in the worker, so more slots buy little past the
worker's cores).

**The op backlog, under split-horizon views.** Each record change queues one
op per server in the group (#170), so 2M records on seven servers is about
14M op rows, and they pile up while no render finishes. A group *without*
views never reads them in a render: they ship a page at a time (5,000 ops,
about 1.4 s) against the stored bundle that covers them. A group *with* views
cannot apply a record op incrementally, so its render retires every queued op
its body covers. That retire used to load the ops as ORM rows, about 4 kB
each, and after a load it was the larger half of the render: measured on the
2,000,000-record group with one view (the scale lab's shape) and 813,000
queued ops for the server, the render peaked at 1,797 MB and the retire at
3,768 MB, taking 132 s. It now locks and stamps them a chunk of ids at a time
(`RETIRE_CHUNK`, 5,000) with one UPDATE each and loads none: the same render
and retire peaked at 231 MB and the retire took 31 s.

Bounded is not the same as keeping up. Under views every record change
re-renders every server of the group in full, where a group without views
ships the change as an op. With two views and the same backlog a
2,000,000-record render took about four minutes here, so a seven-server
group under a sustained write storm re-renders continuously and never sits
settled; it converges once the writes stop. View-aware incremental ops is
the follow-up that changes this (#2240).

This is the control plane's side. The agent and its daemon have their own
memory to size for the same group (#2223), and
[`APPLIANCE.md`](../deployment/APPLIANCE.md) states what one group is
supported at.

---

## 2. DNS Views (Split-Horizon)

Views allow the same zone name to return **different data** depending on the source IP of the DNS query. This is a native BIND9 feature.

**Views are BIND9-only.** No other driver answers by client address (each driver says so in `capabilities()["views"]`), so on a group whose servers run PowerDNS, Technitium, Windows DNS or a cloud provider the API refuses, with a 422 ([#4565](https://github.com/spatiumnorth/spatiumddi/issues/4565)):

- creating a view;
- creating a zone in a view, pinning a zone to one, or scoping a record to one (zone and record create / update, the zone-template wizard, zone-file import, the DNS importers and the Copilot tools that use them);
- adding such a server to a group that has views: server create, a driver change, a move, and a zone move that would keep a view in such a group (the move preview reports it as `views_refusal`).

The Views tab disables **New View** on such a group and says why. An agent that auto-registers into a group with views is not refused (it would loop); it logs `dns_agent_views_unsupported_driver`.

A group that held views before this was refused keeps working: stored views, zones and records are not rejected on an untouched save, and the views can still be edited and deleted. The group shows a warning (`scope_warnings`) until they are gone. Until then the PowerDNS agent does not merge a zone's per-view copies: a zone that renders the same in every view is served once, to every client (`match-clients` is not applied), and a zone that differs between views serves **only the records identical in every view** (a record of one view, or with a different value in each, is served to nobody, and a record an earlier merged render left behind is removed), and the server reports a partial apply naming the zone (see [`DNS_DRIVERS.md` §4.3](../drivers/DNS_DRIVERS.md)). Before the fix every copy was written into the one zone PowerDNS holds, so whichever view was reconciled last was answered to every client.

### View Model

```
DNSView
  id, server_group_id, name
  description
  match_clients: [CIDR list]     -- source IPs that see this view
  match_destinations: [CIDR list]
  recursion: bool
  forwarders: [ip[@port]] | null -- the view's own default forwarders; null = the group's (#3523)
  forward_policy: first | only | null   -- null = the group's
  forward_transport: do53 | tls  -- the view's OWN transport (not the group's)
  forward_tls_hostname: str | null      -- DoT certificate name, when forward_transport = tls
  deny_answer_private: bool      -- rebinding protection, default off (#4728)
  deny_answer_ranges: [CIDR] | null     -- null = the built-in private/special-use preset
  deny_answer_except_from: [domain] | null  -- domains where a private answer is intended
  zones: [DNSZone]               -- zones present in this view (may differ per view)
  order: int                     -- views are evaluated in order (first match wins)
```

**Clients that no view matches are refused ([#7378](https://github.com/spatiumnorth/spatiumddi/issues/7378)).** Once a group has one view, BIND answers only clients that some view's `match_clients` admits. A view create, edit or delete, or an ACL edit, that takes clients out of every view is a `409` (`detail.code` `view_clients_refused`) unless it carries `acknowledge_refused_clients` (a query parameter on delete). Nothing is asked while a view matches `any` (or `0.0.0.0/0` and `::/0` together are covered), for a group with no server, or under geo steering, which has its own catch-all.

### Common View Pattern

| View Name | match_clients | What It Returns |
|---|---|---|
| `internal` | 10.0.0.0/8, 192.168.0.0/16 | Full internal zone data, internal IP for split names |
| `external` | any (0.0.0.0/0) | Public IP only, limited record set |
| `dmz` | 172.16.0.0/12 | DMZ-specific overrides |

### BIND9 Implementation
- Views map directly to BIND9 `view {}` blocks in `named.conf`
- Each view has its own set of `zone {}` directives; a copy identical to an earlier view's is an `in-view` reference rather than a second load (see "What a view costs in memory" below)
- Config is generated by the driver and pushed via `rndc reconfig` (no restart)

### Where a zone renders, and deleting a view (#2275)

A zone with a `view_id` renders into that view alone among the operator views
(and into every geo view, §17); a record in it scoped to another view is not
rendered and does not carry the zone into that view. A zone with no `view_id`
renders into the view of each view-scoped record in it, and with none of those
it is *shared* and renders into every view (and every geo view). A record
learned from an RFC 2136 update (§19.5) follows its zone and never decides
where it renders. A group with no views renders each zone once.

- **A view that still scopes zones or records cannot be deleted** (409, naming
  them). `view_id` is `ON DELETE SET NULL`, and NULL means shared, so deleting
  `internal` would otherwise serve its zones and records on `external`. Move
  them to another view (or the zone to another group) or delete them first.
  Zones and records in the Trash count too: they keep their `view_id`, and
  would come back shared on restore.
- **Blocking lists scoped to the view** lose that scope when it is deleted, so
  the clients it matched stop being filtered by them; a list scoped to nothing
  else stops being applied anywhere. The API refuses (409, naming them) unless
  the request passes `acknowledge_blocklist_detach=true`. The UI's confirm
  dialog lists them and sends the acknowledgement.
- **One zone name renders at most once per view.** BIND refuses a view that
  declares a zone twice, and the agent then declines the whole group's config.
  The `(group, view, name)` constraint cannot see that a shared zone lands in
  every view, so zone create, update, restore, move and import, record changes
  that move a zone's views, and view delete all refuse (409) a change that
  would render a zone name twice in a view. A collision that already exists
  does not block unrelated edits.

### What a view costs in memory (#3551)

named holds every zone it loads in memory, once per view that loads it. A
zone's copies in two views used to be two separate loads even when they were
identical, so memory scaled with **views × data**: adding a second view to a
group could double named's resident size and put it over the container's
memory limit.

The BIND9 agent now loads such a zone **once**. When a zone's copy in a view
would render exactly as in an earlier view, the earlier view defines it and
the later one references it with BIND's `in-view`:

```
view "restricted" { zone "example.com." { type master; file "…"; … }; };
view "default"    { zone "example.com." { in-view "restricted"; }; };
```

Views keep the order you gave them (it decides which view a client lands
in); the defining view is simply the first one that holds the copy. Only
that view has a zone file, and a record change to the zone reaches every
view that references it. A zone that accepts RFC 2136 updates from clients
is never shared (#3632): an update sent through one view would land in the
one shared zone and be answered in every view, which split-horizon exists to
prevent. When copies that were shared stop being shared (they stop being
identical, or a zone an earlier build shared accepts updates), each view's
new copy starts from the shared zone's data, so no view loses a record it was
serving.

| Shared once | Still one copy per view |
|---|---|
| A zone with no view-scoped records, the same options in each view, and the same view-level `allow-query` | A zone with any record scoped to a view: its copies differ |
| Primary, secondary and stub zones | A zone whose `allow-transfer`, notify, also-notify, dynamic-update ACL or DNSSEC settings differ between its copies (options live on the defining view only) |
| | A zone in views whose `allow-query` differs: a shared zone takes its query ACL from the defining view, so sharing it would refuse the other view's clients |
| | Forward zones (BIND refuses `in-view` of one; they hold no data, so the repeat is free) |
| | A dynamic zone (dynamic updates on): an update a client sends through one view would be answered in the others |
| | Every primary zone of a group with no usable group key of its own: the first operator TSIG key then holds the zone-wide update grant, and clients hold that key |
| | A zone that has stopped taking dynamic updates while a copy still holds RFC 2136 records the control plane did not render (§8 #2850): the copies differ on named even when the bundle's are identical. Each copy keeps its own until the zone itself next changes, which reloads the copy from the render and drops those records anyway (#3632). The control plane's preview cannot see named, so for that window it shows the zone shared |
| | **Every RPZ (blocklist) zone** |

**Blocklists are not shared, and are usually the larger cost.** BIND
refuses a response-policy zone defined with `in-view` ("is not a primary or
secondary zone"), so each view that applies a list loads its own copy of its
RPZ zone. Under views every view gets an RPZ zone of its own
(`spatium-blocklist-<view>.rpz.`) with the group's lists folded in (#1706),
so a group-level list on a group with two views is loaded twice. Measured on
BIND 9.20.29:

| Data | Resident, per copy |
|---|---|
| Authoritative zone, 200,000 A records | about 86 MiB (about 0.45 kB per record) |
| RPZ zone, 100,000 entries (200,000 policy records) | about 135 MiB (about 1.4 kB per entry) on 9.20.29; about 1.0 kB per owner on 9.20.30 with jemalloc (see §8.0) |

So a view adds roughly **1.1 kB × entries** (the estimate; measured 0.93 - 1.04 kB, see §8.0) for each list it applies, and
nothing for the authoritative zones it shares. A 190,000-entry list costs
about 260 MiB per view that applies it. If a view exists only to give some
clients a different blocklist, size the DNS pod for one copy of every list
per view (§8.0); if two views would apply the same lists, consider whether
they need to be separate views at all.

Geo steering adds views too (§17.2): each geo view and the
`spatium-geo-default` catch-all loads its own copy of the group's lists.

**The memory warning.** The control plane estimates what named will hold
for each BIND9 group and compares it with the memory limit the group's
agents run under. It warns; it never refuses a change.

- *The estimate*: 400 MiB for named and the agent at idle, plus about
  0.45 kB per record of each zone copy named loads (a copy shared through
  `in-view` counts once), plus about 1.1 kB per RPZ owner name per view that
  loads it. RPZ owners are counted as the bundle builds each view's zone:
  every domain once across the lists it draws on (the §8 first-writer dedup),
  plus exception domains, which render as passthru owners. Records of a
  secondary zone arrive by transfer and are not counted.
- *The limit*: each BIND9 agent reports its container's cgroup `memory.max`
  on the heartbeat (`dns_server.memory_limit_bytes`), and the smallest one in
  the group is used, since every server renders the same config. When no
  agent has reported one (an older agent, or a container with no limit), the
  shipped 2 GiB DNS pod limit is assumed and the warning says so.
- *The threshold*: 80 % of the limit. At or above it, the warning appears:
  - as `memory_estimate` on `GET /dns/groups/{id}` and the whole estimate
    on `GET /dns/groups/{id}/memory-estimate`;
  - as `memory_warning` on each view of `GET /dns/groups/{id}/views` and on
    each blocking list applied to the group;
  - as a banner on the group's Views and Blocking Lists tabs, with the
    numbers and the fix;
  - as the default-on `dns_memory_pressure` alert (warning from 80 %,
    critical from 100 %);
  - in the Copilot's `get_dns_group_memory_estimate` tool.

  The fix is one of two things: fewer views drawing on the same lists, or a
  larger memory limit for the DNS pod (§8.0 says where to raise it).

**Actual memory (#4193).** The estimate is a model; the agents also report
what they really use. Each heartbeat carries an optional `memory` block:
the container's cgroup usage, peak and limit (`memory.current` /
`memory.peak` on cgroup v2, `memory.usage_in_bytes` /
`memory.max_usage_in_bytes` on v1) and the resident set (`VmRSS`) of the
daemon (`named`, `pdns_server`, Technitium) and of the agent itself. Usage is
the cgroup's own counter, page cache included, so it can read higher than
`kubectl top`'s working set. Every field is best effort: an unreadable one is
left out, and an older agent sends no block at all, which reads as "not
reported" (`null` / "—"), never 0. The latest report is
`dns_server.memory_status` (exposed as `memory_status` on the server read
endpoints and in the Copilot's `find_dns_servers`), and a per-minute sample
goes into `dns_metric_sample` (`mem_*` columns, same retention as the
counters; `GET /dns/servers/{id}/memory-history`). The DNS server list shows
used / limit (amber above 80 %), the server modal shows the breakdown and a
sparkline, and the Blocking Lists tab sets each server's real `named` RSS
beside the estimate (`servers` on `GET /dns/groups/{id}/memory-estimate`).
The DHCP side is the same: `dhcp_server.memory_status`,
`GET /dhcp/servers/{id}/memory-history`, Kea's RSS summed over `kea-dhcp4`
and `kea-dhcp6`.

---

## 3. DNS Server Options & ACLs

Server-level options control how each DNS server (or server group) behaves globally — independent of any individual zone. These map to BIND9 `options {}` / `view {}` blocks. All settings are stored in the `DNSServerOptions` model and pushed to the server by the driver on change.

**Not every driver applies every option** (#4562). BIND9 applies all of them except the PowerDNS dnsdist front and DNS-over-QUIC. PowerDNS (authoritative only) applies notify, `allow_transfer`, query logging, the dnsdist front and the DoT/DoH listeners, uses forwarders for ALIAS expansion only, and applies no recursion, validation, query ACL or RRL option. The Technitium agent applies recursion, forwarders, validation, notify, the query and transfer ACLs, RRL and the encrypted listeners, and not query logging, `blackhole`, `allow_query_cache` or the BIND tuning knobs. Windows DNS, the hosted providers and the agentless Technitium driver apply none. The full table, and the rule the API follows (a change to an option the group's driver does not apply is a 422; an untouched Save and turning an option off keep working), is in [DNS_DRIVERS.md §1A](../drivers/DNS_DRIVERS.md#1a-group-options-each-driver-applies-4562). The Options tab disables what the group's driver does not apply, with a note naming the driver.

### 3.1 Forwarders

Forwarders are upstream resolvers used when the server cannot answer from its own zones.

```
DNSServerOptions.forwarders: list[str]          -- e.g. ["1.1.1.1", "8.8.8.8"]
DNSServerOptions.forward_policy: enum(
  first,     -- try forwarders first, fall back to recursion (BIND9 "forward first")
  only,      -- send all queries to forwarders, never recurse (BIND9 "forward only")
)
```

- **BIND9:** `forwarders { 1.1.1.1; 8.8.8.8; }; forward first|only;` in `options {}` (group-level; a view can override them with its own forwarders, BIND9 only, see #3523)
- Per-zone forward overrides (stub/forward zone type) take precedence over global forwarders

### 3.2 Recursion

Controls whether the server will follow referrals to resolve names it is not authoritative for.

```
DNSServerOptions.recursion_enabled: bool        -- default true for internal resolvers
DNSServerOptions.allow_recursion: list[str]     -- CIDR list; who may use this server as a resolver
                                                --   e.g. ["10.0.0.0/8", "192.168.0.0/16"]
                                                --   "any" or "none" are also valid literals
```

- **BIND9:** `recursion yes|no;` + `allow-recursion { <acl>; };` in `options {}`, rendered **literally** (#1786, #1817). The stored default is local + private networks, `["localhost", "localnets", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"]`, so a recursive group nobody configured is not an open resolver. The private ranges are part of it because `localnets` is the subnets of the interfaces `named` sees: on the plain appliance BIND9 runs on host networking and that is the LAN, but behind the appliance DNS VIP, in the umbrella Helm chart, the `k8s/` manifests and Docker Compose it runs on a pod or bridge network, so `localnets` alone matches only that network. A client on a public address (a routed public subnet, or globally routable IPv6 on a pod-network shape) or a CGNAT / Tailscale address (`100.64.0.0/10` is deliberately not in the default) is refused until you add its network. An explicit `["any"]` renders `any` and really opens recursion (an open resolver, deliberately). `["none"]` refuses everyone. Saving the field blank stores the default (the group-options PUT normalises `[]`); a stored empty list that reaches the agent anyway renders `none` (fail closed), not an omitted line: an omitted `allow-recursion` inherits `allow-query` (BIND 9.20 `server.c`), which the agent renders as `any` by default. Recursion off renders no line. Upgrading rewrites groups stored as exactly `["any"]` (or empty) to the new default (migration `b8e41c7a2d95`); set the client networks or `any` to keep wider recursion. An explicit list applies to every view, and the view's own `allow-query-cache` inherits it unless set. Elements named-checkconf would refuse (malformed, or an ACL not defined in the group) are dropped by the agent; if none survive the line renders as `none` (fail closed). Named ACLs must exist in the group (§8.2), and an ACL the server options cite cannot be deleted or renamed.
- **PowerDNS** does not recurse (authoritative only, no recursor), so the group-options PUT refuses turning `recursion_enabled` on or setting a non-default `allow_recursion` on a group with a PowerDNS server, and the group PUT refuses turning `is_recursive` on (#4562). A group that already stores the values re-saves untouched, and turning recursion off stays allowed. Forwarders are accepted: they are used for ALIAS expansion only. Adding a PowerDNS server to a group that already has recursion on is not refused. Use a BIND9 or Technitium group for a resolver. The hosted providers follow the same rule; on Windows DNS and agentless Technitium, whose own recursion SpatiumDDI does not manage, any change to either field is refused.
- **Technitium** follows the same values (#1817): the default maps to `UseSpecifiedNetworkACL` with one deduplicated ACL of loopback plus the RFC 1918 + ULA + link-local ranges, `["any"]` to `Allow`, empty to `Deny`. The one difference is `localnets`: BIND's is the server's directly attached subnets, Technitium has no equivalent, so it uses the private ranges (the same set as its own private-networks default).
- Authoritative-only servers must have `recursion_enabled: false` + `allow_recursion: ["none"]`

### 3.3 DNSSEC Resolution

Controls whether the server validates DNSSEC signatures when resolving.

```
DNSServerOptions.dnssec_validation: enum(
  auto,      -- validate using built-in / managed-keys (recommended)
  yes,       -- validate; trust anchors must be manually configured
  no,        -- do not validate DNSSEC
)

DNSServerOptions.trust_anchors: list[DNSTrustAnchor]

DNSTrustAnchor
  id, server_options_id
  zone_name: str          -- e.g. "." for root, "example.com." for island trust
  algorithm: int          -- DNSKEY algorithm number (e.g. 13 = ECDSAP256SHA256)
  key_tag: int
  public_key: str         -- base64-encoded DNSKEY public key
  is_initial_key: bool    -- true = initial-key (RFC 5011 managed), false = static-key
  added_at, added_by
```

- **BIND9:** `dnssec-validation auto|yes|no;` in `options {}` or per-view; trust anchors are rendered as a top-level `trust-anchors { ... };` statement (`static-key` / `initial-key`, flags 257, protocol 3; DNSKEY anchors only, no DS), shipped in the bundle so adding or removing one re-renders `named.conf` (#2266). BIND 9.20 refuses to load `yes` with no anchor, so on a group holding a BIND9 server (an empty group counts) setting `yes` without one, removing the last anchor while `yes`, adding a BIND9 server to such a group, and a `yes` platform default for new groups are all 422 (#3560); the message offers `auto` (the built-in root anchor) or adding an anchor. A row already stored that way is rendered as `auto` so the group keeps converging, and the options response carries a `dnssec_warnings` entry saying so, shown on the group's Options tab. The Options tab disables `yes` (with the reason) until the group has an anchor, and Settings does not offer it as a default. PowerDNS and Technitium accept `yes` unchanged. A root (`.`) anchor must be `initial-key`: a `static-key` root anchor is a 422 in every validation mode (#3609), because BIND 9.20 refuses it beside `auto` ("static trust anchor for root zone cannot be used with 'dnssec-validation auto'") and warns that it "WILL FAIL after key rollover" under `yes`. A static root anchor stored before that refusal is rendered as `initial-key` (RFC 5011 tracking from the same key, which loads under `auto`, `yes` and `no`) and the options response carries a `dnssec_warnings` entry saying so; switching such a group to `auto` and adding a BIND9 server to it therefore stay allowed. Static anchors for other zones are accepted as before
- **UI (#3572):** the group's Options tab edits `also-notify`, `allow-notify`, `allow-query-cache` and `blackhole` (Notify and Query & Transfer ACLs cards) and has a trust-anchor editor in the DNSSEC card (list, add, delete; superadmin only, like the rest of Options). A control the group's drivers cannot apply (`blackhole` / `allow-query-cache` on PowerDNS or Technitium, `allow-notify` on Technitium, trust anchors on any non-BIND9 server) is disabled with the reason; one holding a stored non-default value stays enabled so it can be cleared. The API's refusals and address-match validation are unchanged and shown inline
- **PowerDNS / Technitium / agentless drivers:** have no equivalent, so adding a trust anchor to a group with such a server is a 422. Values are validated (zone name, algorithm 1-255, key tag, base64 key) because they land verbatim in `named.conf`
- The root DNSSEC trust anchor (ICANN KSK) is pre-loaded automatically when `dnssec_validation: auto`
- UI shows DNSSEC chain validation status for each zone
- **Trust-anchor telemetry (#5976).** `DNSServerOptions.trust_anchor_telemetry: bool`, default `false`. BIND9 renders `trust-anchor-telemetry no;` unless it is on; BIND's own default is `yes`, which sends a `_ta-<key tags>` query toward the root about once a day (RFC 8145) so the root operators can measure readiness for a root key rollover. Toggle: the group's Options tab, *DNSSEC Validation* card. PowerDNS and Technitium send no such query, so turning it on for a group with one of them is a 422. See [PRIVACY.md](../PRIVACY.md) §3.5. `root-key-sentinel` is left at BIND's default: it answers a client's test names and sends nothing

> **Validation vs. signing.** The setting above controls whether the
> server *validates* answers as a resolver. *Signing* your own zones is a
> separate feature — see §3.3a (BIND9) / §0 (PowerDNS).

### 3.3a Zone signing — BIND9 inline-signing (issue #49)

BIND9 9.16+ `dnssec-policy` inline-signing. A **DNSSECPolicy** maps 1:1
to a BIND `dnssec-policy "<name>" { ... };` block — algorithm, NSEC3
params, KSK/ZSK lifetimes — and a zone references one. **BIND owns and
auto-rotates the private keys** (the modern, recommended model); SpatiumDDI
stores only the *public* state it reports back (DS rrset + per-key status),
so there is no private-key custody.

- **Policies** are managed at **DNS → DNSSEC Policies** (`/dns/dnssec-policies`).
  A built-in `default` policy is seeded and read-only. It is BIND's own
  `default`: ECDSAP256SHA256, NSEC, one combined signing key (CSK) with an
  unlimited lifetime — no separate KSK / ZSK and no rollover. (The stored
  0 / 90-day lifetime columns on that row are never sent to BIND; the page
  draws it as "CSK, unlimited".)
- **A signed zone on BIND9 may hold no TTL over 86400 seconds (one day)**
  ([#6541](https://github.com/spatiumnorth/spatiumddi/issues/6541)). named
  does not load a signed zone holding a longer one (`max-zone-ttl`), the
  zone's default TTL and every record included; the SOA refresh, retry,
  expire and minimum timers do not count. Signing such a zone is refused and
  names a record, and so is giving a signed zone a longer TTL. Records that
  IPAM, DHCP, DDNS and Sync with Servers write themselves are written with
  86400 instead. PowerDNS and Technitium have no such limit. A zone that
  breaks it all the same (signed before this check existed) is served
  unsigned, with a message on the server, until its TTLs are lowered; a
  served signed zone that gains a longer TTL keeps its last good copy. The
  other zones of the group keep applying.
- **Sign a zone** from its DNSSEC card (`POST .../dnssec/sign` with an
  optional `policy_id` — null ⇒ `default`). Signing is **config-driven**:
  flipping `dnssec_enabled` (+ policy) reshapes the agent ConfigBundle, the
  agent renders `dnssec-policy "<name>"; inline-signing yes;` into the zone
  stanza (and a top-level `dnssec-policy { }` block for custom policies),
  BIND auto-generates keys in `key-directory` and signs.
- **DS export.** After signing the agent runs `rndc dnssec -status` +
  computes the SHA-256 DS from the KSK key files (in-process, no BIND
  tools needed) and reports the DS rrset + per-key state back via
  `POST /dns/agents/dnssec-state`; the card surfaces the DS records to
  paste at the parent registrar, plus a per-key table (tag / type / state).
  The DS shown is the set BIND itself would publish as CDS: only keys whose
  `DSState` is rumoured or omnipresent. So a newly signed zone shows **no
  DS until its new signatures have propagated**: on the built-in `default`
  policy about a day, since BIND's own `PublishCDS` time for a new key
  falls 24 h 5 min after signing (#3154). A KSK being withdrawn at the end
  of a rollover drops out of the card when BIND withdraws it. The agent re-reads this state every 5 minutes, not
  only after a config change, so both transitions reach the card on their
  own.
- **Manual rollover.** The card's per-key **Roll** button
  (`POST .../dnssec/rollover`) enqueues a `dnssec_rollover` op; the agent
  runs `rndc dnssec -rollover -key <tag>`. Routine rollover is automatic
  per the policy — this is the "roll now" escape hatch.
- **Moving a signed zone to a single key (#6011).** Deleting a policy,
  signing a zone again with `policy_id: null`, or editing a policy can move a
  KSK + ZSK zone to one combined key (CSK). On BIND9 (9.20) doing that in one
  step can leave the zone with no signatures at all once the old ZSK is
  withdrawn, about a day later. So the agent first gives the zone a transition
  policy (`spatium-csk-move--…`) that keeps the old KSK beside the new CSK, has
  the CSK sign every name (`rndc sign`) while the old signatures are still
  there, and applies the CSK policy once the old ZSK is gone. The old KSK then
  retires as in any KSK rollover, waiting for `rndc dnssec -checkds` to see the
  parent's DS move; until then it keeps signing the DNSKEY set, so the zone
  stays valid from the old DS however long that is. The agent also asks named,
  with DO, once a minute for each signed zone's NS set, a name that does not
  exist and a few of its records (a later change signs the apex again, so the
  NS set alone does not tell): a zone served without signatures is signed
  again from its raw copy (taken out of the configuration
  and put back), and one that stays unsigned is named on the server row. A
  start of the agent keeps a zone's signed copy (see below), but not one the
  watch found unsigned, nor one whose DNSKEY set is not signed by a key the
  parent's DS may name: such a zone is signed again from its raw copy at the
  start. Do **not** mend such a zone with `rndc sign` or Unsign + Sign: with
  the old KSK retiring, both leave the DNSKEY set signed by the CSK alone, so
  the zone is bogus until the parent's DS moves. PowerDNS and Technitium have
  no such move: their agents sign only a zone that has no keys, always with a
  KSK + ZSK pair.
- **Restarts keep the signed copy (#6139, #6138).** BIND keeps a signed
  zone's signed copy and its journal (`<zone>.db.signed`, `.signed.jnl`)
  beside the zone's file. The agent hard-links both into each new rendered
  tree, so a restart of the server, a reboot or an upgrade finds them: the zone
  is served signed from the first answer, at the serial it had, however large
  it is. Records changed while the agent was down are signed on top of that
  copy and served under a later serial. BIND signs the zone again from the
  unsigned one only where there is nothing sound to start from: the pair does
  not load (`named-compilezone -j` is asked, because named answers SERVFAIL for
  a zone started on a mismatched or cut-off pair), the journal is shorter than
  its header says (named loads such a journal and applies half of its last
  change), a signature in it was made by a key whose private file is gone
  (named would serve the old records for good), the watch above marked it, or
  no copy is left. The agent then logs
  `bind9_signed_zone_starts_without_signed_copy` with the last serial it could
  find (a journal's end, an older copy) and serves past it. Where it finds none,
  which can happen on the first start after an upgrade from 1.1.0, the zone's
  serial may be lower than a secondary's until the primary's passes it; the log
  says so. A secondary in that state can be brought up to date with
  `rndc retransfer <zone>` on it.
- **Views and unsigning do not take the serial back (#6215).** A signed zone
  is served ahead of the serial SpatiumDDI holds, by each re-signing. When a
  zone moves to other views (its first view, its last, a view added, removed or
  renamed) BIND loads it from another file (or a view that shares a copy
  through `in-view` takes up another), and when it is unsigned or signed
  again BIND loads it anew. Before the swap the agent asks BIND what it serves
  (or reads the zone's files where BIND does not answer, and at a start), and
  renders the zone one past it unless the render's serial is already later. A
  zone in several views goes past the latest of them. While the zone is still
  signed, or in a group with views, SpatiumDDI's own serial can stay behind the
  served one: each later change is served past what BIND held, and the drift
  report does not count a server ahead of SpatiumDDI's serial as behind. After unsigning in a group
  without views, SpatiumDDI takes the served serial as its own (#5297).
- **Key cleanup (#2309).** When a zone stops being signed on a BIND9
  server — unsigned, deleted, or moved to another group — the agent removes
  its `K<zone>.+…` files from the key directory once the zone has stayed
  unsigned there for a grace period, default **7 days**
  (`DNSSEC_KEY_PRUNE_GRACE_SECONDS` on the agent; `0` removes them on the
  first successful apply). The window is deliberate: re-signing a zone after
  its keys are gone makes BIND generate a new KSK whose DS the parent does
  not have, so the zone goes bogus until the registrar is updated. Signed
  again inside the window, the zone keeps its old keys and its DS stays
  valid. Nothing is removed while the agent's newest config has failed to
  apply, and each server ages out only its own key files.
- **Driver gating.** Sign/unsign are allowed on BIND9 + PowerDNS groups,
  rollover on BIND9 only; Windows DNS is refused (422). NSEC3 follows
  RFC 9276 (iterations 0 + salt-length 0 recommended) — the policy editor
  warns when iterations > 0.

### 3.4 GSS-TSIG

**Not supported yet.** GSS-TSIG (Kerberos-signed RFC 2136 updates, which AD-integrated zones set to "Secure only" require) is not implemented, so SpatiumDDI cannot accept or send such updates. The `gss_tsig_*` server options that used to appear here were stored but never rendered, and were removed in #3561. Real support is tracked in [#1128](https://github.com/spatiumnorth/spatiumddi/issues/1128) (Kerberos transport) and [#444](https://github.com/spatiumnorth/spatiumddi/issues/444); it will use `tkey-gssapi-keytab` with a mounted keytab and `krb5-*` / `ms-*` update-policy rules. `tkey-domain` is obsolete (no effect since BIND 9.20, removed in 9.21.15) and must not be configured.

### 3.5 Notify

Controls whether the primary server notifies secondaries when a zone changes.

```
DNSServerOptions.notify_enabled: bool | enum(explicit, master-only, yes, no)
                                                -- "explicit" = only servers in also-notify list
DNSServerOptions.also_notify: list[str]         -- extra IPs to notify beyond NS records
                                                --   e.g. ["10.0.0.53", "10.0.1.53"]
DNSServerOptions.allow_notify: list[str]        -- who may send NOTIFY to this server
                                                --   (for secondary servers receiving notifies)
                                                --   e.g. ["10.0.0.1", "10.0.0.2"]
```

- **BIND9:** `notify yes|explicit|master-only|no;` + `also-notify { ... };` + `allow-notify { ... };`
- **Technitium (agent-managed, #2267):** `notify` + `notifyNameServers` on each Primary / Secondary zone. `yes` is the zone's NS set plus the also-notify list; `explicit` only the list; `no` nothing; `master-only` / `primary-only` as `yes` on a Primary and nothing on a Secondary. A zone's own value overrides the group's. Technitium's list takes bare IP addresses, so an `also_notify` entry with a port, key or hostname is refused with a 422, and so is `allow_notify` (a Technitium secondary accepts NOTIFY only from its own primaries).
- Notify settings can be overridden per-zone (the zone model inherits from server defaults)
- `also_notify` is useful when secondaries are stealth (not listed in zone NS records)
- `allow_notify` on secondaries controls which primaries are trusted to trigger a zone transfer

### 3.6 Query & Transfer Access Controls

Fine-grained controls over who can query, use the cache, transfer zones, and what gets blackholed.

```
DNSServerOptions.allow_query: list[str]         -- who may submit DNS queries
                                                --   default: ["any"]
DNSServerOptions.allow_query_cache: list[str]   -- who may use the recursive cache
                                                --   default: ["localhost", "localnets"]
DNSServerOptions.allow_transfer: list[str]      -- who may receive full zone transfers (AXFR/IXFR)
                                                --   default: ["none"]
DNSServerOptions.blackhole: list[str]           -- queries from these addresses are dropped silently
                                                --   e.g. ["192.0.2.0/24", "198.51.100.0/24"]
```

- **BIND9:** `allow-query { <acl>; };`, `allow-query-cache { <acl>; };`, `allow-transfer { <acl>; };`, `blackhole { <acl>; };` in `options {}` or per-view
- All values accept BIND9 ACL names (see §3.7), CIDRs, or literals (`any`, `none`, `localhost`, `localnets`)
- Can be overridden at the **view** level and further overridden at the **zone** level
- `blackhole` is applied before any ACL processing — matching queries receive no response (useful for DoS mitigation). BIND9 only: Technitium and PowerDNS cannot drop a client by address, so the API refuses a non-empty `blackhole` on a group with either (422)
- **Technitium:** the group `allow_query` and a primary / secondary / stub zone's own `allow_query` become that zone's query access (`queryAccess` + `queryAccessNetworkACL`); an empty or unset zone list inherits the group's, and a forward zone always uses the group's, as on BIND. An element Technitium cannot express (`localnets`, a key, an undefined ACL) is refused with a 422 rather than stored and left unenforced
- `allow_query_cache` should be restricted to internal clients on authoritative-only servers (`none`). The group-level value renders on BIND9 only (#2264) and only when it differs from the stored default `["localhost", "localnets"]`; an untouched group leaves BIND's own default (derived from `allow-recursion`). PowerDNS and Technitium have no cache-access ACL, so a non-default value is refused (422) for a group holding one of them.

### 3.7 DNS ACLs (Named Access Control Lists)

Named ACLs are reusable address match lists that can be referenced in any option above. They avoid repeating long CIDR lists across multiple settings.

```
DNSAcl
  id, server_group_id (nullable — global ACLs apply to all groups in the server group)
  name: str             -- e.g. "internal-clients", "trusted-secondaries"
  description: str
  entries: list[DNSAclEntry]

DNSAclEntry
  id, acl_id
  value: str            -- CIDR, IP, key name (e.g. "!10.0.0.5", "key my-tsig-key")
  negate: bool          -- if true, prefix with ! in generated config
  order: int            -- entries evaluated in order; first match wins
```

**Predefined ACL literals (no definition needed):**

| Literal | Meaning |
|---|---|
| `any` | All addresses |
| `none` | No addresses |
| `localhost` | All loopback addresses on the server |
| `localnets` | All directly attached networks |

**Example usage:**

```
ACL "internal-clients": 10.0.0.0/8, 192.168.0.0/16, 172.16.0.0/12
ACL "trusted-secondaries": 10.0.0.53, 10.0.1.53

allow_query:       ["internal-clients", "any"]   -- queries from anywhere allowed (auth server)
allow_query_cache: ["internal-clients"]           -- only internal clients use cache
allow_transfer:    ["trusted-secondaries"]        -- only known secondaries get AXFR
blackhole:         ["198.51.100.0/24"]            -- silently drop known bad actor range
```

- **BIND9:** ACLs are emitted as `acl "<name>" { ... };` blocks at the top of `named.conf`, before `options {}` and `view {}` blocks
- ACLs are managed at the **server group** level; views and zones within that group reference them by name
- UI: ACL editor under DNS Server Group settings — list of named ACLs, each with an ordered entry list; drag-to-reorder entries; inline negation toggle

### 3.8 Rate limiting (RRL) + amplification defenses (issue #146)

BIND9 Response Rate Limiting (RRL) and the related amplification-reduction knobs are exposed on `DNSServerOptions` (group-level; they apply to every view on the group) and render into the `options {}` block of `named.conf`. RRL is the single most effective in-process defense against DNS amplification — it drops or truncates duplicate responses to the same client `/24` + qname within a sliding window.

```
DNSServerOptions.rrl_enabled: bool                  -- default false (feature off — no rate-limit{} block rendered)
DNSServerOptions.rrl_responses_per_second: int      -- 1–1000; per-client-/24 response budget
DNSServerOptions.rrl_window: int                    -- 1–3600 seconds; the accounting window
DNSServerOptions.rrl_slip: int                      -- 0–10; every Nth dropped response is truncated (TC=1)
                                                    --   instead of dropped, so legit clients can retry over TCP
DNSServerOptions.rrl_qps_scale: int | null          -- optional; tighten the limit as overall QPS rises
DNSServerOptions.rrl_exempt_clients: list[str]      -- CIDRs / ACL names never rate-limited (e.g. your secondaries)
DNSServerOptions.rrl_log_only: bool                 -- default false; DRY RUN — count + log would-be drops without
                                                    --   actually dropping. Use to size the limit before enforcing.

DNSServerOptions.minimal_responses: bool            -- default false; emit "minimal-responses yes;" to shrink the
                                                    --   amplification payload (omit the extra section unless required)
DNSServerOptions.tcp_clients: int | null            -- optional; max simultaneous TCP clients
DNSServerOptions.clients_per_query: int | null      -- optional; starting per-query duplicate-client cap
DNSServerOptions.max_clients_per_query: int | null  -- optional; ceiling for clients_per_query
DNSServerOptions.recursive_clients: int | null      -- optional; "recursive-clients" cap on simultaneous recursive lookups
DNSServerOptions.serve_stale_enabled: bool          -- default false; "stale-cache-enable yes;" + "stale-answer-enable yes;" (keep expired records and answer from them)
DNSServerOptions.stale_answer_ttl: int | null       -- optional; "stale-answer-ttl", only rendered while serve-stale is on
DNSServerOptions.max_stale_ttl: int | null          -- optional; "max-stale-ttl", only rendered while serve-stale is on
DNSServerOptions.ixfr_from_differences: str | null  -- optional; yes|no|primary|secondary, "ixfr-from-differences" (IXFR to external secondaries)
DNSServerOptions.max_journal_size: int | null       -- optional; bytes (4096..1 TiB), "max-journal-size" for DDNS-heavy zones
DNSServerOptions.notify_defer: int | null           -- optional; seconds (1..86400), "notify-defer" to batch NOTIFY after bulk imports
DNSServerOptions.stale_refresh_time: int | null     -- optional; "stale-refresh-time", only rendered while serve-stale is on
DNSServerOptions.max_recursion_queries: int | null  -- optional; "max-recursion-queries"
DNSServerOptions.max_query_count: int | null        -- optional; "max-query-count"
DNSServerOptions.allow_update_forwarding: list[str] -- default []; "allow-update-forwarding" (a grant: a secondary relays these clients' DDNS to the primary; the primary sees the secondary's address, so `any` or a wide range defeats an address-based `allow-update` there, prefer a narrow range or `key <name>`)
DNSZone.allow_update_forwarding: list[str] | null   -- secondary zones only; null inherits the group's list
```

- **BIND9:** renders into `options {}`:
  ```
  rate-limit {
      responses-per-second 15;
      window 15;
      slip 2;
      qps-scale 250;                       // only when set
      exempt-clients { 10.0.0.0/8; };      // only when non-empty
      log-only yes;                        // only when rrl_log_only
  };
  minimal-responses yes;                   // only when minimal_responses
  tcp-clients 150;                         // only when set
  clients-per-query 10;                    // only when set
  max-clients-per-query 100;               // only when set
  ```
- **Defaults are a no-op.** With `rrl_enabled=false`, `minimal_responses=false`, and the optional knobs unset, the rendered `named.conf` is byte-identical to before the feature existed — adding it never changes an existing group's behavior until an operator opts in.
- **PowerDNS:** authoritative `pdns_server` has no RRL equivalent; the project's answer there is a **dnsdist front** (Phase 2 — see below). These RRL/amplification knobs are BIND9-only.
- **Recommended starting point** for an internet-facing authoritative server: `rrl_enabled=true`, `responses-per-second≈15`, `window=15`, `slip=2`, exempt your own secondaries. Run with `log-only=true` first and watch the drop counters before enforcing.
- UI: **DNS → a server group → Options → "Rate limiting (RRL) & amplification"** card.
- MCP: `find_dns_rate_limit_settings` (read-only) reports the posture per group.
- **Observability (Phase 3 — shipped):** the BIND9 agent ships `RateDropped` + `RateSlipped` from the statistics-channels XML as `rate_dropped` / `rate_slipped` on the per-minute `dns_metric_sample`; the server detail modal's Stats tab draws an **"RRL drops/s"** line (shown once a server has dropped anything), and the default-off **`dns_rate_limit_dropping`** alert rule fires when drops over a 15-minute window clear a floor (`min_free_addresses`, default 100) — i.e. the server is actively shedding a flood. Auto-resolves when it subsides.

#### dnsdist front for PowerDNS (Phase 2)

PowerDNS Authoritative has no RRL, so rate limiting / DDoS defense in front of a PowerDNS group is provided by an opt-in **dnsdist sidecar** that binds `:53` and forwards to pdns. Configured group-level on `DNSServerOptions` (PowerDNS groups), default-off:

```
DNSServerOptions.dnsdist_enabled: bool                   -- default false
DNSServerOptions.dnsdist_max_qps_per_client: int | null  -- per-source-IP QPS cap (MaxQPSIPRule)
DNSServerOptions.dnsdist_action: enum(truncate, drop)    -- over-cap action; truncate sets TC=1 so a
                                                         --   legit client retries over TCP (default)
DNSServerOptions.dnsdist_dynblock_qps: int | null        -- sustained-rate dynamic block (exceedQRate over 10s)
DNSServerOptions.dnsdist_dynblock_seconds: int           -- dynamic block duration (default 60)
```

- The PowerDNS agent renders only the **rate-limit rules** (`MaxQPSIPRule` + `TCAction`/`DropAction`, `dynBlockRulesGroup:setQueryRate`) into a shared `dnsdist-rules.conf`; the dnsdist **front is a separate container** whose entrypoint composes those rules onto its base (`setLocal(:53)` + `newServer → dns-powerdns:53`) and reloads on change. **pdns never moves port** — the front forwards to pdns:53 over the network, fully decoupled from pdns's lifecycle. With dnsdist disabled the front is a plain pass-through (safe no-op).
- **Deploy the front:** compose `--profile dns-powerdns-with-dnsdist` (alongside `--profile dns-powerdns`); point DNS clients at the front (host `:5455` in the dev compose). **docker-compose only for now** — the k8s/appliance front (a dnsdist Deployment fronting the hostNetwork pdns DaemonSet) is a follow-up.
- UI: **DNS → a server group → Options → "dnsdist front (PowerDNS)"** card. MCP `find_dns_rate_limit_settings` reports the dnsdist posture alongside RRL.

### 3.9a dnstap and per-zone statistics (BIND9, issue #5974)

Two kinds of query telemetry, both off by default.

**dnstap** (group **Options** → *dnstap*, `PUT /dns/groups/{id}/options` `dnstap`) is a binary feed of queries and responses, cheaper per query than query logging. `named` writes it to a fixed unix socket, and the DNS agent reads it, keeps what the group asked for and writes it to one target:

| Target | Where | Notes |
|---|---|---|
| `file` (default) | `/var/log/named/dnstap.log` in the DNS server's container | JSON lines, or raw dnstap frames (`format: dnstap`, read with `dnstap-read`). Rotated at `file_max_mb` (10) keeping `file_keep` (5) files, so at most `file_max_mb × file_keep` on disk. The files live in the container, not on a volume: they are **lost when the container is recreated** (an upgrade does that) |
| `tcp` | your collector | JSON lines, unencrypted; reconnects after 5 s while the collector is away |
| `syslog` | your collector | one RFC 5424 datagram per record, UDP |

- **Message types**: `auth`, `client`, `resolver`, `forwarder`, `update`, each optionally `-query` or `-response` (the API takes the suffixed forms). BIND classifies a message by its recursion-desired bit, so an authoritative server answers most queries as `client-response` and `auth` alone misses them. The default is `auth` + `client`.
- **Zones** keeps only names at or under the listed zones; **sample rate** keeps one query (and its response) in N.
- Changing the types, the target or switching dnstap off takes a reconfigure, not a restart. The socket path never changes.
- A config apply that reloads `named` makes it reopen dnstap, and it reconnects only when the next records are due: expect the first second or two of traffic after such a change to be missing. dnstap is telemetry, not an audit trail.
- **Nothing blocks a query.** `named` queues frames in a fixed buffer and drops them when a reader is slow; the agent keeps at most 5,000 records (8 MiB) in memory and drops beyond that, counting them (`dnstap_dropping` in the agent log). A full or read-only filesystem, or a collector that is away, drops records too.
- **Cost.** In a load test, switching dnstap on cost about 15–30% of peak queries a second (test machine busy, `named` and the agent sharing its cores). The agent decodes every message in Python (about 60,000 a second on one free core; raw `dnstap` frames with no filter or sampling are not decoded). When it falls behind, `named` drops records without the agent seeing them, so a busy server's feed is incomplete.
- **Not on the UBI (OpenShift) image**: its `named` is built without dnstap. The agent leaves the statements out, logs `dnstap_not_in_this_build` and says so to the control plane: the group's Options tab names the server, and switching dnstap on is refused when no BIND9 server of the group can run it.
- PowerDNS and Technitium groups refuse it. An agent older than this release ignores it.

**Per-zone statistics** (a zone's *Per-zone query statistics* box, `statistics_enabled` on the zone) graph one zone's queries in each server's **Stats** tab, and are served by `GET /metrics/dns/zones` and the `find_dns_zone_statistics` copilot tool. While any zone of a group has it, `named.conf` carries `zone-statistics none;` in `options` and `zone-statistics full;` on those zones, so the statistics channel lists only them, however many zones the server holds. Counts are kept per minute for the metric retention period (7 days by default), one row per server and zone for each minute the zone was queried: up to 10,000 rows per server and zone over 7 days, so thousands of busy zones make a table of tens of millions of rows. Select the zones you want to watch rather than every zone. Forward and stub zones keep no counters and are refused; blocklist (RPZ) zones only count rewrites.

### 3.9 Options Precedence

Settings can be defined at three levels and are evaluated from most-specific to least-specific:

```
Zone override  (per-zone notify, allow-transfer, also-notify)
    ↓
View override  (per-view recursion, allow-query, allow-query-cache)
    ↓
Server default (DNSServerOptions — applies to all views/zones on that server)
```

Forwarders are set on the group and, optionally, per view: a view takes its own `forwarders`, `forward_policy`, `forward_transport` and `forward_tls_hostname`, and the BIND9 agent renders them inside that view's `view {}` block. A view that sets none inherits the group's `forwarders`. See "A view can have its own default forwarders" ([#3523](https://github.com/spatiumnorth/spatiumddi/issues/3523)).

The driver is responsible for generating the correct BIND9 config that reflects this layered precedence. Service-layer code must not hard-code driver specifics.

---

## 4. DNS Zone Tree

Zones are displayed and managed in a **tree hierarchy** that mirrors the DNS namespace naturally.

<p align="center">
  <img src="../assets/diagrams/dns-namespace-views.svg" alt="DNS zone tree — namespace hierarchy with view scoping" width="900"/>
</p>

### Zone Model

> **Renaming (#3265).** A zone that holds records cannot be renamed: the API answers 409, because each record's name, the name IPAM keeps on its addresses and the PTR values it published are stored under the zone's name and would stay on the old one. Records in the Trash count too, since a restore brings a record back under the name it was deleted with. Create a zone under the new name and move the records (Export CSV, then Import CSV in the new zone with the `id` column cleared), or delete them first and purge them from the Trash. An empty zone renames freely. A change of type that is refused (a zone with records to secondary, stub or forward, or a stub zone to primary) is done by deleting the zone and creating it again under the new type; the old zone stays in the Trash until it is purged.

```
DNSZone
  id, server_group_id, view_id (nullable)
  name (FQDN with trailing dot, e.g., "example.com.")
  type: enum(primary, secondary, stub, forward)
  kind: enum(forward, reverse)    -- forward or reverse lookup zone; a primary
                                  --   zone under in-addr.arpa / ip6.arpa is reverse (#1310)
  ttl (default SOA TTL)
  refresh, retry, expire, minimum (SOA fields)
  primary_ns, admin_email         (SOA fields; primary_ns is a fully qualified
                                  --   host name, trailing dot optional, or empty
                                  --   for "use the zone's NS" (#2075))
  is_auto_generated: bool         -- created automatically for a subnet
  linked_subnet_id (nullable FK)  -- if reverse zone, tied to a subnet
  dnssec_enabled: bool
  last_serial: int
  last_pushed_at: timestamp
```

### Zone ↔ Subnet Binding

Every subnet can be assigned:
- A **forward DNS zone** (for auto-creating A/AAAA records)
- A **reverse DNS zone** (for auto-creating PTR records)

A subnet created with a DNS server group gets its reverse zone then (`2.1.10.in-addr.arpa.` for `10.1.2.0/24`), unless `skip_reverse_zone` is set. A subnet that gets its group later gets the zone on the next address write or from **Sync DNS**, whose dialog names the zones that Apply creates (below).

A subnet gets one reverse zone per `/24` it spans (#1840), never one enclosing zone: a `/16` zone for a `10.1.2.0/23` would make SpatiumDDI authoritative for addresses outside the subnet and shadow reverse DNS someone else serves. A `/24` or longer gets its own `/24` (`2.1.10.in-addr.arpa.`; a `/25` shares its `/24`'s zone with its neighbours), a `/23` gets two, a `/20` sixteen and a `/17` 128. The bound for wide subnets is the `/16`: a `/9`–`/16` gets one zone per `/16` it contains (a `/16` its one `/16` zone, a `/12` sixteen), and a `/8` or wider one per `/8`, because per-`/24` would mean up to 32,768 zones and each `/16` lies wholly inside the subnet anyway. IPv6 uses one zone per nibble-aligned piece: a `/48`, `/56` and `/64` get one zone each, and a `/55` gets its two `/56` zones. The zones of a subnet are a set: delete retires every zone of it (a zone another subnet still lives in is re-linked to that subnet instead), a resize grow adds the zones for the new range, and the reverse-zone backfill creates the missing ones. Which zone takes an address's PTR is decided per address, as the most specific reverse zone in the subnet's group that covers it, so an install's earlier first-`/24` zone for a `/23` keeps serving its addresses and the second `/24`'s zone is added on the next allocation or backfill.

> **Overlapping IP spaces (#844).** The same CIDR in two IP spaces computes the same reverse zone name, and a DNS group can hold only one zone by that name — sharing it would merge two tenants' PTRs into one RRset (cross-tenant hostname disclosure). SpatiumDDI therefore refuses to attach a second space's subnet to a reverse zone another space's subnet created (the IPs get no PTR, logged as `reverse_zone_cross_space_conflict`), and PTR sync skips reverse zones linked to a different space's subnet. **Overlapping IP spaces need a separate DNS server group per space.** Operator-created reverse zones with no linked subnet stay shared — no space can be attributed to them.

> **A tenant user creates no reverse zones (#4263).** A subnet that a tenant user creates or resizes makes no new reverse zone, and neither does an address the tenant user writes: DNS is shared between tenants, and the network is the tenant's own choice. A reverse zone that already exists is used as above. When part of the network is left without one, the answer to the subnet create or resize says so in `warnings`, and an operator creates it, for example with the reverse-zone backfill.

> **A reverse zone an agentless server refuses (#6157).** In a group of agentless servers (Windows DNS with credentials, Technitium API, an opted-in cloud provider) SpatiumDDI creates the zone on the server after saving it. When the server refuses, the subnet is still saved, the zone is kept and the create is retried every few minutes, and the refusal is reported: in `warnings` on the answer to the subnet create, update, resize, reverse-zone backfill and plan apply (`dns_warnings` on the IPAM import), in the `errors` of a Sync DNS commit, in `warnings` on the DNS and DHCP imports, in `zone_warnings` of the Sync DNS summary and preview, and as `provider_create_warning` on the zone. The zone's records are not published until a create succeeds. What the server answered (its name and error) is shown only to a caller who can read the DNS zone or its server group. To give the zone up, set `skip_reverse_zone` on the subnet through the API, then delete the zone.

---

## 5. DNS Records

### Supported Record Types

`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `PTR`, `SRV`, `CAA`, `TLSA`, `SSHFP`, `NAPTR`, `LOC`, `SVCB`, `HTTPS`, `DNAME`

`LOC` is driver-gated too: it is accepted only on groups whose servers are all BIND9 or PowerDNS (422 otherwise, #1778). Plus the PowerDNS-only `ALIAS` (CNAME-at-apex) and `LUA` (computed responses) types, which are driver-gated (and `LUA` writes are also superadmin-only) — see §0 and `_DRIVER_GATED_RECORD_TYPES` in `backend/app/api/v1/dns/router.py`.

### Record Model

```
DNSRecord
  id, zone_id, view_id (nullable)
  name (relative to zone, e.g., "host1" for host1.example.com.)
  fqdn (computed, stored for search)
  type: enum(A, AAAA, CNAME, ...)
  value
  ttl (overrides zone default if set)
  priority (for MX, SRV)
  weight, port (for SRV)
  auto_generated: bool   -- set true when created by DDNS or IPAM allocation
  ip_address_id (nullable FK) -- links back to IPAddress if auto-generated
  created_by_user_id, created_at
  last_modified_at
```

**A zone never holds the same record twice** ([#1230](https://github.com/spatiumnorth/spatiumddi/issues/1230)).
Two records are identical when they share view, owner name (compared
case-insensitively, as DNS does), type, value and `priority` / `weight` /
`port`. TTL is not part of it: it belongs to the RRset, not to one member.
Creating or editing a record into an identical one is a `409` naming the
record it duplicates; bulk create skips it and reports
`identical record already exists` in `skipped`, so re-submitting a batch is
idempotent; the Copilot's `create_dns_record` refuses it too. A record in the
trash does not count.

The reason is a wrong answer, not tidiness. Every record op carries the whole
RRset the server should end up with (#773), and a delete used to drop the
deleted record's *value* from it — taking an identical twin's copy with it,
so the server stopped answering for a record the zone still listed. A delete
now drops the deleted *row* (the op payload names it as `record_id`), so twins
that already exist — made before this check, or by an import or the IPAM sync,
which do not refuse — keep serving whichever copy is deleted. The wire never
carries the same RR twice.

### Scheduled record changes (#4830)

A record create, update or delete can be held until a set time, to activate a
record at a cutover, deactivate it afterwards, or change a value at 02:00.
There is no "disabled" record state: activating is a scheduled **create**,
deactivating a scheduled **delete** (the record goes to the Trash, so a
restore is one click), updating a scheduled **update** that names only the
fields to change.

- **API**: `POST/GET /dns/groups/{g}/zones/{z}/scheduled-changes`, `GET`/`PUT`
  `…/{id}`, `POST …/{id}/cancel`. `scheduled_at` needs a UTC offset (`Z` is
  fine) and is stored and returned in UTC; a time in the past, or more than 366
  days ahead, is a 422. The list filters on `state`, `action` and `record_id`. It is soonest-first, ties
  broken by id; `newest_first=true` reverses both. The panel reads every pending
  change (paged) and then the finished ones latest first.
  The record's content is validated when it is scheduled (type, value, driver
  rules), so a bad payload fails now and not at 02:00.
- **Execution**: a beat task (every 30 s, gated on `core.dns`) claims each due
  change with one conditional `UPDATE`, so with several control-plane nodes
  exactly one runs it, then replays it through the same handlers a live edit
  uses, **as the user who scheduled it**. The record-op queue (RFC 2136 or the
  driver's API) and the record's own audit row are therefore the ordinary ones;
  the scheduler adds an audit row on `schedule`, `update`, `scheduled_cancel`
  and `scheduled_execute`. The scheduling user's permission is checked again at
  run time (deactivated or demoted: the change fails, it does not run).
- **States**: `pending` (editable, cancellable), `running`, `executed`,
  `failed` (the row says why: a twin appeared, the provider refused, the
  permission is gone), `cancelled`. A worker that dies mid-change leaves it
  `running`; after 15 minutes it is settled as `failed` rather than replayed,
  because whether the write landed is unknown.
- **Conflicts**: an update or delete remembers the record's fields when it was
  scheduled; if the record was edited since, the change fails instead of
  overwriting that edit. Re-saving the change's content re-bases it.
- **Several changes for one record** (#5680): they run in their scheduled
  order, and an earlier scheduled change is not an edit. When one runs, the
  record's other pending changes that were scheduled against the same old
  values move onto the new ones (one `scheduled_rebase` audit row each), so
  "TTL down, new address, TTL back up" runs as planned. A change scheduled
  against some other state, or made stale by a person's edit (no scheduled
  change ran, so the values still differ), is not moved and fails at its time.
  A scheduled deactivation (a delete) moves the record to the Trash, which
  cancels the changes queued behind it. A change whose earlier one is still
  running waits for the next sweep.
- **Changes due at one instant** (#5921): the Apply at time takes whole minutes,
  so a cutover's two changes usually share it. They run removals first (deactivate
  before edit before activate), whichever was made first, so "activate the new A,
  deactivate the old CNAME" swaps cleanly. The order ranks across records; one
  record's changes at that instant stay in the order they were made. The panel
  lists them in the order they run.
- **Trash**: moving a zone, or a record, to the Trash cancels its pending changes
  (the reason is on the row), and a restore does **not** re-arm them; schedule
  again. A trashed zone's changes are hidden from the API and the Copilot with
  the zone.
- **Copilot**: `find_scheduled_dns_changes` (read, default-on). Scheduling and
  cancelling stay REST-only for now; there is no `propose_*` twin.
- **Not covered**: a scheduled change does not go through the approvals
  workflow (#62). The zone page lists scheduled changes in its Scheduled
  changes panel, and a record's menu has Schedule change.

### Record icons (#5022)

A record can carry an optional built-in icon (`mdi:<name>`), drawn first in the record list; set
it in the record create / edit dialog or send `icon` on the record create / update calls (null or
`""` clears it). It is a display aid only: an icon-only edit changes no DNS data, so it bumps no
zone serial and queues nothing for the agent or provider, and it is audited with the old and new
value. Records have no bulk edit, so there is no bulk path.

The record list returns `icon` (explicit), `effective_icon` and `icon_source` (`explicit`,
`linked_ip` or `none`). With no explicit icon a record shows the effective icon of the IPAM
address it is linked to, so a printer's A record shows the printer; there is no per-type default,
the type badge already says it. An address in a trashed subnet does not feed a live record. The
catalog and the editable default mappings are described under
[IPAM icons](IPAM.md#icons-5022).

---

## 6. Incremental DNS Updates (No Restarts)

> See also: [`docs/deployment/DNS_AGENT.md`](../deployment/DNS_AGENT.md) for
> how the SpatiumDDI-shipped agent applies record ops over loopback and
> reports zone-serial telemetry back to the control plane.

**BIND9:**
- Record add/modify/delete → an RFC 2136 update over loopback via `dnspython`
  (in a group without views; a group with views re-renders the zone instead)
- Zone creation/deletion → the agent writes the zone's `type master` stanza
  into its rendered `named.conf` (or drops it) and runs `rndc reconfig`; it
  does not use `rndc addzone` / `rndc delzone`
- Config changes (views, options) → the agent re-renders `named.conf` locally
  from the config bundle, then `rndc reconfig`
- **A full `named` restart is never required** for normal operations
- The serial is the control plane's, in YYYYMMDDNN form, from the moment the
  zone is created (#2835). A re-render writes it into the zone file; an RFC
  2136 update carries it as the SOA in the same message as the records, so
  named serves exactly that number rather than counting updates itself (it is
  only sent when it is later than the served serial, so the served serial
  never goes backwards). The agent reports the serial named actually serves,
  which is what the per-server zone sync state compares. For an
  inline-signed zone that is the signed serial on the wire, which BIND moves
  on each re-signing, so a signed zone can read out of sync until the next
  change carries a serial later than it

**PowerDNS:**
- Record add/modify/delete → `PATCH /api/v1/servers/localhost/zones/<zone>` rrset patch via the REST API
- Record changes are atomic and immediate — no restart, no reload
- Zone creation via the REST API (`POST .../zones`); a zone the bundle no longer carries is deleted the same way (see the zone-delete row in the driver reference). The control plane owns the SOA serial (#1965): every record op carries a `target_serial` and the agent writes it into the apex SOA, PowerDNS does not bump it

### Driver Method: `apply_record_change()`

```python
async def apply_record_change(
    self,
    zone: str,
    record: DNSRecordData,
    operation: Literal["create", "update", "delete"]
) -> None:
    # Must NOT restart the service
    # Must increment zone serial
    # Must be atomic (or roll back on failure)
```

---

## 7. Dynamic DNS (DDNS) — DHCP Lease → DNS Record

> **Implementation status:** Subnet-level opt-in DDNS has shipped. When a lease lands via the agentless pull path (Windows DHCP, FortiGate) *or* an agent lease event (Kea), SpatiumDDI resolves a hostname per the subnet's policy and publishes A/AAAA + PTR through `_sync_dns_record`, the same path static allocations use: for an agent-managed group it queues one `DNSRecordOp` per agent server (the BIND9 agent applies it with nsupdate, PowerDNS and Technitium agents through their own API), and agentless drivers (Windows DNS, cloud, `technitium_api`) are driven from the control plane. The Kea path runs through `apply_ddns_for_lease` in the `POST /api/v1/dhcp/agents/lease-events` handler.

### Architecture

DDNS is a thin layer on top of the IPAM → DNS sync pipeline. The DNS side is identical to what a static allocation produces; the only DDNS-specific logic is picking a hostname from the lease.

<p align="center">
  <img src="../assets/diagrams/dns-ddns-lease-flow.svg" alt="DDNS — DHCP lease to DNS record" width="900"/>
</p>

On lease expiry, `dhcp_lease_cleanup` sweeps the DHCPLease row past its grace period; before deleting the mirrored `auto_from_lease` IPAM row it calls `revoke_ddns_for_lease`, which fires `_sync_dns_record(..., action="delete")` to tear down the A/AAAA + PTR.

### Subnet-level configuration

DDNS is opt-in per subnet. A subnet can also inherit its DDNS settings from its enclosing block / space: `IPSpace` and `IPBlock` carry the same four DDNS fields, and when `ddns_inherit_settings` is true `resolve_effective_ddns` (in `backend/app/services/dns/ddns.py`) walks subnet → block → space to find the effective values.

The New Subnet and Edit Subnet DDNS tabs carry an "Inherit from parent" toggle like the DNS and DHCP tabs. While it is ticked the tab shows what the subnet resolves to and from where (read-only, from `GET /ipam/subnets/{id}/effective-ddns`, or `GET /ipam/blocks/{id}/effective-ddns` for a subnet that does not exist yet), and a Save sends only `ddns_inherit_settings`, so it keeps the inheritance. Unticking it shows the subnet's own settings.

| Field | Default | Purpose |
|---|---|---|
| `ddns_enabled` | `False` | Master toggle. When off, leases on the subnet don't publish DNS. |
| `ddns_hostname_policy` | `client_or_generated` | See below. Only read when `ddns_enabled`. |
| `ddns_domain_override` | `NULL` | Publish into a different zone than the subnet's primary forward zone (e.g. `dhcp.corp.example.com` while manual allocations stay in `corp.example.com`). |
| `ddns_ttl` | `NULL` | Override the zone's default TTL for auto-generated records. |

### Hostname policies

| Policy | Behaviour |
|---|---|
| `client_provided` | Publish only if the lease has a client hostname. Skip if empty. |
| `client_or_generated` | Use client hostname if present, else generate `dhcp-<tail>`. **Default**. |
| `always_generate` | Ignore client hostname, always synthesise. |
| `disabled` | Never publish, even if `ddns_enabled`. (Useful for temporarily parking DDNS without losing your config.) |

**Generated hostnames:**
- IPv4 — `dhcp-<a>-<b>-<c>-<d>`, the whole address. So `10.1.20.5` → `dhcp-10-1-20-5`. Two subnets that share a zone can both hold a `.20.5`, so a shorter form would give them one name.
- IPv6 — `dhcp-<32 hex digits>`, the whole address, 37 characters. Rare path; the format is ugly but unique.
- Records published before this (`dhcp-20-5`, `dhcp-<8 hex>`) are left alone and move to the new name when the lease next renews. Both forms stay reserved for the address they encode, so a client cannot name itself one. The old IPv4 form is shared by every address ending in the same two octets (`dhcp-20-5` is the old name of `10.1.20.5` and of `10.2.20.5`), so for those addresses it is free only while no record holds it: a lease still published as `dhcp-20-5` keeps it from the other until it renews.

**Static assignment override:** if the lease IP matches a `DHCPStaticAssignment` that has a hostname set, that hostname always wins — regardless of policy, including `always_generate`. Rationale: a static hostname is an explicit admin choice.

**Name conflicts (#3362):** DDNS publishes a name only when nothing else is at it in the zone it writes into, or the address already owns it (RFC 4703). Any record holds the name: an operator A / AAAA / CNAME of another value, an MX- or TXT-only name, an NS delegation, a record in any view, or a record generated for another address (a static host, another lease). Not holders: the address's own generated records (a renewal keeps its name) and an operator A / AAAA in no view with the address's own value, which is adopted as before (#1867). Another address's generated `dhcp-<tail>` name is reserved and never taken from a client. On a clash the lease is published under its own generated name; if that is held too, nothing is published and the IPAM row is left without a name. Each clash logs `ddns_name_conflict` and writes an audit row (`result=denied`, details in `new_value`), at most once per address every five minutes. Two leases that ask for the same new name at the same moment, through different requests, can both publish it; the first of them to renew then moves to its generated name. Windows DHCP's own dynamic updates straight to Windows DNS do not pass through SpatiumDDI and are not covered.

**A client that moves keeps its name (#6294).** A client that gets another address can be refused its own name for a moment, because the record of its old address still stands: the agent's report was cut between the new lease and the end of the old one, or another client took the old address in the same report. So whenever a lease report makes DDNS remove or rename a record, the client that held that name is looked up on the lease records of that address (the latest granted one with that name, so an earlier device of the same name is not mistaken for it), and each active lease of the same client (MAC, or DUID for DHCPv6, in the same DHCP server group) that asks for the name is run through DDNS again. The same checks apply as at a renewal: a name anything else holds stays held, and another device that asked for the same name is not given it by this step. A client with two live leases keeps its name on the first one for as long as that one lasts. Not covered, and left to the client's next renewal: a name freed by the expiry sweep, by deleting a lease or an IPAM address, or by an operator removing the record that held it.

**Sanitisation:** client-provided hostnames are folded to lower-case, and a static reservation's hostname keeps the case the operator typed (#5335; DNS names are compared case-insensitively, and every published record owner and PTR target is lower-case). Beyond the case, non-`[a-z0-9-]` characters collapse to `-`, leading/trailing hyphens strip, and the result truncates at RFC 1035's 63-character label limit.

### Idempotency

DDNS is safe to call repeatedly. If the resolved hostname matches what's already on the `IPAddress` row, the linked forward record carries it, the PTR exists in the address's reverse zone, and the DDNS-generated records carry the effective `ddns_ttl`, no ops are enqueued and no zone is locked. Otherwise the renewal repairs what drifted (#3776): a deleted PTR is republished and a changed `ddns_ttl` is applied as an update. A TTL hand-edited on a DDNS-generated record is therefore reset to the effective `ddns_ttl` at the next renewal; to pin one, change `ddns_ttl` on the subnet, block or space, or replace the record with a manual one. The agentless lease-pull loop hits this path every poll; post-steady-state it's effectively a no-op.

### Security

- RFC 2136 updates to BIND9 use TSIG signing (key stored Fernet-encrypted).
- A TSIG key that an ACL, view, server option or zone still cites as `key <name>` cannot be renamed or deleted (409, naming each referrer); remove the references first. The bundle also drops any `key <name>` it does not define, so a stale reference cannot stop the group converging; an access list that empties (or loses a `!key` negation) that way ships as `none`, never as an empty list that would read as unset (#2282).
- An ACL that a view, server option or zone (`allow_query` / `allow_transfer` / `also_notify`) still cites by name cannot be renamed or deleted (409). The bundle drops any ACL name it does not define; an access list emptied that way renders as `none`, never as inherit-the-server (#2283).
- WinRM calls to Windows DNS go over HTTPS with cert validation by default.
- The DDNS service itself never touches manual IPAM allocations (it gates on `auto_from_lease=True` before doing anything).

### Enabling DDNS (quick walkthrough)

1. **Pick a subnet** with a DNS forward + reverse zone already assigned.
2. Open the subnet editor → **Dynamic DNS (from DHCP)** section → toggle **Enabled**, pick a policy, optionally set a domain override or TTL. Save.
3. Make sure the subnet's DNS group has at least one healthy server (BIND9 via agent, or Windows DNS — Path A or B).
4. For an agentless DHCP source (Windows DHCP, FortiGate), ensure **Settings → DHCP Lease Sync** is enabled — that poll loop is how their leases arrive. A Kea agent needs nothing here: it reports leases itself (`POST /api/v1/dhcp/agents/lease-events`) and those fire DDNS too.
5. Issue a lease on a scope covering the subnet. For a Windows scope, wait for the next poll (default 5 min) or hit **Sync Leases** on the server detail page; a Kea lease is published as soon as the agent reports it.
6. The IPAM subnet page shows the IP with its hostname; the DNS zone shows the matching A + PTR.

### Not-yet (planned follow-ups)

- **Grace period** on revoke — today we delete A + PTR immediately when the lease-cleanup sweep removes the IPAM row. A short grace where we drop the TTL to 30 s first would help mid-transition clients.

---

## 8. DNS Blocking Lists

Inspired by Pi-hole, SpatiumDDI can configure DNS servers to **block domains** by responding with `NXDOMAIN` or a configurable sinkhole IP.

### Blocking List Model

```
DNSBlockList
  id, name, description
  source_type: enum(url, manual, file_upload)
  source_url: str (nullable)    -- e.g., https://someblocklistprovider.com/list.txt
  format: enum(hosts, domains, adblock)
  update_interval_hours: int    -- 0 = manual only
  last_updated_at: timestamp
  entry_count: int (computed)
  is_enabled: bool
  applied_to_groups: [DNSServerGroup]  -- which server groups enforce this list

DNSBlockListEntry
  id, list_id
  domain: str                   -- e.g., ads.example.com
  is_wildcard: bool             -- blocks *.example.com too
  source_line: str              -- original line from source for debugging

DNSBlockListException
  id, domain, reason
  created_by_user_id
  applied_to_groups: [DNSServerGroup]
```

### Supported List Formats
- **Hosts file** (`0.0.0.0 ads.example.com`)
- **Domain list** (one domain per line)
- **AdBlock format** (`||ads.example.com^`). What the parser does with the
  rest of the syntax ([#2123](https://github.com/spatiumnorth/spatiumddi/issues/2123)):
  - `@@||name^` becomes an **exception** on the list (source `feed`),
    re-synced by every refresh. An exception you add by hand is never
    removed by a refresh. A feed's `@@` rule applies to **the feed's own
    list only**: it carves a name out of that feed's own blocks (for
    example `@@||cdn.ads.example^` under `||ads.example^`), and it never
    unblocks a name that your manual list, or any other list on the same
    group or view, blocks exactly, through a wildcard, or anywhere under
    it. Such a feed exception is still stored and listed, but has no
    effect. An exception you add by hand applies to every list on the
    group or view, as before. Adding or editing one that the feed already
    lists makes it yours, and so makes it group-wide too: that is the
    operator's call, not the feed's.
  - `$important` is kept as a plain block, and still beats a plain `@@`
    for the same name in the feed (that is what it means), so that
    exception is not stored.
  - `$badfilter` disables the rule it names; neither becomes an entry.
  - Any other modifier (`$domain=`, `$third-party`, `$client=`,
    `$dnstype=`, `$denyallow=`, …) **skips the rule**. Most of them narrow
    a rule, and DNS cannot express that, so keeping the bare name would
    block more than the feed asked for.
  - Two non-`||` shapes that name a complete DNS name **are** enforced
    (#4037), and neither follows the list's "Block subdomains" setting:
    a dot-led `.name^` blocks the name's subdomains only (stored as
    `*.name`; the apex keeps resolving), and `|name^` blocks exactly that
    name (no subdomains). Both need the closing `^` (without it adblock
    reads a substring), and a name with an all-digit label or a file
    extension as its last label (`.n.2.1.js^`) is a filename fragment and
    stays skipped. `@@|name^` becomes an exception for the name, which
    every renderer applies to its subdomains too; `@@.name^` has no
    exception to map to and stays skipped.
  - Regex rules (`/…/`), paths (`||host/ads`), a `*` inside a name and
    other non-`||name^` rules are skipped.

  Skipped rules are counted by category (regex / modifier / badfilter /
  malformed), stored on the list as `feed_parse_skipped`, and shown on the
  list as "N rules skipped", with the list's entry count first and the
  reasons in plain words on hover and on the list's detail page: they are
  rules only a browser ad blocker can apply, not a fault. Every `||name^` rule means "this name and
  its subdomains", so an adblock feed on a list set to apex-only logs the
  same override warning a `*.`-prefixed feed does (#894).

### What a list may hold

An entry or an exception is a domain name
([#6418](https://github.com/spatiumnorth/spatiumddi/issues/6418)). All the
lists a group or view applies are written into one policy zone there, and
BIND refuses a zone as a whole for one line it cannot read.

- A name has at least two labels of letters, digits, `-` and `_`, each at
  most 63 characters and none starting or ending with `-`, 253 characters in
  total. It is stored lowercased, without a trailing dot; an internationalised
  name is stored in its `xn--` form.
- An entry may also be `*.name`: the subdomains only, not the name itself
  (`*.zip` covers everything under a top-level domain).
- An exception always covers the name and everything under it, so a `*.` in
  front of one is taken off: `*.good.example.com` is stored as
  `good.example.com`, which allows that name too.
- **Bulk add** reads the name out of a hosts-file line
  (`0.0.0.0 ads.example.com`) and drops a `#` or `!` comment behind a name.
  Any other line that is not a name is skipped and counted. The single add and
  edit answer 422 and say why. Like the single add, it blocks each name's
  subdomains too, unless the checkbox is cleared (`is_wildcard: false` in the
  API).
- A row stored by an earlier release that no server could load is still
  listed, but left out of what the servers get, and named with its list in the
  API or worker log (`dns_blocklist_rows_not_rendered`). An exception stored as
  `*.name` is sent as `name`. The upgrade re-renders the
  affected groups by itself; correct or remove the row at leisure.

On a server whose entry would not fit in a DNS name once the policy zone's
name is appended (over about 220 characters), the entry is left out the same
way.

### Block Response Modes

| Mode | DNS Response | Use Case |
|---|---|---|
| `nxdomain` | NXDOMAIN | Cleanest, fails fast |
| `sinkhole` | An A and an AAAA record: the list's `sinkhole_ip`, else `0.0.0.0` and `::` | Fails fast, or points clients at a block page |

`sinkhole` is rendered as RPZ local data. An IPv4 `sinkhole_ip` replaces
`0.0.0.0` and an IPv6 one replaces `::`; the other family keeps the
unspecified address, so both lookups fail at once. Before
[#2124](https://github.com/spatiumnorth/spatiumddi/issues/2124) the agent
rendered `sinkhole` as `rpz-drop`, which sends **no response**, so every
blocked lookup waited out the client's resolver timeout. On Technitium a
sinkhole without an address is `AnyAddress` (Technitium's name for
`0.0.0.0` / `::`); with one it is `CustomAddress` with that address and
the other family's unspecified address.

#### Per-list RPZ options (BIND9)

A list can also set `rpz_policy`, `rpz_ede`, `rpz_log`, `rpz_max_policy_ttl`
and `rpz_recursive_only` ([#3575](https://github.com/spatiumnorth/spatiumddi/issues/3575));
unset (null) renders exactly as before. `rpz_policy` (`nxdomain`, `nodata`,
`drop`) **replaces** `block_mode` for the list's `block` entries, a `sinkhole`
mode included; redirect entries (SafeSearch) keep their own answer. The other
four become options on the `zone` element of `response-policy`
(`ede`, `log`, `max-policy-ttl`, `recursive-only`). One policy zone merges every
list a group or view draws on, so each is resolved per zone: the first list, in
name order (a view's own lists first), that sets it wins, and a disabled list
contributes nothing. A list whose option loses reports it in
`rpz_option_conflicts` on the blocklist API and the list detail page. They
are refused when the list would apply to a group with a non-BIND9 server.
`ede` needs BIND 9.20.

There is **no `refused` mode**, deliberately. BIND's RPZ has no action that answers
REFUSED (its actions are NXDOMAIN, NODATA, PASSTHRU, DROP, TCP-only and
local data), so the API refuses `refused` with a 422. It used to be
accepted and was served as NXDOMAIN; upgrading rewrites stored `refused`
lists to `nxdomain`, which changes nothing they answer.

### BIND9 Implementation
- Uses a `Response Policy Zone (RPZ)` — an industry-standard BIND9 feature
- Block list entries are written as RPZ zone records
- Updating the RPZ zone is an incremental RFC 2136 update when only a few names changed, else `rndc reload <rpz-zone>` (no full restart). The zone is dynamic, so a manual `rndc reload` alone does not re-read it: use `rndc freeze <rpz-zone>`, `rndc reload <rpz-zone>`, `rndc thaw <rpz-zone>`. See [DNS drivers](../drivers/DNS_DRIVERS.md)
- Every list a scope draws on is folded into ONE RPZ zone per view (plus one group zone), so BIND's limit of 64 zones per `response-policy` statement can never be reached by assigning lists; there is deliberately no assignment-time cap (#3564)

### UI Features
- Dashboard showing blocked query stats (pulled from DNS server logs)
- Per-list enable/disable toggle
- Allow-list exceptions (whitelist specific domains)
- Manual domain addition to block list
- "Test a domain" — `GET /api/v1/dns/blocklists/match?domain=&group_id=&view_id=` (#4250) reports which lists hold an entry or exception covering a name and whether it is blocked for that group / view. A wildcard entry covers its subdomains, an exact entry only itself, a `*.name` entry the subdomains and not the name, and the most specific of entry and exception wins: an exception for `a.example.com` carves it (and what is under it) out of a wildcard entry for `example.com`, which keeps blocking the rest. A manual exception applies to every list assigned to the same group / view, not only the list it was added to. The DNS Queries details modal uses it for **Block domain…**, **Allow domain…** and the "Blocked by" line

### Scoping — where a list applies (issue #876)

A blocking list is applied through one of **two** independent
relationships, and the difference is the whole point of the feature:

| Scope | Relationship | Who it filters |
|---|---|---|
| Server group | `applied_group_ids` | every client the group answers |
| View | `applied_view_ids` | only clients matching that view's `match-clients` |

View scoping is what "the adult lists on the guest VLAN, threat lists
everywhere" means in practice. It shipped with the split-horizon work in
#24 and has been rendered end-to-end by the BIND9 agent since — but until
#876 the UI wrote only the group half, so per-subnet filtering was
unreachable from the product despite being fully implemented underneath.

Both relationships are written through
`PUT /api/v1/dns/blocklists/{id}/assignments`. `server_group_ids` /
`view_ids` replace the stored set; `add_server_group_ids` /
`remove_server_group_ids` / `add_view_ids` / `remove_view_ids` change only
the ids named, against the stored set under a row lock, so a client that
speaks for one group cannot drop an assignment another client made since it
last read the list (#3737) — the console's Apply, Detach and Save scope all
send deltas. Adding an id already present or removing one that is not is a
no-op. A request carrying both the full set and deltas for one relationship,
or the same id in its add and remove, is refused with 422. An empty body
changes nothing and writes no audit row.

The Edit Blocking List dialog saves the list's own fields and its scope in
one request, `PUT /api/v1/dns/blocklists/{id}/edit` with a body of
`{"blocklist": {…}, "assignments": {…}}` (the two halves take what
`PUT /api/v1/dns/blocklists/{id}` and `…/assignments` take). It applies both
or neither: a refused scope, such as a view another client deleted, stores
none of the list's changes and writes no audit row (#5430).

A **view** is a set of clients, identified by source address. `match_clients`
is a BIND address-match-list: addresses, CIDR prefixes, a named ACL from
the ACLs tab, or one of `any` / `none` / `localhost` / `localnets`, each
optionally negated with a leading `!`. Views are evaluated in `order`
(low first) and a client is served by the **first** view it matches, so
the catch-all belongs last.

#### Worked example — filter one VLAN

The guest VLAN is `10.20.0.0/16`; everyone else should be unfiltered.

1. **DNS → group → Views → New View.** Name `guest`, order `0`,
   match clients `10.20.0.0/16`. *Add subnets…* fills that in from IPAM
   rather than retyping the prefix.
2. **New View** again: name `default`, order `10`, match clients `any`.
   This is load-bearing — once any view exists BIND serves every client
   from a view, so without a catch-all everyone outside the guest VLAN
   matches nothing and gets no answer.
3. **Blocklists tab** → the funnel icon on the adult/gambling list →
   tick `guest`, leave *Whole group* unticked → **Save scope**.
4. Threat lists stay on *Whole group*: they apply inside every view. Each
   view's own RPZ zone already carries the group's lists, so the group zone
   is not loaded a second time beside it (#1706); it is rendered only into a
   view that has no zone of its own. The geo views of a steering pool and
   their catch-all never have one (§17.2).

The rendered config puts the RPZ inside the matching view only:

```
view "guest" {
    match-clients { 10.20.0.0/16; };
    response-policy { zone "spatium-blocklist-guest.rpz"; } break-dnssec yes qname-wait-recurse no;
    ...
};
```

#### Constraints worth knowing

- **BIND9 only.** `render_rpz_zone` is a no-op on the Windows, PowerDNS
  and cloud drivers, and Technitium blocks natively with no per-view
  concept. The Views tab and the scope modal both say so when the group
  runs a non-BIND9 server; scoping is stored but never applied there.
- **Views are all-or-nothing for a group.** BIND forbids a top-level
  `zone {}` alongside views, so once one view exists every zone is served
  from inside a view. Zones with no view of their own render into all of
  them.
- **Named ACLs work in `match_clients`** as of
  [#899](https://github.com/spatiumnorth/spatiumddi/issues/899). Before that
  a `DNSAcl` row was stored, listed and editable and applied to nothing —
  the bundle carried `{id, name}` with no entries and the agent emitted no
  `acl {}` stanza — so a view citing one left an undefined symbol and the
  group stopped converging. See §8.2.
- **`match_clients` and the view name are validated server-side**
  (`app/services/dns/named_conf_validation.py`). Both are interpolated verbatim
  into `named.conf`, and the name additionally becomes a directory on the
  agent, so a malformed prefix, an undefined ACL or TSIG key name, or a
  name containing a path separator is rejected with a 422 naming the
  offending element. It has to be: the agent runs `named-checkconf` before
  swapping config in, so an accepted-but-invalid value would not corrupt
  one view — it would stop the whole group's config converging, silently.
  A view name is capped at **45 characters**, not 63: the per-view RPZ zone
  is named `spatium-blocklist-<view>.rpz.`, and that 18-character prefix
  has to fit inside the 63-octet DNS label limit with it.
- **A view can have its own default forwarders**
  ([#3523](https://github.com/spatiumnorth/spatiumddi/issues/3523)): BIND9 takes
  `forwarders { … }; forward first|only;` inside a `view {}` block, overriding
  the group's `options {}` for the clients the view matches (a guest VLAN to a
  filtering resolver, staff to the internal resolver). Empty inherits the
  group's, so a group that sets none renders byte-identically to before. The
  transport is the view's own, like a forward zone's (#2121): it does not
  inherit the group's `forward_transport`, and DoT needs `forward_tls_hostname`.
  The policy falls back to the group's and is written out explicitly in the
  block, so a group at `forward only` cannot leave a `first` view `only`.
  Validation is the group's: `ip[@port]` entries, one certificate name per
  forwarder set (#877), no encrypted-only upstream (Mullvad) over plain DNS.
  **BIND9 only**: a group that also holds a PowerDNS, Technitium or Windows
  server refuses (422) a view with forwarders, since those drivers have no
  per-view forwarding. This is per-view *default* forwarding; per-domain
  forwarding per view is a `forward` zone pinned to the view.
- **A view can refuse answers that map a name to a private address**
  ([#4728](https://github.com/spatiumnorth/spatiumddi/issues/4728), DNS
  rebinding protection): with `deny_answer_private` on, the agent renders
  `deny-answer-addresses { … } except-from { "…"; };` inside the `view {}`
  block, and the view answers SERVFAIL when a remote server returns an address in
  the list. It applies to answers fetched from other servers, never to zones the
  view serves itself or to response-policy (RPZ) rewrites (checked against BIND
  9.20). **Forward zones and the view's forwarders are remote answers**: an
  internal server you forward a domain to that returns private addresses is
  refused unless that domain is in `deny_answer_except_from`, so list every such
  domain before turning this on. It is a per-view setting; a group with no views
  has no rebinding protection. `deny_answer_ranges` empty (the default) means the built-in
  preset: RFC 1918, RFC 6598 (CGNAT), loopback, link-local, `0.0.0.0/8`, IPv6
  `::1`, ULA and `fe80::/10`; the NAT64 prefix is left out so DNS64 answers
  survive. `deny_answer_except_from` lists domain names (plain names, no
  wildcards) whose subtree may resolve to a private address, e.g. a partner
  reached over a VPN. Both lists are validated to a closed grammar (CIDRs; domain
  names) and the agent re-checks every element before it renders. Off by default,
  so existing views render byte-identically. **BIND9 only**: a group that also
  holds another driver refuses it (422). Not yet built: a log-only mode and a hit
  log (BIND has no native dry-run), `deny-answer-aliases`, and a group-level
  default.
- **Deleting a view** leaves its zones in place (they fall back to being
  served from the remaining views) but any list scoped *only* to it stops
  applying anywhere.
- **SpatiumDDI's own zone transfers pick their view by key, not by
  address** ([#920](https://github.com/spatiumnorth/spatiumddi/issues/920)).
  BIND chooses the view before it consults `allow-transfer`, and nothing
  in a view's `match_clients` names the control plane — so the drift
  report and *Sync with Servers* sign each transfer with a key that
  belongs to the view holding that zone's copy. The BIND9 agent admits
  that key first in its view's `match-clients` (and `match-destinations`,
  when set) and refuses it in every other view, so a broad `any` view
  cannot capture a transfer meant for a narrower one. Requests that carry
  none of these keys — every client, every DDNS update, any transfer an
  operator runs — are matched by your lists exactly as written. The keys
  are derived from the group's own TSIG key; they are never shown and need
  no setup. Before this, a view that did not happen to admit the api's
  address made both features fail with "The peer didn't know the key we
  used".

### 8.0 Memory sizing for large blocklists (issue #1725)

named holds every RPZ zone in memory, and the agent builds the zone files
beside it. Measured on a 6 GiB appliance with the Hagezi Gambling list
(582,305 entries) in a group with one view, which renders the list into two
RPZ zones:

| | Measured |
|---|---|
| named, resident | 1.6 - 2.2 GB (about 1.4 kB per entry per zone; about 1.0 kB on 9.20.30, see below) |
| agent while it renders | about 1.0 - 1.2 GB, plus short-lived children |
| the pod's peak | 2.8 GB on the first apply, 3.6 GB on the next |

**The agent taking a bundle (#2029).** The agent used to hold several copies
of the bundle while it took a new one: the HTTP body as bytes, its decoded
text, the parsed bundle, and the previous bundle (kept for the DNSSEC
re-read) all at once. ddi-pg saw it reach 1.70 - 1.74 GB taking a 147 MB
bundle (five lists on two views, about 708k entries per view), enough on its
own to get the container OOM-killed before named started. The body is now
streamed to `config/fetch.json.part` and parsed from there, short repeated
values (`"block"`, `"nxdomain"`) are shared rather than copied per entry, and
only the zone list of the previous bundle is kept. Measured on a synthetic
bundle of that shape (180 MB): the agent's peak RSS went from 1,474 MB to
598 MB, on the fetch path and the cache path alike — about 3.3x the bundle
size, which is the bundle's text plus its parsed form while `json` runs.
The spool file needs free disk in the state directory for one bundle.

Before #1725 the pod had no memory limit, so that peak was the node's: the
kubelet evicted the worker, Postgres and the api, then the kernel killed
named. The pod now carries a memory request and a limit (on the appliance
sized from node RAM since #2223: a quarter of the smallest DNS node, 2Gi to
8Gi, request an eighth of it; 2Gi / 256Mi on the other paths), so an
overload kills named inside its own cgroup and leaves the control plane
alone. That is a DNS outage on that node, not a platform outage, but it is
still an outage: **size the limit for the lists you subscribe to.**

Rule of thumb for the limit: 400 MB for named and the agent at idle, plus
about 3 kB per blocklist entry per RPZ zone while an apply is in flight
(named and the agent's render each hold a copy). A group with views loads a
list once per view that carries it, geo views included (§17.2) (#1706 stopped a view loading the group
list beside its own); BIND cannot share an RPZ zone between views, so that
factor stays (see §2, "What a view costs in memory"). So 582k entries x 2 zones is about 3.9 GB and
needs a node with 8 GiB or more; one list on a group with no views is about
half that.

### Blocklist memory: measured on BIND 9.20.30 (#4183)

These figures come from a before/after run on a dev host: BIND 9.20.30 on
Alpine 3.24, one group, the AdGuard DNS filter, HaGeZi TIF mini and
StevenBlack unified lists plus 300 manual entries (454,421 entries, 416,344
distinct owners). "Before" is `release/1.0.1` as of the run; "after" adds the
fixes listed below. Resident figures are `named` VmRSS read from the
container's cgroup, in MiB. **Measured** means read off that run;
**estimated** means derived or extrapolated.

| Measured | Before | After |
|---|---|---|
| Steady, 1 view, whole RPZ loaded (cold restart) | 622 | 578 |
| Steady, same record count (639,994 records) in both | 619 - 626 | 536 - 541 |
| Full reload, peak / settled | 1,008 / 681 | 940 / 584 |
| Small list edit (+2 / -3 domains), peak | 1,010 | 596 |
| Second view applying the same lists, steady | 1,002 | 887 |
| Second view removed again | 619 | 477 |

- **Per-view cost** (measured): the second view added about 385 MiB before
  and about 414 MiB after, for 416k owners, so roughly 1.0 kB per owner name
  per view. That is the figure to plan with; the 1.4 kB this page gave before was
  measured on an older build and a smaller list.
- **Reload peak** (measured): a full reload of the RPZ peaks about 400 MiB
  above steady state, because named holds the old and the new zone at once.
  Size the limit for the peak, not the steady figure.
- **What changed it** (measured, in this run): jemalloc in the BIND9 image
  (#4192) lowers steady RSS by about 80 MiB at the same record count;
  syntax-aware wildcards (#4190) stop wildcarding hosts-format entries,
  which halved the records for a hosts-only list (135,293 to 67,652);
  incremental RPZ updates (#4191) remove the reload for a small edit, so the
  peak is steady state plus about 10 MiB instead of plus about 330 MiB, as
  long as the change stays under the incremental budget (a larger change
  falls back to a reload); the group `max-cache-size` setting (#4185) is
  applied and honoured by named, but this run's query load never filled even
  a 64 MiB cache, so its effect on RSS is **not measured**.
- **After a reload** (measured): on the build with #4191, `rndc reload`
  no longer re-reads the RPZ, because the zone is dynamic; use
  `rndc freeze`, then `rndc thaw`.
- **Not measured**: a cache-bound RSS difference, the server-list memory
  column in the UI, arm64, and anything above about 640k records. Figures
  for other list sizes are **estimated** by scaling the per-owner cost.

The control plane's estimate and the measurement agree within about 30 %.
The memory warning (§2) uses 1.1 kB per owner per view, taken from this run
(measured 0.93 - 1.04 kB) with a margin for the reload peak the estimate
leaves out. It does not account for
the reload peak, which is why the warning threshold is 80 % of the limit.

**DNSRPS is not supported (#4183).** `dnsrps-enable` hands RPZ lookups to
`librpz`, a proprietary provider (Farsight / DomainTools) that cannot be
redistributed. ISC deprecated DNSRPS in BIND 9.20 and removed it in 9.21
([announcement](https://lists.isc.org/pipermail/bind-users/2024-August/108841.html),
[9.21.3 notes](https://mirrorservice.org/sites/ftp.isc.org/isc/bind/9.21.3/doc/arm/html/notes.html)),
and our image is built without it. The supported route is native RPZ with
incremental updates (#4191).

**That peak is paid only when a list changed (#2157).** The control plane
ships a content hash with each RPZ zone, and the agent records it beside the
zone file it wrote (`<zone>.db.sha256`). An apply whose hash matches, such
as removing a forward zone or editing a group option, hard-links the file it
already serves into the new tree instead of rendering it: no serialisation,
no bytes written, no `named-checkzone` run, and no reload of that zone in
named. Only a zone whose entries, exceptions or block mode changed is
rendered and reloaded, so "about 3 kB per entry while an apply is in flight"
counts the lists that changed in that apply, not every list on every apply.
The backup tree the last-known-good revert uses (`rendered.prev`) shares
those files' inodes, so an unchanged list costs no extra disk there either.
The first apply after upgrading renders and reloads every RPZ zone once:
there is no recorded hash to match yet, and the zone's SOA serial now
derives from its content. After that, only changed lists are touched.

**Worked example: one popular catalog feed.** The catalog's AdGuard DNS
filter was about 186k entries when this was written; the count moves with
every upstream update. On a group with no views that is one RPZ zone, so by
the rule of thumb above it needs about 400 MB + 186,000 x 3 kB, roughly
1 GB, while an apply is in flight; with one view it is two zones and roughly
1.5 GB. These are estimates from the rule, not a measurement of that list.
Either way they are well over the `512Mi` in the chart's
`dnsAgents.servers[].resources` example, so copying that example and
subscribing to a single well-known list is likely to get the agent
OOM-killed mid-apply. Treat `512Mi` as a figure for a group with no
blocklists, and size the limit from the rule above before you subscribe.
Entry counts are on each list after its first sync.

Where to change it:

- Appliance: sized for you from node RAM (#2223); to pin it, set
  `dnsBind9.resources.limits.memory` on the role chart, as a HelmChartConfig
  (see `docs/deployment/APPLIANCE.md`, "Memory sizing for named"). The limit
  is one value for the whole cluster, from its smallest DNS node; the role
  chart renders the same on every node.
- Umbrella chart: `dnsAgents.servers[].resources`.
- Docker Compose: `DNS_BIND9_MEM_LIMIT` in `.env` (default `2g`).
- Raw manifests: edit `k8s/dns/bind9-statefulset.yaml`.

### Blocklist memory on PowerDNS and Technitium (#4277)

The BIND9 figures above (§8.0, and "What a view costs in memory" in §2) do
not carry over to the other drivers, and only one of them applies a
blocklist at all.

- **PowerDNS: nothing to measure.** The agent runs `pdns_server`
  (Authoritative) only. RPZ is a Recursor feature, so the agent does not
  apply the bundle's blocklists: it logs `powerdns_blocklists_unsupported`
  and the group answers normally (`agent/dns/spatium_dns_agent/drivers/powerdns.py`,
  `capabilities()["rpz"]` is `false`). A PowerDNS group that subscribes to
  lists therefore costs no blocklist memory and blocks nothing. Use a
  BIND9 group, or block upstream of the PowerDNS tier.
- **Technitium (agent-managed driver): measured.** The agent flattens every
  list into one server-wide blocked set and loads it through
  `settings/set` then `blocked/flush` + `blocked/import` in chunks of 5,000
  names (§8, DNS_DRIVERS §4B.3d). The `technitium_api` (agentless) driver
  applies no blocklists. Technitium has no views, so there is no per-view
  multiplier: a second view does not exist, and per-view lists collapse into
  the one set.

**Method.** The same three lists as the BIND9 run (#4183), fetched on
2026-11-18 and parsed with the control plane's own feed parser, deduplicated
first-writer-wins across lists, plus 300 manual entries: AdGuard DNS filter
(190,361 owners), HaGeZi TIF mini (163,948 new after dedup), StevenBlack
unified hosts (59,947 new) and the 300 manual entries, 414,556 distinct
owners in all (the BIND9 run had 416,344; the lists move). Technitium
`15.6.2` (the version `agent/dns/images/technitium` pins, the upstream image,
Ubuntu 24.04 and .NET 10) ran in a fresh container with no memory limit, and
the agent's own `_blocking_payload` and `_apply_blocking` applied the lists
cumulatively, one list per step. Each step waited 20 s, applied, then waited
60 s. Resident figures are the daemon's `VmRSS` in MiB (the cgroup's
`memory.current` and `anon` run about 50 MiB and 80 MiB lower), sampled every
100 ms for the peak. Each point was run 3 times on fresh containers and the
**median** is shown (settled figures agreed within about 8 %; peaks vary more, as noted).
Host: Intel i5-8500T, 6 cores, 15.5 GiB, Debian 13 (kernel 6.12), Docker
29.9, shared with other jobs. Measured, not estimated.

| Technitium 15.6.2, cumulative | Entries | Settled RSS | Peak during apply | Load time |
|---|---|---|---|---|
| Idle, no list | 0 | 86 | n/a | n/a |
| + AdGuard DNS filter | 190,361 | 454 | 450 | 7.7 s |
| + HaGeZi TIF mini | 354,309 | 699 | 703 | 21 s |
| + StevenBlack unified | 414,256 | 866 | 1,021 | 28 s |
| + 300 manual entries (re-apply) | 414,556 | 862 | 943 (range 859 - 1,283) | 29 s |
| Cold restart, set on disk | 414,556 | 854 | n/a | n/a |

- **Per-entry cost** is about **1.9 kB per blocked name** at every size
  ((866 - 86) MiB / 414k), against about 1.1 kB per owner per view on BIND9.
  Technitium costs more per entry but has no per-view factor, so on a group
  with one view BIND9 is the smaller of the two, and on a group with two
  views they are about level.
- **An edit costs a full reload.** The driver flushes and re-imports the
  whole set whenever it differs from the live one, so adding 300 names to a
  414k set peaked like a fresh load (up to 1,283 MiB in one run; the
  other two stayed under 960, because .NET returns memory when it likes).
  There is no incremental path like BIND9's (#4191). Plan for the peak, which
  can sit 300 - 400 MiB above settled, and leave the container limit above
  it: the Technitium images set no limit of their own.
- **The agent adds to it.** The process that applies the bundle peaked at
  218 MiB (190k entries) to 360 MiB (414k) in these runs, in the same
  container as the daemon in a real deployment.
- **Sizing note.** For Technitium, budget about 100 MiB for the daemon at
  idle, plus about 2 kB per blocked name, plus the agent's apply peak
  (about 0.9 kB per name), plus 400 MiB headroom for the flush-and-import
  peak. 414k names then comes to roughly 1.6 GiB.
- **Not measured:** arm64, query load or cache fill, and Technitium's own
  list subscription (URL lists it downloads itself), which SpatiumDDI does
  not use. The control plane's memory warning is BIND9-only
  (`memory_estimate.py` returns nothing for a group without a BIND9 server),
  so no per-flavour constant was added to it.

**When the limit is hit.** named is killed inside the pod and the
orchestrator restarts the container into the same config, so a list that
does not fit is a crash loop on that server. From the restart on, the server
reports the daemon as not serving with the reason (`oom_killed: …`): the red
chip on the server row and, after its 5-minute grace, the default-on **Agent
daemon not serving** alert. The state clears once the daemon has stayed up
for 10 minutes, longer than Kubernetes' 5-minute crash-loop back-off. Who
records the kill depends on how the container is killed (#2018):

- **Appliance (and any Kubernetes install).** The kubelet sets
  `memory.oom.group` on every container (cgroup v2, Kubernetes 1.28+), so
  the kernel kills the whole container at once: named, the DNS agent beside
  it, and anything else in it. The agent cannot record a kill it died in,
  and its restarted self is a new cgroup that cannot see it. The kubelet
  can: it records `OOMKilled` as the container's last state. The appliance
  supervisor reports that on its heartbeat (its service watchdog, every 5
  minutes, for this node's pod only), and the control plane turns it into
  the `oom_killed:` state on the server row that container serves (the
  engine's live row: one a past registration left behind is not touched),
  whatever the restarted agent says, timed from the kill rather than from
  the report. A container stuck in CrashLoopBackOff, with no agent heartbeat
  at all, reads not serving the same way. The report counts only while the
  supervisor is still heartbeating (15 minutes): one that stopped leaves
  its last word in place, and that must not hold a recovered server down.
  The times compared are the kubelet's and the control plane's, so a node
  clock far off moves the 10-minute recovery by the same amount. The DHCP
  (Kea) container is group-killed the same way and is covered the same
  way (`docs/features/DHCP.md` 4d, #2023). A plain Helm install (umbrella
  chart) has no supervisor, so there the pod's last state
  (`kubectl get pod … -o jsonpath='{.status.containerStatuses[0].lastState}'`)
  is the only record; setting the kubelet's `singleProcessOOMKill: true`
  (Kubernetes 1.32+) restores the single-process kill and with it the
  agent's own record, for every container on that node.
- **Docker Compose.** Docker does not group-kill: the kernel kills the
  largest process, named, and the agent survives. It reads the container's
  OOM-kill counter, records the kill in its state directory, exits so the
  container restarts, and reports it from then on. If a structural apply
  was in flight when named died, the apply's own failure
  (`agent_config_rejected`) names the OOM kill instead.

**Undoing the change ends the loop (#2019).** A restarted agent whose named
died while (or within 5 minutes of) applying a bundle does not re-apply that
cached bundle at startup: it asks the control plane first, so removing the
blocklists or the extra view in the UI reaches the server on its next start.
After two deaths the agent itself watched (named exiting while the agent
lived) the bundle is quarantined and only retried on a backoff; on the
appliance today the OOM kill takes the agent with named (#2018), so there the
agent stops at syncing first and the kubelet backs off the crash loop. See `docs/deployment/DNS_AGENT.md` (last-known-good revert) for what
serves meanwhile.

**Many zones and many records (#2223).** The same container holds a large
zone set the same way: named keeps every record in memory and the agent
parses the whole bundle on each poll. Measured on a synthetic bundle of
20,005 zones and 1,000,000 A / PTR records (a 126 MB bundle; the agent on
Python 3.14, named 9.20.29):

| | Measured |
|---|---|
| named, resident with every zone loaded | 868 MB (the scale lab saw 952 MB anon on its nodes) |
| named, start to "all zones loaded" | about 5 s |
| `named-checkzone`, per zone | about 70 ms, so ~23 min for every zone of a cold start, run one zone at a time |
| agent, peak while it takes a bundle | 461 - 480 MB (was 682 - 713 MB, and 884 MB during a startup hold) |
| agent, between polls | 95 - 116 MB (was 431 - 473 MB) |

ddi-pg's scale lab hit this with 1M records in 20,000 zones on a 2Gi limit:
5 of 7 `dns-bind9` containers were OOM-killed with the agent at 1.1 GB anon,
and none came back. Four things in the agent made it that large, and are
fixed: it parsed the cached bundle's whole text beside the objects it built
(about 125 MB at this size); the zone list it keeps for the DNSSEC re-read
and its per-zone serial map held on to the memory of every bundle it had
parsed, because CPython returns memory to the system only in whole arenas
(~370 MB that stayed resident between polls); a startup hold (#2019) kept
the cached bundle parsed while the first fetch parsed the next one; and the
ingest thread re-parsed the whole cache, records included, every 180 s
after a change, which at a steady stream of record edits is every sweep, so
it could overlap the sync loop's own parse (about 530 MB of its own).

Rule of thumb for zone data, from those numbers: about 1 kB of named memory
per record, plus about 0.5 kB per record for the agent while it takes a
bundle, plus the resolver cache below if the group recurses. A million
records is therefore about 1.35 GB before the cache, which fits a 2Gi
limit only while the resolver cache stays well under its `512m` share; a
group that serves that many records and also recurses for clients wants
3Gi. On the appliance the limit is sized from node RAM (#2223: a quarter of
the smallest DNS node, 2Gi to 8Gi), so a node of 12 GB or more gets 3Gi
without any override, and 2M records want about 4Gi, a 16 GB node. These are measurements of one bundle shape (short names, A and PTR
records), so treat them as a starting point rather than a guarantee.

**A cold start takes a while, and the probes allow for it.** A restarted
container renders and `named-checkzone`s every zone before named starts. At
20,000 zones that is tens of minutes (see the table), and the liveness probe
used to start checking :53 30 s after the container did, so it killed the
container before named listened, on every attempt. The DNS containers now
carry a startup probe on the same :53 check with a 60-minute budget (10 s x
360); liveness and readiness start once it has passed. A daemon that never
listens is still restarted, after the budget. Raise it for a larger group:
`dns.startupProbe.failureThreshold` on the appliance role chart,
`dnsAgents.startupProbe` (or `servers[].startupProbe`) on the umbrella chart.
The probe script (`spatium-dns-ready`) prints one line saying why it failed (marker missing, the status a query got, or no reply), so the `Startup probe failed:` event on a starting pod carries a reason (#5944); the startup probe also waits 5 s (`initialDelaySeconds`) before its first try.

**Resolver cache.** BIND's `max-cache-size` sizes one cache, every view with
recursion has its own, and the default is 90 % of physical memory for each:
named reads the host's RAM, not the container's limit. The agent therefore
writes an explicit `max-cache-size` into `options {}`: a quarter of the
container's memory limit, split across the views that recurse (at least
32m each). So a 2Gi limit gives `512m` with no views and `256m` with two
recursive views. With no limit it writes nothing and BIND keeps its default.
Set **Resolver cache size per view** on the server group (`max_cache_size` on
the group's API, a BIND size such as `64m`, `512m` or `1g`; #4185) to choose it
per group: it goes in the bundle, so every BIND9 agent of the group re-renders,
and it applies to each recursive view's own cache. The precedence is the group
setting, then the `NAMED_MAX_CACHE_SIZE` env on the agent, then the derived
quarter of the limit. Total cache memory is the per-view figure times the
number of recursive views. As a guide, a home or small office at about 10
queries/s needs only 64-128m per view, against the roughly 320m the quarter
rule gives on a 1.25 GiB limit; a view added for kids or guests costs another
cache of that size. `NAMED_MAX_CACHE_SIZE` (applied per view, as BIND does)
stays as the agent-wide override for groups that set nothing. `unlimited` and `0` are not accepted:
BIND 9.21.21+ stops honouring them and falls back to 90 % of physical memory,
so the agent ignores them (logging `bind9_max_cache_size_ignored`) and keeps
the derived ceiling. Use an explicit size.

With **serve-stale** on, named also keeps records past their TTL, for
`max-stale-ttl` (BIND's default is 1 day when the field is empty), inside the
same ceiling. It does not raise the ceiling, but a busy resolver holds more and
so sits closer to it. The compose stack, the umbrella chart and the appliance
all set a memory limit by default, so the ceiling above applies there.

### 8.1 Content filtering / family filter (issue #878)

Two independent ways to filter adult content, and they compose:

| | RPZ blocklists (this feature) | Filtered upstream resolver |
|---|---|---|
| Where the policy lives | Your server, per view / group | The upstream provider |
| Maintenance | Feeds refresh on a cadence | None |
| Per-network scoping | Yes — assign a list to one view | No — applies to everything the group forwards |
| Works for authoritative zones | Yes | N/A |
| Requires | A BIND9 group | Any group that forwards |

Pick the resolver route when a whole site should be filtered identically
and you would rather not maintain lists — Cloudflare `1.1.1.3` and
OpenDNS FamilyShield are in the forwarder presets (§20.3.1). Pick RPZ
when different networks need different policy, which is the usual case:
the guest and kids' VLANs filtered, the server VLAN not.

**Catalog → Profiles → Family filter** applies both halves of the RPZ
route in one action:

- **Adult + gambling feeds** — Hagezi NSFW and Gambling (`recommended:
  false`, so they are opt-in rather than something a general install
  picks up by accident).
- **Bypass feeds** — public DoH endpoints, VPN and proxy services, and
  search front-ends with no SafeSearch mode. Without these the filter
  is one browser setting away from irrelevant: a client that speaks DoH
  to `1.1.1.1` never asks your resolver anything.
- **SafeSearch enforcement** — the template below.

Applying a profile creates the lists and assigns them to **nothing**.
That is deliberate: a profile that scoped itself would filter the server
VLAN too. Assign them under the list's **Assignments** tab.

#### SafeSearch enforcement

Each major search engine publishes a filtered endpoint and documents a
DNS rewrite that pins clients to it. These are RPZ **rewrites**, not
blocks — the engine still answers, from its safe endpoint — so they ride
`entry_type="redirect"` with the target as a CNAME.

| Group | Rewrites | To |
|---|---|---|
| Google Search | 194 country domains | `forcesafesearch.google.com` |
| YouTube — Strict | 5 hostnames | `restrict.youtube.com` |
| YouTube — Moderate | the same 5 | `restrictmoderate.youtube.com` |
| Bing | `www.` + `edgeservices.` | `strict.bing.com` |
| DuckDuckGo | 3 hostnames | `safe.duckduckgo.com` |
| Brave / Ecosia / Pixabay / Qwant | 1 each | provider's safe host |
| Yandex (off by default) | 56 hostnames | `familysearch.yandex.ru` |

Four things about this data are load-bearing:

- **Every Google country domain is covered.** A rule on `www.google.com`
  alone is bypassed by typing `google.de`.
- **`edgeservices.bing.com` is included.** It is the Edge sidebar /
  Copilot entry point; without it that surface answers unfiltered, which
  looks like the filter is broken rather than incomplete.
- **Exactly five YouTube hostnames, never more.** Google's own
  documentation warns that rewriting `youtube.com`, `youtu.be`,
  `s.ytimg.com` or `googleapis.com` breaks playback.
- **The entries are never wildcards.** A wildcard would also match the
  rewrite target's own subdomain — `*.youtube.com` catches
  `restrict.youtube.com` — and BIND resolves the resulting CNAME loop
  into SERVFAIL. The API emits `is_wildcard=false` with no knob to
  change it.

The Strict and Moderate YouTube groups cover the same five hostnames
with different targets, so selecting both is refused (422) rather than
letting one silently win.

#### Honest limits

- **BIND9 only.** RPZ rewrites need a response-policy zone. PowerDNS
  logs that blocklists are unsupported; Technitium's native blocking has
  no per-domain rewrite, so it skips redirect entries and logs them
  (before #878 it silently converted them into *allow* rules, inverting
  the intent); Windows and the cloud DNS drivers do not render RPZ.
- **DNS filtering is bypassable** — a browser with DoH enabled, a
  hard-coded resolver, or a VPN never consults your server. The bypass
  feeds in the profile are the mitigation, not a fix. Blocking outbound
  :53 and :853 to anything but your resolvers at the firewall is what
  actually closes it.
- **Blocklists do not change DNSSEC validation.** A filtered group keeps
  the `dnssec-validation` it is configured with. Every `response-policy`
  is rendered with `break-dnssec yes`, so a blocked name is rewritten for
  clients that set the DO bit as well as for those that do not, while
  every other name is still validated (a bogus answer is still SERVFAIL).
  Before [#3563](https://github.com/spatiumnorth/spatiumddi/issues/3563)
  the agent forced `dnssec-validation no` on any group with a blocklist,
  silently, while Settings still showed validation on.
  A consequence on upgrade: a filtered group that forwards to resolvers
  which strip DNSSEC records now answers SERVFAIL for signed names, as an
  unfiltered group with the same forwarders always has. Use DNSSEC-clean
  forwarders, or set the group's validation to `no` explicitly.

#### How often are feeds refreshed?

A URL list is fetched when it is created, when someone presses **Refresh**,
and by an hourly sweep once its **Update interval** has passed since the last
sync (`update_interval_hours`, default 24; `0` = manual only, at most 8760).
A failed fetch counts as a sync too, so a broken feed is retried once per
interval rather than every hour; Refresh retries it at once. Lists that come
due together are queued a minute apart, at most 55 per sweep so each has run
before the next sweep looks again; any beyond that go in the next hour,
longest-overdue first.

The list row shows a sync chip so a bad feed is visible without opening it:
red when the last refresh failed (with how long ago it last worked), amber
when no refresh has succeeded for more than 3 update intervals, grey when the
feed has never synced. The default-on `dns_blocklist_feed_stale` alert (warning,
one event per list) fires on the same 3-interval test, measured from the last
*successful* refresh (`last_success_at`) or, for a feed that never succeeded,
from its creation. Manual-only lists (interval `0`), disabled lists and
hand-made (non-feed) lists never alert and show no `never synced` / `stale`
chip; a failed last refresh still shows `sync failed` on any feed list.
Assignment to a group is not a condition: an unassigned feed that stops
refreshing alerts too. The alert text says only that the last refresh failed;
the stored fetch error (which can quote the feed URL) stays in the list detail.

#### Which feed URLs can be fetched?

A feed URL is fetched by the control plane, so it goes through the same
outbound address check as the other operator-configured fetches (integration
test-connection, WoL calendar feeds):

- **`http` or `https` only.** Any other scheme is a 422 when the list is
  saved.
- **Loopback, link-local and the unspecified address are refused**:
  `127.0.0.0/8`, `::1`, `169.254.0.0/16` (which covers the cloud metadata
  address), `fe80::/10`, `0.0.0.0/8`, `::`, and IPv4-mapped forms of them.
  The address is checked when the list is saved (422), again before each
  fetch, and again when the connection is opened, so a name that answers
  differently the second time is still refused. Each redirect hop is
  checked the same way, up to 5 hops.
- **Private addresses (RFC 1918, IPv6 unique-local) are allowed**, so an
  internal feed mirror keeps working. There is no setting for this; it is
  the same line the other guarded fetches draw.

A refused fetch shows `Fetch refused: feed URL target is not permitted` on
the list and is not retried. Other failures show only the HTTP status or the
kind of failure (`could not connect`, `timed out`); the detail is in the
worker log, with the feed URL reduced to its scheme and host. The fetch goes
direct: `HTTP_PROXY` / `HTTPS_PROXY` in the worker's environment are not
used.

A feed URL can carry credentials (`https://user:pass@host/list.txt`, or a
query parameter such as `?token=…`). They are used for the fetch and shown
nowhere else: the API, the UI and the copilot return the URL with the
password and any credential-looking query value replaced by `***`, and no
failure message, worker log line or Celery retry record includes the URL.
Editing a list sends the masked URL back unchanged, which keeps the stored
one; to change the URL, type it in full with its credentials — a URL that
still contains `***` in a credential position is refused (422).

#### Per-service blocking (content filtering, #3298)

Enable the **Content filtering** module (Settings → Features, default off) and
the Blocklists tab gains a **Services** button. It opens a toggle grid of
services (YouTube, TikTok, Roblox, Discord, …) grouped by category; picking
services for a manual blocklist keeps that list's `service` entries equal to
the services' domains, and the list is scoped through its view / server-group
assignments like any other.

The service domain lists are AdGuard's HostlistsRegistry `services.json`
(GPL-3.0). They are **not** shipped: the grid is empty until a SuperAdmin turns
on the separate **services feed** switch, after which the control plane fetches
that one file once a day (see [PRIVACY.md](../PRIVACY.md)) and caches it. Each
rule is read as adblock syntax by the same parser the adblock-format feeds use,
so `||name^` blocks the name and its subdomains, `|name^` the name alone, and a
rule DNS cannot express (a `$` modifier that narrows it, a regex, a mid-name
`*`) is skipped and counted on the service, never guessed at. A domain added or
removed upstream follows the next refresh. If the feed is unreachable the last
good catalogue and every entry stay as they were and the error is shown.
A name an operator already holds on the list as a manual or feed entry is left
as that entry. Not yet built: schedules, per-client groups, a block page.

#### Do feed entries block subdomains?

It depends on the entry's own syntax, and it is a **per-list** setting —
*Block subdomains of feed entries* on the list's edit form
(`feed_wildcard_mode`, issues #894 and #4190). Three values:

| Mode | What it does |
|---|---|
| **By syntax** (default) | Each entry follows its own line. An adblock `\|\|name^` rule, or a `*.name` line, blocks `name` and every subdomain (`name` plus `*.name` in the RPZ). A hosts line (`0.0.0.0 name`) or a bare domain blocks only `name` (one RPZ record), the way AdGuard Home and hosts-file resolvers read it. |
| **Always** | Every feed entry also blocks its subdomains, whatever its syntax. For a plain-domain feed whose publisher means "this domain and everything under it". |
| **Never** | Exact names only. For a feed of specific hosts (a threat-intel drop of individual C2 FQDNs) where blocking the parent would be too broad. |

The curated catalog sets **Always** on the HaGeZi `wildcard/` and OISD
`domainswild` sources (plain-domain feeds that mean "and everything under
it") and leaves the hosts-format (StevenBlack, 1Hosts) and adblock-format
(AdGuard DNS filter, EasyPrivacy, URLhaus) sources and Phishing Army on
**By syntax**. Before #4190 every list was "Always"; on upgrade a list
that had the box unticked becomes **Never**, one subscribed to a HaGeZi /
OISD wildcard feed becomes **Always**, and every other list becomes
**By syntax**, with its stored entries restamped by the next refresh. A
hosts-format list therefore drops to one RPZ record per entry.

Changing the mode restamps the entries already imported: to **Always** or
**Never** immediately (the save takes a few seconds on a large list,
measured ~7 s on a 464k-entry feed, because it rewrites every row in one
transaction); to **By syntax** by refreshing the feed, since stored rows
do not remember which syntax they came from. The old boolean
`feed_entries_are_wildcard` is still read in responses (false only for
**Never**) and still accepted on write: on create, true = **Always** and false =
**Never**; on update it is applied only when it differs from what the list
reads as, so true leaves a **By syntax** list as it is. Send `feed_wildcard_mode` instead.

Two related behaviours worth knowing:

- Feeds published in wildcard syntax (`*.example.com` — OISD's
  `domainswild`, Hagezi's `wildcard/`) have the prefix **stripped on
  import**. Stored literally it produces an RPZ rule matching
  subdomains *only*, leaving the apex resolving — the opposite of what
  the feed means. The prefix is instead read as the feed declaring
  "and every subdomain", which is exactly what this setting expresses.
- If such a feed is imported into an apex-only list, the refresh logs
  `blocklist_feed_wildcard_intent_overridden` (mode *Never* only) naming the count. That is
  a legitimate configuration, not an error — but it overrides something
  the feed stated, so it says so.

A **manual** entry's own *Include subdomains* checkbox is independent
and is never rewritten by this list-level switch.

#### Sizing

A feed entry that blocks the named domain *and* its subdomains takes two
RPZ records (`example.com` and `*.example.com`) — an RPZ wildcard matches
subdomains only, so the bare name is not redundant. An exact entry (a hosts
line under *By syntax*, or a list set to *Never*) takes one. The table
below is for lists that block subdomains, so budget roughly **two records
per feed entry** for those and **one** for a hosts-format list:

| Profile feed | Entries | RPZ records |
|---|---|---|
| Hagezi Gambling | ~464 k | ~928 k |
| Hagezi NSFW | ~115 k | ~230 k |
| Hagezi DoH / VPN / Proxy Bypass | ~17 k | ~33 k |
| Hagezi No-SafeSearch | ~205 | ~410 |
| **Family filter total** | **~596 k** | **~1.2 M** |

BIND holds the whole zone in memory. Gambling is by far the largest —
drop it, or swap it for the `gambling.medium` / `gambling.mini` variants
Hagezi publishes, if the appliance is memory-constrained. The
utilization is visible per list as **Entries** on the Blocklists tab.

One caveat on overlapping lists: if the same domain appears in two
assigned lists with **different block modes**, only the first is
rendered and the agent logs `bind9_rpz_entry_collision`. Emitting both
would put two CNAMEs on one owner name, which makes BIND refuse the
entire zone — so the renderer picks one rather than enforcing nothing.
Reconcile the lists if you see that warning.

---

### 8.2 Named ACLs (issue #899)

An ACL is a reusable address-match-list: define `office` once on the group's
**ACLs tab**, then cite it by name from a view's `match_clients`, from
`allow-query`, or from another ACL.

They render as `acl "<name>" { … };` at the **top** of `named.conf`, above
`options`. Placement is the correctness property, not tidiness: BIND
resolves an `acl` statement where it is written, so a definition below its
first use is an error rather than a forward declaration. The control plane
emits the list dependency-ordered for the same reason — an ACL may
reference another, so `inner` has to precede `outer`.

Constraints, all enforced server-side with a 422 naming the offending
element:

- **Entry values get the same gate as a view's `match_clients`** — they end
  up in the same kind of statement. Addresses, CIDR prefixes, `key <name>`
  for a TSIG key the group ships, another ACL's name, or one of the
  built-ins, each optionally negated with `!`.
- **Cycles are refused.** `a → b → a` is rejected at the commit, not
  discovered when the next bundle build fails. Each edge is individually
  legal, so this needs a graph check rather than per-field validation.
- **Built-in names cannot be redefined** — `acl "any" { … };` is an error.
- **An ACL with no entries renders as `{ none; }`**, not skipped. BIND
  rejects `acl "x" { };`, but omitting the definition would be worse — the
  name may already be cited by a view, and dropping it re-creates the
  undefined-symbol outage. `none` is also the honest meaning of an empty
  address-match list.
- **Deleting or renaming an ACL something still cites is refused** (409).
  Write-time validation stops you *creating* a dangling reference; removing
  the target of one that already resolves breaks the group identically.
- **ACL names are per-group.** `DNSAcl.group_id` is nullable, but nothing
  creates a global ACL and the bundle is built per group, so a NULL-group
  row would be invisible to every agent. Treat global ACLs as unsupported.

> **History worth knowing.** ACLs were the third field found stored,
> persisted, editable and never rendered — after `allow_transfer` (#734)
> and alongside `forward_policy`, which #899's audit also caught: `forward
> only` was silently behaving as `forward first`, so an operator forcing
> every query through a filtering upstream was getting fall-through
> recursion instead. If you add a field an agent is supposed to act on,
> assert on the rendered config, not just on the stored row.

## 9. DNS UI Features

### Zone Tree View
- Collapsible namespace tree (same as the file explorer metaphor)
- Drag-and-drop zone organization (reorder, move between groups)
- Click zone → record list with inline editing

### Record Management
- Bulk import records from zone file (RFC 1035 format)
- Export zone as standard zone file
- Export / import records as CSV or XLSX for bulk editing (see below)
- Record diff view before pushing changes to server

**Records outside the zone are not imported, and are named (#7404).** A record
whose name is not below the zone (a full name elsewhere, or any name under
another `$ORIGIN`) is left out. The preview and the result list one line with
the full count and the first 20 names; a BIND9 configuration import does the
same in its warnings. So a file exported from `old.example.com` imports nothing
into `new.example.com`, and with **Replace** would still delete what is there:
move records between zones with the CSV / XLSX export, which holds relative names,
and empty its `id` column first, or every row is refused as a record of the other
zone.

**TTLs on import are compared as effective TTLs (#1727).** A record with no
TTL of its own inherits the zone default, and the export writes it without a
TTL column, so the file hands back the zone's `$TTL`. A zone file cannot say
whether a TTL was written out or inherited, so an import treats a file TTL
equal to the zone default as no change for an inheriting record, and the
record keeps inheriting. A file TTL that differs updates it, as before. The
parser also reports one TTL per RRset (the lowest among its members, which is
what the RRset is served with), so a member whose file TTL equals its RRset's
existing lowest effective TTL is unchanged too. Re-importing a zone's own
export changes nothing.

**A zone-file import works on one view, and never touches owned records
(#2167).** A zone file carries no view, so the import targets the `view_id`
it is given, or the shared records (no view) when it is given none. It
matches, updates and deletes only records in that scope and creates new ones
there. Records in any other scope are never changed; a replace counts them in
`skipped` per view. A view-scoped import treats a shared record as already
present in the view (shared records render in every view), so it neither
creates a view copy of it nor deletes it: deleting it would remove it from
every other view as well. A shared import skips a record that exists only in
views, because a shared copy would render in views that deliberately lack it
(the widening #935 describes). Records generated by IPAM, rendered by a DNS
pool, synthesised by Tailscale / NetBird / Kubernetes, written by an ACME
challenge, or registered in the live zone by a dynamic-update client (an AD
domain controller, a DHCP server; #641) are never updated or deleted, by
merge or by replace: they are listed in `skipped` with the reason, with the
same rule the spreadsheet import uses below. So "replace" makes the file's
scope match the file for the records the operator owns, not the whole zone.
The UI has no view picker and imports into the shared records; in a group
with views it says so.

### Apply a template to an existing zone (#2183)

The zone-template catalog (`GET /api/v1/dns/zone-templates`) also feeds the
zone's **Data ▾ → Apply template…** dialog, so a zone that already exists can
take a template's records without typing them. Pick a template, fill its
parameters, **Preview**, then **Apply**. Over REST:

| | |
|---|---|
| Preview | `POST /api/v1/dns/groups/{gid}/zones/{zid}/apply-template/preview` with `{template_id, params, view_id?}`. Writes nothing. |
| Apply | `POST …/zones/{zid}/apply-template` with the same body plus `skip_conflicts` (default `false`). 201 with `{created, present, skipped, target_serial}`. |

Both need write on `dns_record` (and read, as the record list does); a token
bound to other zones is refused with 403. The preview classifies each record:

| Status | Meaning |
|---|---|
| `add` | New; apply writes it. |
| `present` | An identical record exists (same view, name, type, value, priority / weight / port; TTL is not compared). Skipped, so applying twice writes nothing twice. |
| `conflict` | A CNAME clash at that name (RFC 2181 §10.1, the rule the record API applies), or a second `v=spf1` / `v=DMARC1` / `v=STSv1` / `v=TLSRPTv1` TXT at a name that already holds a different one. Shown with the existing record; never overwritten. |
| `unsupported` | A DNS server in the zone's group cannot carry it (for example CAA on a provider without it), or it is a LUA record and the caller is not a superadmin. |

A parameter that becomes a record's target name (the domain controller's
host name, the mail server, the policy web host) follows the zone-file rule:
without a final dot it is relative to the zone. Both template dialogs show
under such a field where it will point, and offer **Add the dot** for a dotted
name without one (#6425). The catalog marks these parameters `name_target`.
The API takes the value as typed.

Apply refuses with a 409 listing the problems while any record is a
`conflict` or `unsupported`, unless `skip_conflicts` is true, which writes the
`add` records and leaves the rest alone. Every record goes through the record
API's validators (owner and value rules, the BIND `check-names` rule,
absolute-target rule, driver gates). The write is the bulk-create path: one
serial bump, one dispatch to the group's servers (agent wake), and one
`apply_template` audit row carrying the template id, version, parameters and
counts, in the same transaction as the records.

Catalog entries may carry a `version` and a `source` (the RFC the records come
from). Built-in templates added with this feature: **CAA** (RFC 8659),
**MTA-STS** (RFC 8461) and **TLS-RPT** (RFC 8460). The Copilot has two
read-only tools, `find_zone_templates` and `preview_zone_template`; there is
deliberately no apply tool, because a multi-record write is the shape the
Copilot does not get a commit for.

Not part of this: remembering which records a template created (re-apply with
new parameters, remove template), merging an `include:` into an existing SPF
record, list-valued parameters (one SRV per DC), and the vendor mail
templates (Microsoft 365, Google Workspace), which wait for vendor-sourced
values.

### Spreadsheet import / export — CSV and XLSX (#2139)

The zone file is right for moving a zone between servers. For editing many
records at once — renaming twenty hosts, retargeting CNAMEs, loading a new
zone from an inventory sheet — the zone's **Data ▾** menu also offers
**Export CSV**, **Export XLSX**, **Download template** and **Import CSV /
XLSX**. Over REST:

| | |
|---|---|
| Export | `GET /api/v1/dns/groups/{gid}/zones/{zid}/export?format=csv\|xlsx` (`format=zone`, the default, is the zone file). File name `dns-zone-<zone>-<YYYYMMDD-HHMMSS>.<ext>`, UTC. Needs read. |
| Template | `GET …/zones/{zid}/import/template?format=csv\|xlsx` |
| Import | `POST …/zones/{zid}/import/spreadsheet/preview` then `…/commit`, multipart: `file`, `mode` (`merge` / `replace`), and on a replace commit `confirm_zone`. Needs write on `dns_record` and read (as the export does); a replace that deletes also needs delete. |

The zone-file export writes a record target (MX, SRV, CNAME, NS, PTR, DNAME) exactly as stored: a target with no trailing dot stays relative to `$ORIGIN`. Import compares names absolute and case-insensitive, and TXT bare or quoted, so re-importing your own export plans no changes (#2187).

**Columns.** One row per record. The header row is required; column names are
case-insensitive and `record_type` is accepted for `type`.

| Column | On export | On import |
|---|---|---|
| `id` | The record's UUID | Which record the row edits (see below). Blank: match by content or create. `EXAMPLE`: the row is ignored |
| `name` | Owner, relative to the zone; `@` is the apex | Required for a new record. Relative to the zone, as on the record API, unless it ends in a dot: then it is absolute, as in a zone file, and must be in this zone (`www.example.com.` is `www`; a name outside the zone is an error) |
| `type` | `A`, `MX`, … | Required. Cannot change on an existing record |
| `ttl` | Blank when the record inherits the zone's `$TTL` | Blank = inherit |
| `value` | The rdata, as the record API stores it | Required |
| `priority` / `weight` / `port` | The model's structured columns: MX uses `priority`, SRV all three | As the record API: SRV needs all three, MX defaults `priority` to 10, any other type takes none |
| `view` | The split-horizon view's name; blank renders in every view | A view of the zone's group, by name (case-insensitive). Blank = every view |
| `comment` | The record's `comment` tag | Stored as the `comment` tag (records have no comment column, so a `comment` tag set in the record form *is* this column; clearing the cell removes it). Never reaches a DNS server, so a comment-only change does not bump the serial or queue a record op |
| `managed` | Why a row is read-only: `ipam`, `pool`, `tailscale`, `netbird`, `kubernetes`, `acme` (a challenge TXT), `ddns` (written into the live zone by a dynamic-update client, #641) | Ignored |

**A column that is not in the file says nothing** (#7275). Only `name`, `type`
and `value` have to be there. A record keeps what the file has no column for:
its TTL, its numbers, its view, its comment. A blank cell in a column that is
there clears the value, as the table says. The preview's `notes` name the
columns that are missing and every heading that was not read (`Views`, say).

CAA, TLSA, SSHFP, NAPTR, SVCB / HTTPS and the other structured types have no
columns of their own because the model stores them as one presentation-format
rdata string; edit them in `value` exactly as the record form takes them
(`0 issue "letsencrypt.org"`).

**How a row finds its record.** In this order:

1. **`id` set** — that record. It must be a live record in this zone (an
   unknown id is an error, not a create: clear the cell to add the row as a
   new record), and its type must match. Every other column may change, so a
   rename or a new address is an *update* of that record — for the servers, a
   rename goes out as delete-at-the-old-name plus create-at-the-new one, as an
   edit in the record form does (#1773).
2. **`id` blank** — the record with the same view, name (case-insensitive),
   type and value; of identical twins, the first not already matched. Anything
   else that differs (TTL, priority, weight, port, comment) is an update.
   Matching nothing makes the row a new record.

**In a file that does not have every column**, a row without an `id` stands
for every record that it describes: without a `view` column, the one of each
view that has it. (An MX or SRV with other numbers is another record.) An
export has a row for each record, so rows that are alike count as one. Where
rows for one name, type and value differ, each stands for the records that are
as it says, and a row that is as none of them is an error: the file does not
say which record it changes. Add the column `view` or `id`.

**A new record without a view** is answered in every view that serves the
zone, as one added in the record form is, and the preview's `notes` say how
many there are. When the file has no `view` column and only views have the
name, or have its records of that type, the row is an error that names those
views: a new address for an inside name would be answered outside (#7275). Add
the column to say where it belongs. There is no such question where one view
alone serves the zone and no other view has the name: the zone is pinned to
it, its records name no other, or the group has no other. Geo views (§17)
count, as they answer every record without a view.

**A few rows can open or close the whole zone to a view,** because a zone that
is not pinned is served in the views that its records name, and in every view
when they name none (§2). An import that deletes the last record with a view,
or takes its view off, opens the zone to every view. One that adds the first
record with a view closes it to the others. Where two views have records, the
one whose last record is deleted loses the whole zone. The preview's `notes`
name the views that start or stop to answer the zone. A file without a `view`
column does not say that this is meant, so it never opens or closes the zone:
such a replace is refused, by an error without a row number that names the
views and the records it would delete.

Two rows that resolve to one record make the second an error, and so does a
row that would leave the zone holding the same record twice — two identical new
rows, or an edit that turns one record into a copy of another — as the record
API refuses it with a 409 (#1230). Twins the zone already holds are not
re-judged by an edit that keeps them what they are (a TTL or a comment). Matching by
value rather than by `(name, type)` is deliberate: an RRset has several
members, and keying on the RRset would turn "add a second A record" into
"replace the first".

**Modes.** **Merge** (the default) adds and updates and never deletes.
**Replace** also deletes every record no row matched — the same zone-wide
scope as the export, every view included — so the commit needs the zone's
name typed back (`confirm_zone`). Deleted records are hard-deleted, as a
zone-file replace does.

**Validation.** Every row goes through the record API's own checks: the type
list, the RFC 2181 owner rule, the TTL bounds (#2073), the structured-field
rules (#424), the per-type value checks (one IP per A / AAAA row, a valid
target name for CNAME / NS / PTR / DNAME, and rdata dnspython can read for
the structured types such as CAA / TLSA / SSHFP / NAPTR / LOC / MX / SRV,
#2502), absolute targets on PowerDNS
(#2060), BIND's check-names and the full-name lengths (#1378, #2072), and the
driver-gated types. A row that fails is reported in the preview's `errors` with
its spreadsheet row number (the header is row 1), never as a 500. **The commit
refuses the whole file while any row has an error** — nothing is ever half
imported. Rows the CNAME rule refuses (#2089: a CNAME beside other data, or at
the apex) are skipped with the reason, as in the zone-file import.

**Records IPAM or an integration owns are read-only here.** A record generated
by IPAM (`auto_generated`, an address's alias, or linked to an IP), rendered by
a DNS pool, or synthesised by Tailscale / NetBird / Kubernetes is never changed
or deleted by a sheet: an unchanged row for one is reported unchanged and
`read_only`, a changed row is skipped with the reason, and a replace leaves it
in place and says so. Edit those at their source, or DNS and IPAM disagree.

**Spreadsheet formulas.** Export prefixes any cell starting with `=`, `+`,
`-`, `@`, a tab or a carriage return with `'`, so a spreadsheet shows it as
text instead of running it (#523's rule). Import strips that one apostrophe
back off, so a round trip is exact, and never evaluates anything: a value
starting with `=` is stored as text. An XLSX is read with cached values only,
so a formula cell imports as whatever it last calculated to.

**The template** has one example row per common type (A, AAAA, CNAME, MX,
TXT, SRV), each with `id` set to `EXAMPLE`. Import ignores those rows and
reports how many it ignored, so rows can be added beneath them and the sheet
uploaded as it is.

**Commit.** One transaction, one serial bump, one batch of record ops through
the same path as the zone-file import (#1683), so agents and agentless
providers receive the changes and the group's agents are woken. One
`dns_zone_import` audit row carries the counts and every change. A file is
bounded at 10 MB and 10,000 rows (100,000 read at all, blank ones included),
and an XLSX at 100 MB uncompressed, checked before the workbook is opened. A
CSV is read as UTF-8, with or without a BOM, or as UTF-16 when it starts with
a UTF-16 BOM (Excel's "Unicode text"); an unreadable file or a corrupt sheet
is a 422, never a 500.

**A record whose TTL predates the #2073 bounds** (negative, say) re-imports
with its TTL as it is; a row that sets a TTL out of bounds is a row error. So
does one with a TTL that the group's cloud provider does not take (#2942): only
a TTL that the sheet changes is judged.

**Copilot.** `export_dns_zone_records` (read-only, enabled by default) returns
the same rows as the export. There is no import tool: a bulk write is the
broad-blast-radius shape that non-negotiable #13 keeps off the copilot.

### Zone Health Indicators
- Last successful sync timestamp
- Serial number displayed
- SOA consistency check across primary and secondaries
- DNSSEC validation status

### Server Group Dashboard
- All servers in group + their status
- Query rate (pulled from metrics)
- Block list hit rate
- Zone count

---

## 10. Permissions on DNS Resources

DNS zones inherit the standard permission model:

| Role | Capability |
|---|---|
| **superadmin** | Full DNS server, group, view, zone, record management |
| **admin** (scoped to zone) | Create/edit/delete records in zone, manage zone settings |
| **operator** (scoped to zone) | Create/edit/delete records; cannot change zone settings |
| **viewer** (scoped to zone) | Read zone and records; no modifications |

Zone permissions are assignable to groups via the standard Permission model, same as IP ranges.

---

## 11. Environment Variables for DNS

```bash
# DDNS defaults
DDNS_DEFAULT_TTL=300
DDNS_GRACE_PERIOD_SECONDS=60   # how long to keep record after lease expiry

# Blocking lists have no environment variables: the refresh interval and the
# sinkhole IP are per list, in the database (the list's refresh interval and
# its `sinkhole_ip`).

# BIND9 TSIG (global default — per-server keys stored in DB encrypted)
BIND_TSIG_ALGORITHM=hmac-sha256
```

---

## 12. "Sync with Servers" — group-level bi-directional reconciliation

Every DNS server group has a **Sync with Servers** button on its detail header. It iterates every enabled server in the group and runs a four-step reconciliation per server:

1. **List zones on the wire** — only the drivers that can enumerate zones from the authoritative side do this: Windows DNS with WinRM credentials (`Get-DnsServerZone | Where { -not $_.IsAutoCreated }`) and the cloud drivers (the provider's hosted-zone API). The agent-based drivers (BIND9 / PowerDNS / Technitium) have no topology read here, so steps 1–3 are no-ops for them and only step 4 runs.
2. **Auto-import server-only zones** — any zone present on the wire but missing from SpatiumDDI is created as `is_auto_generated=False`. System-only zones (TrustAnchors, RootHints, Cache, anything without a dot) are skipped.
3. **Push DB-only zones back to the server** — any SpatiumDDI zone not present on the wire is created via the driver's `apply_zone_change`. For Windows Path B and the hosted providers, this is a primary zone; other zone types are not created there (§13.3).
4. **Per-zone record sync** — for each zone, `pull_zone_records` reads what the server actually serves, reconciles against DB records, and applies the delta. Additive-only — never deletes. Only the drivers that implement it participate: AXFR for BIND9 and Technitium, `Get-DnsServerResourceRecord` over WinRM for Windows Path B, the provider API for cloud. **PowerDNS does not implement `pull_zone_records` at all** — `_resolve_primary_and_driver` guards on `hasattr` and raises, so record sync and the record-level drift report are both unavailable on a PowerDNS group today.

> **TSIG key names are unique the way BIND reads them (#2295).** `foo`, `Foo` and `foo.` are one key, and the group's own generated key is `spatium-<label>`, so creating or renaming an operator key to a name that clashes with another key or the generated one is refused (409 / 422 naming the key), and the `spatium-` prefix is reserved. A clashing key stored earlier renders once (the group key first, then operator keys by name) and the skip is logged.

> **AXFR against an agent-managed BIND9 or Technitium group is TSIG-signed** ([#734](https://github.com/spatiumnorth/spatiumddi/issues/734)). Both agents grant `allow-transfer` to the group's TSIG *key* rather than to a source address — behind an HA VIP the request can come from any control-plane node, and on the appliance the address isn't knowable at render time — so the control plane signs with the group key, resolved by `resolve_group_transfer_key`. A group with **no** TSIG key can't be transferred from at all; that surfaces as `unsupported` naming the missing key, not as a generic error pointing at an `allow-transfer` the agent owns and you can't edit. A refused transfer is always surfaced as an error rather than an empty diff — an empty diff would read as "in sync", which is the worst possible answer.

The UI surfaces per-server results with zones-imported / zones-pushed / errors, plus a table of the zones that failed.

**It runs as a background job (#5337).** `POST /dns/groups/{gid}/sync-with-servers` and `POST /dns/groups/{gid}/servers/{sid}/sync-from-server` (superadmin) no longer walk the zones inside the request. Each validates, claims the group, writes an audit row (`dns.group.sync_with_servers.start` / `dns.server.sync_from_server.start`, committed before the response), enqueues the `app.tasks.dns_sync_job.run_sync_job` Celery task and answers **202** with the job:

```json
{"job_id": "…", "kind": "group", "status": "queued", "servers_total": 0, "servers_done": 0,
 "current_server": null, "zones_total": 0, "zones_done": 0, "zones_failed": 0,
 "total_imported": 0, "total_pushed": 0, "total_queued": 0, "total_push_errors": 0,
 "error": null, "result": null, "…": "…"}
```

- **Follow it** with `GET /dns/groups/{gid}/sync-jobs/{job_id}`. `status` is `queued` → `running` → `succeeded`, `completed_with_errors` (a zone or server failed) or `failed` (the job itself could not run). While it runs, `current_server`, `zones_total`, `zones_done` and `zones_failed` (the server being walked; they restart at each server of a group) move after every zone. When it ends, `result` holds `servers_succeeded` and one entry per server: its counts, the zones imported / pushed, and up to 100 failed zones (`failed_items`, with `failed_items_total` for the rest). `GET /dns/groups/{gid}/sync-job` returns the group's running job, or `null`, so a console that was closed mid-sync finds it again. The record lives in Redis for a week after its last change; the audit log is the durable trail (the start row above, the per-server `dns.server.sync_from_server` row and, for a group, `dns.group.sync_with_servers` at the end).
- **One sync per group at a time.** A start while the group's sync is running, for the same server or any other, answers **409** naming the running job and the URL to follow it, and starts nothing. While the job runs, a heartbeat beside the walk keeps the group's claim alive, however long one zone takes. A job whose worker died frees the group within two minutes, and its status then reads `failed` ("the worker running this sync stopped before it finished") instead of `running`; a job no worker picked up within 15 minutes reads `failed` the same way. A second delivery of the same job (a broker restore of a message still running) does not walk beside the first, and a run that finds another job holding the claim stops at its next zone.
- **Committed per zone.** The walk commits after the zone import and push steps and after every zone, so a record found missing is queued for the agent when its zone is done (not when the last zone is), and no zone row stays locked for the rest of the walk. A zone that fails is rolled back alone and listed; the others carry on.
- **Safe to retry.** A redelivered task re-walks the group; a create op already `pending` or `in_flight` for the server is skipped, so nothing is queued twice, and a job already finished is not run again.

**Each zone is synced with the server being walked (#1697).** The per-zone sync reads and writes the server named on that row, not the zone's primary, so a server whose API or transfer is unreachable shows its zones as failed instead of repeating the primary's result. The single-server sync (`POST /dns/groups/{gid}/servers/{sid}/sync-from-server`) runs the same loop, so it now syncs with that server too. The per-zone *Sync with server* button on a zone, and the scheduled pull, still sync with the zone's primary.

**Technitium's own apex NS is not imported (#1696, #1809).** The agentless `technitium_api` pull returns the NS Technitium writes at the apex of every primary zone it creates; Sync leaves it out and drift does not list it as extra. An apex NS the zone really holds in SpatiumDDI is still compared like any other record, and an NS below the apex (a delegation) is always handled normally.

**Name targets are read the way the driver reads them (#1794).** A CNAME / DNAME / NS / PTR / MX / SRV / NAPTR / SVCB / HTTPS target with no trailing dot is relative to the zone on BIND9, Technitium (both drivers) and Windows without WinRM credentials, so `a.b` means `a.b.<zone>.`; on the cloud drivers and Windows over WinRM the name is taken as given, so `a.b` is already absolute. DigitalOcean takes a host name only with its final dot, so the driver adds it to a CNAME, MX, NS, SRV or PTR target as it writes ([#7118](https://github.com/spatiumnorth/spatiumddi/issues/7118)). A single label (`host1`) means a name in the zone on every driver; over WinRM the Windows driver writes it out in full ([#6162](https://github.com/spatiumnorth/spatiumddi/issues/6162)). Drift and sync compare on that reading, so neither reports a false difference nor imports a duplicate. An earlier version published a single label at the root (`host1.`): the drift report shows it, and **Sync with Servers** replaces it with the name in the zone instead of importing it as a second value.

**Apex NS (#1857).** An agent-managed BIND9 or Technitium server serves the zone's own apex NS rows as its NS set, so drift reads the apex NS from it and compares the two: an NS set changed on the server, or an NS change the agent has not applied, shows as drift. When the zone has no apex NS rows, the NS set the server answers with (its Primary NS or placeholder, or a provider's name servers) is its own and is not reported. When the read carries no apex NS at all (an operator's own BIND9, Windows over a zone transfer), the stored rows are left out, since they would otherwise read "missing on server" forever. NS records below the apex are always compared. Import and Sync with Servers never read the apex NS. Sync's push set follows the same rule (#1893): a stored apex NS is left out of the push to a server whose read carries no apex NS, instead of being pushed again on every run (on agent-managed BIND9 that push failed for want of a TSIG key each time); a provider read that does carry the apex NS is compared like any record. The apex NS an import brings in is covered in MIGRATION.md (#1892).

**Each copy is compared with what it is meant to hold (#6024).** On a BIND9 group with views (operator views, or the views made for pool members limited to client networks, §17), a transfer returns one view's copy, and that copy leaves some saved records out by design: a record scoped to another view, or a member served only to its client networks. Drift and Sync with Servers compare the copy with the records its view renders, then read, with each view's own transfer key, the other views that hold the remaining records. A record missing from a view that should serve it is still reported, and pushed. A record only one of those other copies serves, and SpatiumDDI does not hold, is listed as extra and the view is named in a warning. A view that cannot be read is named in the report's warnings, its records are not checked, and a server that would otherwise read `ok` reads `error`. That includes the view read first: when the server does not know its transfer key but knows another view's, the copy a fallback key returns is another view's and is not used. Drift compares the other views only, and Sync with Servers fails for that zone, naming the view, with nothing imported or pushed. A server that knows no view key at all (an agent from before them) is read with the group key as before. A member scoped to a Site with no subnets is served to nobody, so it is neither reported missing nor pushed. When the transfer cannot be addressed to a view (an agent without view keys), records that only some views hold are listed with status `drift`, not `behind`, and Sync does not push members limited to client networks.

**What a server's status means (#3198).** The per-server status in the drift report (the zone's **Drift** tab, `GET …/zones/{id}/drift`, the `find_dns_zone_drift` copilot tool) answers two separate questions. `error` / `unsupported`: the transfer failed or the driver cannot do one, and nothing was compared. For a server whose zone was read, the status says whether it is serving the zone as saved. `ok`: no saved record is missing, nothing extra is served, and the server's last reported serial (the zone's server state) is not below the zone's target. A serial *ahead* of the target is not a fault: an inline-signed BIND9 zone serves the signed copy's serial, which signing moves past ours on its own. `syncing`: the zone changed less than two minutes ago and the server has not reached the serial carrying that change yet, so a missing record or a lower serial is a change still on its way. `behind`: a saved record is not being served, or the serial is below the target, and the server has had those two minutes (a server that reports the target serial and still lacks a record is behind at once). `drift`: not behind, but the record sets differ: the host serves records SpatiumDDI does not hold (typically a manual change on the host), or, under DNS views, a difference the transfer cannot attribute to this server's copy. DNSSEC signing records, including BIND9's private `TYPE65534` signing-state record, are never compared. Each entry carries a `reason`, the server's `current_serial` (null when it has not reported) and the `target_serial`. Treat any status other than `ok` as not ok.

Manual drift checks from the subnet / block / space side use **Check DNS Sync** which only covers IPAM-managed records (A/AAAA/PTR). The group-level reconciliation covers everything in a zone.

---

### Turning off or pausing a server without an agent (#7084, #7092)

A hosted provider, Windows DNS or Technitium API server has no agent that catches up by itself. While it is turned off (**Enabled** unticked) or paused (**Pause**) SpatiumDDI sends it no record or zone change, and what it is owed is kept:

- Record changes wait in its queue. The answer to the change carries a `provider_warning`, and the server's **Sync** tab lists them as `pending` with the reason.
- A zone made meanwhile is marked as not on the server (`zone_create` in the list). A zone deleted for good meanwhile, that SpatiumDDI had put there, waits as `zone_delete`. A zone in the Trash is left at the provider, as at a server that is on.

A paused server can still be written by an action you take on it: **Sync with Servers**, and on a Technitium API server a change of the zone's apex.

Once the server is on again, or resumed, the retry pass (every 60 s, 200 changes a pass) sends them. What is sent for a name is what SpatiumDDI lists at that moment, so many changes of one name are one write. Where only deletes waited for a name, just those values are removed and nothing is written, so a value made at the provider stays (#7474). A zone made meanwhile is not written into a zone of the same name that is already at the provider: it stays marked with the refusal, and deleting it in SpatiumDDI leaves the provider's zone. Once that zone is out of the way the new one is created, and the record changes that gave up on it are sent. To take the provider's zone over instead, run **Sync with Servers**: where both have records of the same name and type, those of SpatiumDDI win. The refusal can also follow a create of ours whose answer was lost on the way, and *Sync with Servers* settles that too. Until the queue is empty, **Sync with Servers** does not import back the names and zones still waiting.

Two servers of one group can use the same provider account. When one of them has the zone already, the other is checked against it before anything is created or deleted there: at Cloudflare, Linode, Hetzner and Route 53 by the zone's id, at DigitalOcean by the ids of its records, at Vultr by those and the date the zone was made, elsewhere by the account, domain or address of the server. The same copy is accepted as it is, and a delete still waiting for an earlier zone of the name is dropped. That also holds when the server that has the zone was removed from the group in the meantime, and for a zone moved from another group: the ids are kept with what is waiting. A copy in another account is a zone of its own: the waiting delete is sent and the zone is created there. Where nothing tells the two apart, the delete is dropped, so an old zone can stay behind at that server.

**Replaced credentials (#7155).** A waiting zone delete goes by name, so it is sent only to the account it was queued for. When the server's credentials are saved while a delete waits, SpatiumDDI reads the zone with the old and with the new ones: the same copy, and the delete stays. Otherwise it is not sent, and the server's **Sync** tab shows the `zone_delete` as `superseded` with the reason. If the zone is still at the provider and is yours, delete it there. How each provider is judged:

| Provider | A replaced secret of the same account still deletes |
|---|---|
| Azure DNS | always, while subscription and resource group are the same |
| Google Cloud DNS | always, while the project is the same |
| Technitium (API) | always, while the API URL is the same |
| Cloudflare with an account id | always, while the account id is the same. A token that cannot see that account finds no zone, and the delete reads as `applied` |
| Cloudflare without one, Hetzner, Linode | while the old token still works: both must see the zone's id, and no other zone of the name. So with a Cloudflare token that sees another account with a zone of the name, nothing is deleted |
| DigitalOcean, Vultr | while the old token still works: both must see the same records (at Vultr or the same creation date) |
| Route 53 | while the old access key still works: both must see the hosted zone's id |

So to replace a token at the last three rows, save the new one before the old one is revoked. Revoked first, or with the credentials cleared in one save and entered in the next, nothing can be compared and the zone stays at the provider. Record changes that wait are not held back: like any change made afterwards, they go to whatever account the server now reaches, so a server should keep to one account. A zone deleted while the server is on is also deleted with the credentials it has at that moment.

**A zone that was never made (#7237).** A zone of a name in the Trash, or in another view, that no server has had and that still waits to be made uses no copy at the provider. It does not keep the copy of another zone of the name from being deleted; restoring it makes it.

---

## 13. Windows DNS — Path A & B

SpatiumDDI supports Windows Server DNS as an **agentless** backend in two tiers that coexist on the same driver class. Which one applies at runtime depends on whether the server has WinRM credentials configured.

| Tier | Activation | Capabilities | Protocol |
|---|---|---|---|
| **Path A** | No credentials | Record CRUD, AXFR pull | RFC 2136 + dnspython over UDP/TCP 53 |
| **Path B** | `DNSServer.credentials_encrypted` set | Record CRUD, zone create / delete, `Get-DnsServerResourceRecord`-based pull (AXFR-free), server-level probes | WinRM + `DnsServer` PowerShell module over 5985/5986 |

With credentials, record writes go over WinRM too (batched per zone); without them they ride RFC 2136. Zone topology writes need Path B, otherwise SpatiumDDI can't create zones on Windows (create them manually in DNS Manager, then click **Sync with Servers**).

### 13.1 When to choose which

| Situation | Recommendation |
|---|---|
| Existing AD environment, you want the full SpatiumDDI experience | **Path B** — register the DC with WinRM credentials. |
| Existing AD environment, you only need record writes and don't want to provision a WinRM service account | **Path A** — make sure zones are "Nonsecure and secure" dynamic updates. |
| "Secure only" AD-integrated zone that can't be changed | **Path B** — record writes are PowerShell cmdlets, not dynamic updates, so the setting does not apply. Path A cannot write it until GSS-TSIG lands. |
| Greenfield, no AD | Use the built-in BIND9 container instead. |

### 13.2 Credentials shape

Windows DNS credentials match the Windows DHCP shape — same Fernet-encrypted dict, same transport options:

```json
{
  "username": "CORP\\spatium-dns",
  "password": "…",
  "winrm_port": 5986,
  "transport": "ntlm",
  "use_tls": true,
  "verify_tls": true
}
```

Stored on `DNSServer.credentials_encrypted`. The server create modal in the UI renders these fields when `driver=windows_dns`, with a **Test Connection** button that runs `(Get-DnsServerSetting -All).BuildNumber` as a cheap probe.

### 13.3 What Path B unlocks

**Zone create / delete:**

```powershell
Add-DnsServerPrimaryZone -Name "corp.example.com" -ReplicationScope Domain -DynamicUpdate Secure
Remove-DnsServerZone -Name "corp.example.com" -Force
```

Both are idempotent: the driver probes for the zone first, so a missing zone on delete is a no-op.

- Only **primary** zones are created on Windows; a forward, stub or secondary zone is refused ([#6170](https://github.com/spatiumnorth/spatiumddi/issues/6170)). On a server that is not a domain controller the zone is file-backed. A version before 1.1.2 made an empty primary zone for such a zone instead. **Sync with Servers** reports each one the server still holds as a primary zone, and reads and writes nothing there ([#7390](https://github.com/spatiumnorth/spatiumddi/issues/7390)): look at it in DNS Manager and, if it holds only its SOA and NS records, delete it there and make the forward, stub or secondary zone on the server by hand.
- Only a primary zone is ever removed from Windows. Sync does not import Windows secondary, stub or forwarder zones ([#6164](https://github.com/spatiumnorth/spatiumddi/issues/6164)).
- Moving a zone out of a Windows group deletes it there, so the move is refused while the server holds records SpatiumDDI does not: ones not synced yet, or types it cannot read ([#6171](https://github.com/spatiumnorth/spatiumddi/issues/6171)).

**Zone record pull (AXFR-free):**

When AD-integrated zones refuse AXFR (the default ACL), Path B pulls records via `Get-DnsServerResourceRecord -ZoneName "…"`. The driver normalises the output (`HostName`, `Type`, `TTL`, `Value`, optional `Priority` / `Weight` / `Port`) into the neutral `RecordData` shape. SOA and apex NS are filtered out.

**Record writes:** A, AAAA, CNAME, MX, SRV, PTR, NS, TXT, CAA, SSHFP, NAPTR and TLSA ([#6167](https://github.com/spatiumnorth/spatiumddi/issues/6167)).

- A write replaces the records at one name and type. If Windows refuses any of them, the previous records are put back and the op fails with Windows' message ([#6163](https://github.com/spatiumnorth/spatiumddi/issues/6163)).
- The zone's own (apex) NS records are never replaced as a set: SpatiumDDI adds the name servers it holds and removes one only when you delete it, so the NS records Windows created stay. It never removes the last one ([#6156](https://github.com/spatiumnorth/spatiumddi/issues/6156)).
- A TXT value over 254 bytes is published as several strings and read back as one value ([#6166](https://github.com/spatiumnorth/spatiumddi/issues/6166)). An explicit split (`"one" "two"`) keeps its strings; each may be at most 254 bytes. Longer and NAPTR records are added with `dnscmd.exe`, which ships with the DNS role.
- A TXT set whose strings cannot all be read from the server is not overwritten.

**Zone list:**

`Get-DnsServerZone | Where { -not $_.IsAutoCreated }` returns every non-system zone. Feeds the group-level "Sync with Servers" step 1.

### 13.4 What Path B does *not* do (yet)

| Not yet | Reason |
|---|---|
| GSS-TSIG (Kerberos-signed RFC 2136) | Lets Path A work against "Secure only" zones without changing them. On the roadmap. |
| SIG(0) authentication | Niche; not prioritised. |
| Server-level options (forwarders, recursion, allow-query) | Out of scope for agentless Windows — Windows manages these via Registry + DNS MMC. |

### 13.5 Zone transfer / AXFR for Path A

For Path A to pull records, AXFR from the SpatiumDDI host must be allowed. In Windows DNS Manager:

1. Right-click the zone → **Properties** → **Zone Transfers** tab.
2. **Allow zone transfers** → **Only to the following servers** → add the SpatiumDDI host IP.

If AXFR is refused, the per-zone sync in step 4 of "Sync with Servers" shows `Zone transfer error: REFUSED`. Switching that server to Path B (adding WinRM credentials) bypasses AXFR entirely.

See [WINDOWS.md](../deployment/WINDOWS.md) for full Windows-side prerequisites including WinRM enablement, service account creation, and firewall rules.

### 13.6 Migrating off Windows DNS entirely (issue #756)

Path A / B make Windows a supported *backend*. When the goal is to stop using it, the guided **Windows cutover** surface (feature module `migration.cutover`, ships **disabled**, `/api/v1/migration/cutover`, superadmin) walks the four phases: per-zone parity against the live server, a shadow-query parallel run replaying real BIND9 query-log traffic at both sides, a TTL pre-flight plus the switch with per-zone rollback, and a decommission checklist.

Note especially that it **refuses** any zone whose Windows dynamic-update mode is AD "Secure only" — a hard block `force` cannot bypass, for the reason in §13.4: GSS-TSIG is unimplemented ([#444](https://github.com/spatiumnorth/spatiumddi/issues/444)), and a DC that cannot register its SRV records breaks AD itself. See [MIGRATION.md](MIGRATION.md#windows--spatiumddi-cutover-756).

---

## 14. IPAM ↔ DNS synchronization jobs

Two scheduled reconciliation jobs complement the live sync path (`_sync_dns_record` runs on every IP mutation):

### 14.1 IPAM → DNS Reconciliation

Catches drift between IPAM's expected records (every IP with a hostname + DNS zone pinned) and SpatiumDDI's DNS DB. Creates missing A/AAAA/PTR records and (optionally) updates mismatched ones, among them a CNAME alias of an address still pointing at a name the address no longer has ([IPAM.md](IPAM.md), #6028).

| Setting | Default | Description |
|---|---|---|
| `dns_auto_sync_enabled` | off | Master toggle. |
| `dns_auto_sync_interval_minutes` | 60 | How often the task runs. |
| `dns_auto_sync_delete_stale` | off | Also delete auto-generated records whose IP was deleted. Conservative default — leaves stale rows so you can review. |

Implementation: `app.tasks.ipam_dns_sync.auto_sync_ipam_dns` (Celery beat fires every 60s, task gates on the `enabled` flag + interval).

**Which zone an address is judged against.** The address's own zone (`ip_address.forward_zone_id`, set by Allocate, Edit and Bulk edit) when it has one that is still live, otherwise the subnet's effective zone ([#2104](https://github.com/spatiumnorth/spatiumddi/issues/2104)). The same rule applies to the manual Sync DNS at subnet, block and space scope, to auto-sync, and to the records a commit writes, so an address an operator placed in another zone stays there. `forward_zone_id` cannot tell a chosen zone from one inherited from the subnet, so **changing a subnet's zone does not move its existing addresses on Sync DNS, and removing it does not list their records as stale**. Move them with Bulk edit → DNS zone, or remove them by setting the address's DNS zone to None in Edit (its aliases are withdrawn until it has a zone again, [IPAM.md](IPAM.md), #6880). Only addresses with no zone of their own, or whose zone was deleted, follow the subnet. DDNS is different: a lease's name goes into the DDNS domain override's zone, else the subnet's, on every rename.

**Apply creates the missing reverse zones first.** It does so for the whole subnet, block or space, whatever is ticked; on a subnet also for one with `skip_reverse_zone`, on a block or space not. The dialog names them before Apply, and the subnet's banner says so too ([#6882](https://github.com/spatiumnorth/spatiumddi/issues/6882)); the preview and summary endpoints answer them as `reverse_zones_to_create`. Each address applied gets its PTR there. Other PTRs of a new zone, such as a gateway's, are listed once it exists: open Sync DNS again to write them.

**Unticked rows are not written.** Each missing record (an address's A, each extra-zone A, its PTR) has its own tick in the Sync DNS dialog. The commit sends the unticked ones as `skip_records` (`ip_id`, `record_type`, `zone_id`) and the API writes none of them, even when another row of the same address is ticked ([#2471](https://github.com/spatiumnorth/spatiumddi/issues/2471)). Records that already exist change only when ticked: `update_record_ids` names exactly the mismatched records to rewrite, and every other record of a synced address keeps its value, so an unticked hand-edited PTR survives its address's A being ticked ([#3081](https://github.com/spatiumnorth/spatiumddi/issues/3081)).

### 14.2 Zone ↔ Server Reconciliation

Catches drift between SpatiumDDI's DNS DB and the authoritative server's wire. Like pressing "Sync with Servers" on every group, on a timer, with one exception: a zone that is still to be created at its hosted provider, or was refused there because a live zone has its name, is left out, so nobody's zone is taken over unasked ([#7266](https://github.com/spatiumnorth/spatiumddi/issues/7266)). The zone's own **Sync with server** does take it over: it is managed from here from then on, and deleting it here then deletes it at the provider. It needs `write` on `dns_group`, as the group's button does. A refused zone that was not taken over is only deleted here. AXFR imports out-of-band edits, then any DB-only records are pushed back the way the server takes writes (RFC 2136, or WinRM for a Windows server with credentials). Additive only.

| Setting | Default | Description |
|---|---|---|
| `dns_pull_from_server_enabled` | off | Master toggle. |
| `dns_pull_from_server_interval_minutes` | 30 | Zone reads and record writes are heavier than a DB diff; a low cadence is usually wrong. |

Implementation: `app.tasks.dns_pull.auto_pull_dns_from_server`.

Both jobs have **Last Run** indicators in Settings so you can confirm they're firing.

## 15. Rules & constraints

Server-side validations that reject requests with a human-readable
error. Clients should display the response `detail` to the operator —
most of these feed the IPAM / DNS / DHCP UI error banners directly.

### Zones

- **Duplicate zone name inside a group/view.** `(group_id, view_id,
  name)` is a unique constraint; create/update returns `409` with
  *"A zone with that name already exists in this group/view."* in
  `backend/app/api/v1/dns/router.py`.
- **`zone_type` enum.** One of `primary` / `secondary` / `stub` /
  `forward`. Pydantic validator in
  `backend/app/api/v1/dns/router.py`.
- **`master_options` (#3568).** A secondary / stub zone's `masters` are
  `ip` or `ip@port`; `master_options` keys each one to an optional
  `{tsig_key, tls_hostname}`. `tsig_key` names an operator TSIG key of the
  zone's own group (the group's generated key is never offered); the
  transfer is signed with it, which is what a primary that requires TSIG (a
  Windows DC, an Infoblox grid, EfficientIP) needs. `tls_hostname` makes the
  transfer XFR-over-TLS (RFC 9103) and is the certificate name the primary
  must present; the port defaults to 853 unless the entry pins another, and
  an explicit `@53` stays plain DNS. The agent renders
  `primaries { ip port 853 key "k" tls <statement>; }` and one `tls`
  statement per distinct hostname (`ca-file` + `remote-hostname`, so the
  primary's certificate is verified). A key the bundle does not hold is left
  off with a warning rather than breaking the file. BIND9 groups only: the
  API refuses it on a group with a PowerDNS or Technitium server (PowerDNS
  signs transfers through zone metadata and has no XFR-over-TLS; the
  Technitium mapping is not verified). Needs BIND 9.18+ for `tls`. An agent
  older than this feature ignores the field and transfers as before.
  Editing `masters` drops the options of a primary that is no longer listed.
- **`color` enum.** Must be in `VALID_ZONE_COLORS` (`slate`, `red`,
  `amber`, `emerald`, `cyan`, `blue`, `violet`, `pink`). Free-form
  hex is deliberately not accepted so both themes stay legible.
  `backend/app/api/v1/dns/router.py`.
- **`notify_enabled` enum.** One of `yes` / `no` / `explicit` /
  `master-only`. `backend/app/api/v1/dns/router.py`.
- **Windows zone push-before-commit.** When a zone is created / deleted
  on a group that has an agentless `windows_dns` server with
  credentials, the WinRM push happens first — a WinRM failure rolls
  back the DB transaction and returns `502` so the operator never
  sees a SpatiumDDI zone that doesn't exist on the real DC.
  `backend/app/api/v1/dns/router.py`.

### Records

- **`record_type` enum.** Must be in `VALID_RECORD_TYPES` — A, AAAA,
  CNAME, MX, TXT, NS, PTR, SRV, CAA, TLSA, SSHFP, NAPTR, LOC, SVCB,
  HTTPS, DNAME, plus the PowerDNS-only ALIAS / LUA types.
  `backend/app/api/v1/dns/router.py`.
- **Record owner-name conformance (issue #597).** `DNSRecord.name` is
  validated against the **RFC 2181 §11** rule, *not* the RFC 1123 LDH host
  rule — deliberately looser, because the DNS protocol permits an
  underscore and RFC 1123 does not. That looseness is load-bearing: it is
  exactly what keeps `_acme-challenge` (SpatiumDDI's own ACME DNS-01
  client, #438), `_dmarc`, and `_443._tcp` SRV / TLSA owners legal. A naive
  RFC 1123 check here would have broken our own certificate issuance.
  Wildcards are accepted as a leftmost `*` label. What *is* rejected:
  whitespace, control characters (a raw newline can inject a second record
  into a zone-file line), the zone-file-dangerous punctuation
  (`;` `$` `(` `)` `"` `@` `\`), and a leading or trailing hyphen. Labels
  cap at 63 characters, the whole name at 253. `422` via
  `app.core.dns_names.validate_record_owner` at
  `backend/app/api/v1/dns/router.py:944` (create) / `:963` (update) — and
  the same validator on GSLB pool members at
  `backend/app/api/v1/dns/pool_router.py:140`. See §18.
- **No NS record at a wildcard name**
  ([#6098](https://github.com/spatiumnorth/spatiumddi/issues/6098)). `*` and
  `*.x` are refused for NS (422 on every record write path; an import skips the
  row and says so): a delegation cannot be a wildcard (RFC 4592), and BIND
  refuses the whole zone that holds one. A pull from a server leaves it out
  too. Every other record type is allowed at
  a wildcard. A row stored earlier is left out of the zone by the BIND9 agent
  and reported on the server (§18.2); it can be renamed or deleted.
- **Bare-name rdata targets.** The target of a CNAME / MX / NS / SRV / PTR /
  DNAME record is validated as an FQDN. `422` at
  `backend/app/api/v1/dns/router.py:1133`.
- **Zone-name FQDN validation (issue #597).** `DNSZone.name` goes through the
  FQDN rule — a dotted series of RFC 2181 labels, IDN-normalised to `xn--`
  A-labels, lower-cased, with the trailing root dot re-appended on the way
  into storage. Underscore labels are allowed (`_msdcs.example.com` is a real
  zone); wildcards are not. `422` via `app.core.dns_names.validate_fqdn` at
  `backend/app/api/v1/dns/router.py:785` (create) / `:832` (update). See §18.
- **Apex names past 253 characters (issue #3672).** A primary zone with no
  Primary NS is served with the placeholder name server `ns1.<zone>`, and
  with no Admin Email the mailbox `admin.<zone>`. A zone name of 250
  characters or more without a Primary NS, or 248 or more without an Admin
  Email, makes those longer than 253, so BIND refuses the zone. Add Zone,
  Edit Zone (when the name, type, Primary NS or Admin Email changes), the
  template create, the Copilot create and the importers refuse it with a
  `422` naming the field to set, via
  `app.services.dns.zone_apex.apex_name_length_error`.
- **Zone names near the file-name limit (issue #3672).** The BIND9 agent
  stores a zone as `<zone>.db`, with sidecars beside it (`.db.owned` for a
  dynamic zone, `.db.sha256` for an RPZ zone), and named opens its journal
  (`.db.jnl`, and with inline-signing `.db.signed.jnl`) every time it loads
  a primary zone, dynamic or not. A file name is capped at 255 bytes, and
  named refuses to load a zone whose journal it cannot name. So on BIND9 a
  primary or RPZ zone of 249 characters or more, a DNSSEC-signed zone of
  242 or more, and a dynamic zone of 247 or more cannot be served. Such a
  zone is held back on its own at render (reported with the reason, its
  stanza kept so named answers SERVFAIL for it rather than recursing),
  exactly as a zone `named-checkzone` refuses, and every other zone in the
  bundle applies. An RPZ zone with no room for its hash sidecar (246 to
  248 characters) is still served, just rendered on every apply. The
  control plane does not refuse these names: PowerDNS and the agentless
  drivers serve them. A DNSSEC-signed zone is held back from 215 characters
  (issue #3750): BIND cannot write the key files it names after the zone, so
  it would serve the zone unsigned with no key.

### Servers & server groups

- **Duplicate server-group name.** `409` in
  `backend/app/api/v1/dns/router.py`.
- **Duplicate server name within a group.** `(group_id, name)` is
  unique — same name is fine across different groups. `409` in
  `backend/app/api/v1/dns/router.py`.
- **`group_type` enum.** `VALID_GROUP_TYPES` —
  `backend/app/api/v1/dns/router.py`.
- **`driver` enum.** Must be one of the registered drivers
  (`VALID_DRIVERS`, derived from the driver registry — `bind9` /
  `powerdns` / `windows_dns` / the cloud + token-only providers, plus
  `stub_resolver` for tests). `422` in
  `backend/app/api/v1/dns/router.py`.
- **Windows credentials must be complete on first set.** Creating a
  `windows_dns` server with Path B credentials requires both
  `username` and `password`; an incomplete pair returns `400`. Later
  updates may include just one field.
  `backend/app/api/v1/dns/router.py`.

### ACLs & views

- **Duplicate ACL name within a group.** `(group_id, name)` unique.
  `409` in `backend/app/api/v1/dns/router.py`.
- **Duplicate view name within a group.** Same pattern. `409` in
  `backend/app/api/v1/dns/router.py`.

### Server options

Everything below is written into `named.conf` as is, so an invalid value
would make BIND refuse the whole group's config. Each is a `422` naming
the field and the offending element, from `validate_server_option` in
`backend/app/services/dns/named_conf_validation.py` (#1244). Only a value
that **changes** is checked: the options form sends every field on every
save, and a value stored before this check existed must not block an
unrelated edit.

- **Address-match-lists.** `allow_query`, `allow_query_cache`,
  `allow_recursion`, `allow_transfer`, `allow_notify`, `blackhole` and
  `rrl_exempt_clients` take addresses, CIDR prefixes, the built-ins
  (`any` / `none` / `localhost` / `localnets`), `key <name>` and ACL names,
  each optionally negated with `!`. A key or ACL name must be defined in the
  group. Same gate as a view's `match_clients` (#876).
- **`also_notify`.** `<ip> [port <n>] [key <name>]` per entry. Not an
  address-match-list: it names servers to NOTIFY, so a prefix, a negation or
  an ACL name is refused.
- **`forwarders`.** `<ip>` or `<ip>@<port>`.
- **`forward_policy` enum.** `first` or `only`.
- **`dnssec_validation` enum.** `auto`, `yes`, or `no`.
- **`notify_enabled` enum.** `yes`, `no`, `explicit`, `master-only` or
  `primary-only`.
- **`query_log_channel` / `query_log_file`.** Fixed: the channel is
  `file` at `/var/log/named/queries.log`, the file the agent's query-log
  shipper tails (and the DNS Queries tab reads). Any other channel or path
  is refused with a 422 (#2265), since it would silently empty that tab.
- **`query_log_severity`.** `info`, `dynamic`, `debug` or `debug <level>`.
  named logs queries at `info`, so `notice` and quieter would drop every
  line and are refused. `query_log_print_category` / `_print_severity`
  are honoured; `query_log_print_time` must stay on (the shipper reads the
  timestamp).
- **Paths.** `query_log_file` must be absolute, with no `.` or `..`
  segment, using only letters, digits, `.`, `_`, `-` and `/`: the path sits
  inside `"…"` in `named.conf`.

A zone also takes two BIND-only options (#3582), both null by default, which
leave the zone's `zone { … }` statement exactly as it was:

- **`check_names`** (`fail` / `warn` / `ignore`) renders `check-names` and is the
  mode the agent runs `named-checkzone -k` with, so validation matches what named
  will do. `warn` and `ignore` also stop the record API refusing a host name
  BIND's default `fail` would (an underscore in an A record). Use it for zones
  imported with names that break RFC 952 / 1123.
- **`max_records_per_type`** renders `max-records-per-type`. BIND 9.20 defaults it
  to 100 and does not load a zone with more records of one type at one name; the
  zone then answers SERVFAIL. `named-checkzone` does not apply the limit. The
  effective limit is the zone's value, else 100; `0` means no limit. It is counted
  per view, and only in a group with a BIND9 server (or no server yet).

**The settings and the stored records have to agree**, because named keeps serving
a zone it has loaded and only refuses it at its next start. So:

- A zone edit that **tightens** either setting (`check_names` back to `fail` from
  `warn` / `ignore`, or a lower limit, including clearing a raised one) answers
  422 with the first records or names in the way and how many there are. Fix or
  delete those records first. An edit that leaves the settings as they are is
  never held up.
- Writes that would break the current settings are refused (422): record create,
  bulk create, rename, view move, scheduled changes, the Copilot, template apply,
  delegation, zone-file and spreadsheet import into a zone, IPAM addresses and
  aliases, and a zone move that would merge views past the limit.
- A **Trash restore** of a record its zone would no longer load is a conflict
  (409); a batch restore with `skip_conflicts` takes what fits. A zone restored
  whole keeps the settings it was deleted with.
- Writers that ask nobody **leave the record out** and log it: DDNS and other
  background IPAM syncs, DNS pool members past the limit (audited as a skipped
  render), and the server importers (listed under skipped; raise the limit, then
  import the zone file into the zone).
- Not guarded: records written by the Tailscale, NetBird and Kubernetes mirrors,
  and ACME challenges. The agent holds back a zone whose new file is over the
  limit and keeps serving the last good copy. A restored backup is taken as it is.
- A record added by a **signed update** (RFC 2136) reaches the control plane only
  when the agent next reads the zone back, so a setting tightened in between is
  accepted. The agent counts those records too. It holds the zone back, says so in
  the server's config status, and keeps both the last good copy and the setting it
  loaded under until the records fit the new one.

The agent also re-checks a zone whose setting was tightened while its file stayed
the same, and reports it as held back, so the mismatch shows before a restart.

Both are refused on a group that holds a non-BIND9 server.

A zone's own `allow_query`, `allow_transfer`, `also_notify` and
`notify_enabled` go through the same checks on zone create and update (#1316),
with the same only-changed-values rule on update. They render into the zone's
`zone { … }` statement, so a bad value there stops the whole group converging
just as a bad server option does. A zone's `forwarders` are not checked this
way: a Technitium forward zone may carry a hostname or DoH URL there.

## 16. Multi-group / split-horizon publishing at the IPAM layer (issue #25)

Distinct from §2's DNS Views (which split horizons at the
recursive-resolver layer): #25 lets one address be published in more
than one zone, for example an internal zone and a public one. The extra
zones are picked per address; nothing is published to them on its own.

**Where an address is published.** In its forward zone, and in each zone
listed in its `extra_zone_ids`. Nothing else: `dns_additional_zone_ids`
on a space, block or subnet only says which zones the dialogs offer
beside the primary one.

**The flag.** `Subnet.dns_split_horizon`, set in Edit Subnet, makes
Allocate IP offer a second picker, "Also publish in (extra zones)",
when more than one zone is available. Nothing is ticked to begin with.
Only the subnet's own flag counts: a block stores a `dns_split_horizon`
of its own, but nothing reads it and it is not inherited.

**Setting the extra zones.** Through that picker, or `extra_zone_ids` on
the address create and update API. Populate from DNS also records the
further zones in which it finds an address's records. There is no
per-record override: one record type cannot be left out of one zone.

**DHCP leases and requests.** A DDNS lease and an address created through
the request portal get no extra zones of their own, so they are published
in the one forward zone. An address that already has `extra_zone_ids`
keeps them.

**DNS zone "None" and extra zones.** An address with no zone is published
nowhere, so `dns_zone_id: ""` with `extra_zone_ids` is a 422 and Allocate IP does
not offer the extra zones beside None (#6879).

---

## 17. GSLB pools (health-checked) + geo / topology-aware steering (issue #530)

DNS **pools** (GSLB-lite) map one DNS name (e.g. `www` →
`www.example.com`) to a set of A / AAAA target IPs and flip each
target in / out of the served record set based on a periodic health
check. Members render as regular `DNSRecord` rows (one per healthy +
enabled member, carrying `pool_member_id`; a **disabled pool renders
nothing**, and editing a pool's `enabled` or `ttl` reconciles at once
rather than at the next health-check tick; a TTL change ships as one
whole-RRset update so no driver drops a sibling member) so BIND9 / PowerDNS /
Technitium / Windows DNS render unchanged. Config lives on `DNSPool` +
`DNSPoolMember`; the reconciler is `app.services.dns.pool_apply`.

A pool's DNS name must live in a **forward** zone. Reverse
(`in-addr.arpa` / `ip6.arpa`) zones are filtered out of the zone
picker and rejected server-side by the pool-create endpoint
(`pool_router.py` returns `400` on a `kind == "reverse"` zone),
because a pool member renders A / AAAA records and a reverse zone
holds only PTRs.

> **This is not a load balancer.** DNS is cached client-side, so a
> member dropping out doesn't take effect until the pool `ttl`
> expires — clients may keep hitting a dead / distant box for up to
> `ttl` seconds. Keep the TTL short (default 30 s, or 60 s where a
> provider asks for it, below). See the **TTL-race caveat** below.

**A hosted provider's lowest TTL
([#7074](https://github.com/spatiumnorth/spatiumddi/issues/7074)).** A
pool's records are written by the health check, so the TTL is checked when
the pool is made or its TTL changed, against every server of the group:

| Provider | Lowest TTL a pool can have |
| --- | --- |
| Hetzner | 60 (less is refused, 422) |
| Cloudflare | 30 is accepted for Enterprise zones; every other plan takes 60 or more and refuses the records |
| DigitalOcean | 30 |

A pool made without a TTL gets 30, or 60 when the group has a Cloudflare or
Hetzner server. A pool stored with a TTL its provider refuses keeps its
members and can still be edited; the pool shows `ttl_warning` until the TTL
is raised, and it publishes then. A member the provider did not take reads
`publish_error` with the provider's words and is not counted as live.

**Pools fail open on a stopped health checker
([#2312](https://github.com/spatiumnorth/spatiumddi/issues/2312)).** A
member renders while it is enabled and its last verdict is `healthy`; the
verdict has no expiry. If the health-check task stops running (the `dns`
queue backed up, a worker down), a member that last checked healthy keeps
being answered even if it has since died, because withdrawing every member
would be an outage of its own. This is deliberate and unchanged. What is
added is visibility: a verdict older than 3 x the pool's check interval
(the task's floor of 30 s applies) is **stale**. The members table shows
`stale · 4h ago` instead of a bare time, the API reports `check_stale` and
`check_age_seconds` per member, and the default-on `dns_pool_health_stale`
alert (warning, one event per pool) fires and resolves when the pool is
checked again. Disabled pools and members are not checked on purpose and
never count as stale. Every alert rule is evaluated by the Celery worker, so a stopped worker stops the health checks AND this alert; a stopped worker is reported by the platform health components `celery-workers` / `celery-beat` instead.

### 17.1 Serving scope — steering one name to the nearest datacenter

By default every client gets the same healthy rrset. **Geo steering**
(issue #530) adds client-location awareness so one name resolves to
the nearest datacenter. Each pool member carries an optional
**serving scope**:

* `serving_cidrs` — a JSONB list of client CIDRs (`203.0.113.0/24`,
  `10.1.0.0/16`, …).
* `site_id` — an optional FK to a Network → **Site**. The site's
  linked subnets (`subnet.site_id`) contribute their CIDRs to the
  member's scope. `ON DELETE SET NULL` — deleting the Site just drops
  the association.

The two sources are **UNIONed**. A member with an empty scope
(`serving_cidrs == []` and `site_id IS NULL`) is a **default** target
served to everyone (the historical behaviour). A member with a scope
is served **only** to clients whose resolver source IP falls inside
that scope.

Result: a client from CIDR X resolves to `{geo members scoped to X} ∪
{default members}`; a client matching no geo scope resolves to
`{default members}`. Health-check gating composes cleanly — an
unhealthy member is never advertised regardless of scope.

**No-blackhole guarantee.** A pool where *every* member is geo-scoped
(the "each site serves its own region, no global fallback" config) has
no default members, so a client matching no geo CIDR would otherwise get
NODATA for a name that has healthy targets. To prevent that, an all-geo
pool's members are also served as a **union fallback** into the non-geo
views (operator views + the `spatium-geo-default` catch-all) — so an
unmatched client resolves to the union of all healthy members instead of
an empty rrset. A pool that has at least one default member keeps the
strict behaviour (geo members only in their geo view).

### 17.2 Rendering — synthesized BIND9 geo views

The mechanism is a BIND9 `view { match-clients … }` block: a "geo
view" == a view with a client-subnet match list. At ConfigBundle-build
time (`app.services.dns.pool_geo`) the control plane:

1. resolves each member's scope, groups members by distinct scope, and
   synthesizes one geo view per scope (`spatium-geo-1 …
   spatium-geo-N`, `match-clients` = the scope's CIDRs), ordered
   **before** any operator-defined split-horizon views (§2). BIND
   evaluates `view` blocks top-to-bottom, first-match-wins, so a
   geo-CIDR client must reach its geo view *before* a broad operator
   view (an `internal` view matching `10.0.0.0/8`, or any `any`/empty
   match) swallows the query and strips the geo member. Geo scopes are
   the more-specific match, so geo-first is most-specific-first in the
   common case (caveat: a narrow operator view — e.g. a `/32` mgmt host
   — that a broader geo view would shadow; split the geo scope if that
   bites);
2. appends a catch-all `spatium-geo-default` view (`match-clients {
   any; }`) **last**, so a client matching no specific geo view *and*
   no operator view still resolves;
3. scopes each geo-member's record into its own geo view, while
   default members (and every non-pool record) render as **shared**
   records visible in every view — reusing the same per-view record
   routing as the split-horizon path (`DNSRecord.view_id IS NULL` =
   shared). An all-geo pool's members are additionally rendered into
   the non-geo views as the no-blackhole union fallback (§17.1).

**Blocking lists in geo views (#6081).** A geo view and the catch-all
apply the **group's** lists, with their exceptions, sinkhole addresses and
hit logging. They do not apply a list scoped to an operator view, for the
same reason they serve none of that view's records: they are not that view.
Because geo views come first, a client that is inside a pool member's client
range *and* matches an operator view lands in the geo view, so it gets
neither that view's records nor that view's own lists. Assign a list to the
whole group if it must reach those clients, or keep the pool's ranges from
overlapping the view's.

Each geo view and the catch-all loads its own copy of the group's lists
(BIND cannot share a response-policy zone between views), about 1.1 kB per
blocked name per view (§8.0). N distinct serving scopes mean N + 1 such
copies beside the operator views' own. Size the DNS pod for them; the
group's memory warning counts them.

No `DNSView` / `DNSAcl` rows are persisted — geo views are a pure
render-time concern, kept out of the operator-managed split-horizon
view catalog so the two features don't collide in the admin UI. Geo
steering forces views mode on even for a group with no operator views;
the incremental RFC 2136 path can't target a view, so with geo active
the whole group re-renders view-correctly on each change (same as
split-horizon).

The Pools tab member editor exposes both scope inputs (client CIDRs +
Site picker) per member; scoped members show a `geo` chip. The
`list_dns_pools` MCP tool surfaces `serving_cidrs` + `site_id` on each
member so the Operator Copilot can answer "which datacenter does the
EU client get for www?".

### 17.3 Source-IP semantics (v1) and the ECS stretch goal

v1 keys purely on the **resolver source IP** — the address BIND sees
the query arriving from. When a recursive resolver sits between the
end client and the authoritative server (the common public-internet
case), that source IP is the *resolver's*, not the end client's, so
steering follows the resolver's location.

**EDNS Client Subnet (ECS, RFC 7871) is the future accuracy
improvement** and is deliberately **not implemented** in v1: it
carries a prefix of the real client's address so the authoritative
server can steer on the client rather than the resolver. Wiring it
needs `match-clients` driven off the ECS option rather than the
TCP/UDP source address, and is tracked as a stretch goal.

### 17.4 TTL-race caveat

As with all DNS-based steering, geo steering is subject to the pool
TTL cache window: a client that already cached an answer keeps using
it until the TTL expires, even after it crosses into a different geo
scope (e.g. a roaming laptop that moves between sites). Keep the pool
TTL short. This is the same caveat as the base pool feature — DNS
steering is a coarse, cache-bounded mechanism, not a per-request load
balancer.

## 18. DNS-name conformance (issue #597)

**There is no single "valid DNS name" rule.** The correct rule depends on
what the field *is* — a host name, a DNS record owner, and an FQDN are
three different grammars, and applying the strictest one everywhere breaks
legitimate DNS. `backend/app/core/dns_names.py` is the single place that
decides; nothing else hand-rolls a name regex.

| Context | Rule | Where |
|---|---|---|
| **Host names** — `IPAddress.hostname`, a DHCP reservation hostname | RFC 952 + RFC 1123 §2.1 **LDH**: letters, digits, hyphens; no leading / trailing hyphen. Internationalized input is normalised to its IDNA **A-label** (`xn--`) form rather than rejected. | `validate_hostname` / `validate_host_label` |
| **DNS record owners** — `DNSRecord.name` | RFC 2181 §11: LDH **plus underscore**, plus a leftmost `*` wildcard. | `validate_record_owner` / `validate_dns_label` |
| **FQDNs** — `DNSZone.name`, the DHCP `domain-name` / `domain-search` options | A dotted series of RFC 2181 labels (underscore allowed, wildcards not). | `validate_fqdn` |
| **Rdata targets** — the name a CNAME, DNAME, NS, PTR, ALIAS, MX, SRV, NAPTR, SVCB or HTTPS record points at | As FQDNs for CNAME / DNAME / NS / PTR / ALIAS; readable rdata for the rest. A letter outside ASCII is stored as `xn--`. | `record_value_error` + `dns_form_target` |

The record-owner rule is deliberately the **looser** one. RFC 1123 forbids
an underscore; the DNS protocol does not — and `_acme-challenge`,
`_dmarc`, and `_443._tcp` SRV / TLSA owners all need it. Applying the host
rule to record owners would have broken SpatiumDDI's **own** ACME DNS-01
client (#438), which writes `_acme-challenge` TXT records into managed
zones to prove domain control. Underscore support here is a correctness
requirement, not a leniency.

Every `validate_*` helper both **rejects and canonicalises**: it raises
`ValueError` with an operator-facing message on a bad value, and returns
the *normalised* (IDNA-encoded, lower-cased, root-dot-stripped) value on
success — so a Pydantic `field_validator` does both in one pass. Common
caps across all three rules: label ≤ **63** characters, whole name ≤ **253**.

A record's target is the exception to the canonical form (#6749). It goes
through `dns_form_target`, which only converts the labels that hold a letter
outside ASCII (IDNA2008 with UTS 46). ASCII labels keep their case, and the
final dot stays as typed, because a target without one is relative to the zone.

An MX or SRV value may also arrive with its numbers in it
(`10 mail.example.com.`). They are moved to `priority` / `weight` / `port` on
save (#6797), and they win over a field that says otherwise, as BIND9 served
such a value. A row stored before that is not rewritten; Export and the drivers
read it the same way, so the numbers go out once.

### 18.1 Validate on write — never auto-mutate

**The validators run on write only. Existing rows are never rewritten.**
Silently mutating an operator's stored name would be a worse failure than
leaving it alone — so a non-conforming legacy row stays exactly as it is
until someone edits it deliberately. §18.3 is how you find them.

A record target stored with such a letter before #6749 is not rewritten
either, but it is served right: the DNS agent converts it when it writes a
zone (`spatium_dns_agent/dns_form.py`, the same standard as the API), and the
control plane converts it for the agentless drivers, Export, Drift and Sync.
Saving the record stores the `xn--` form. §18.3 does not look at targets.

The one place a bad name must *not* raise is the **DHCP lease path**. A
client-supplied hostname arriving off the wire (option 12 on a DISCOVER, a
lease event, a Windows lease pull) goes through the **non-raising**
`sanitize_hostname` instead, which folds it into a safe multi-label LDH
form (or `""` if nothing usable is left). A malformed hostname must never
drop a lease. Call sites: `backend/app/api/v1/dhcp/agents.py:166` and
`backend/app/services/dhcp/pull_leases.py:178`.

### 18.2 Defense in depth at the render boundary

The BIND9, PowerDNS and Technitium drivers run **every** rendered name and
rdata value through `strip_control_chars` before it reaches a zone-file
master line or the daemon's REST API (`backend/app/drivers/dns/bind9.py:71`
/ `powerdns.py:117` / `technitium.py:117`). A raw newline is the one
character that can inject a *second* record into a zone-file line, and no
legitimate name or rdata ever contains a control byte. This catches values
that never passed a field validator — an importer row, a legacy row, a
future code path — so they still cannot break out of their own record.
Spaces and quotes are left intact, so structured rdata (CAA / LOC / NAPTR /
SVCB) renders unharmed.

Those are the control-plane drivers. The zone file an agent-managed BIND9
server actually loads is written by the **agent**
(`agent/dns/spatium_dns_agent/drivers/bind9.py`, `_write_zone_file`), which
does not strip: a record whose owner is blank or contains whitespace or a
control character, or whose value contains a newline or other control
character, is **left out** and reported through the partial-apply channel,
like a record whose rdata does not parse (#2510). So is an NS record at a
wildcard name (#6098), which BIND would refuse the whole zone over. Stripping would publish a
different record than the one stored; a blank owner in particular renders a
line that starts with whitespace, which BIND reads as another record at the
previous owner.

Every path that publishes applies the same field rules before that point:
the REST record endpoints, the IPAM → DNS sync (a hostname that is not a
legal owner is published nowhere, and what an earlier name published is
retracted), DHCP reservations (a whitespace-only hostname is stored as no
hostname), and the operation layer behind the requests portal and the
Copilot, which shares `app.core.dns_names.record_value_error` with REST.

A blank or whitespace-only hostname on a stored row means the address
publishes nothing. Every path that meets one retracts the address's own
auto-generated A / AAAA and PTR through the record-op queue: the sync on its
strict paths (Sync DNS commit, the scheduled auto-sync) as well as its
background ones, and a DHCP reservation update. A DHCP lease is different: lease
ingest reads a blank or omitted hostname as "no name sent" and keeps the
address's earlier name, so a client that stops sending option 12 does not lose
its records. The drift check reports those
records as stale (`no-hostname`) rather than as an update to a blank owner,
and the scheduled auto-sync deletes them even with
`dns_auto_sync_delete_stale` off. The address's aliases are left to that
setting.

### 18.3 Auditing existing rows

`GET /api/v1/diagnostics/name-conformance` (**superadmin**, read-only,
mutates nothing) scans the live database for names today's validators would
reject and reports them by category:

| Category | Rows scanned | Rule applied |
|---|---|---|
| `ipam_hostname` | `IPAddress.hostname` (integration-owned rows excluded — an external mirror owns those names and the operator can't fix them here) | host |
| `dns_record_name` | `DNSRecord.name` | record owner |
| `dns_zone_name` | `DNSZone.name` | FQDN |
| `dhcp_static_hostname` | `DHCPStaticAssignment.hostname` | host |

Each category returns an exact `total` plus up to 100 examples
(`id` + `value` + the validator's own rejection `reason`), and a
`scanned_capped` flag when the per-category 200 000-row scan ceiling bit.
Implementation: `backend/app/services/dns_names_report.py`.

The same report is exposed to the Operator Copilot as the read-only
`find_nonconforming_names` MCP tool (default-enabled, superadmin-gated) —
*"which hostnames aren't valid DNS names?"* / *"do we have any records that
would break a zone file?"*.

## 19. Dynamic-update (RFC 2136) ACLs on zones (issue #641)

Operators can authorize **third-party dynamic-DNS writers** — an AD
domain controller, a DHCP server registering A/PTR — to update a managed
zone over RFC 2136, identified **by TSIG key** or **by source IP/CIDR**.
This is distinct from (and layered on top of) SpatiumDDI's own internal
loopback writes: the agent always keeps its group-key `allow-update` grant
so control-plane record ops keep flowing.

### 19.1 Data model

- `DNSZone.dynamic_update_enabled` (bool, default false) — the master
  gate. Off ⇒ only the internal loopback writer is authorized (today's
  behaviour). That is BIND9 and PowerDNS: a Windows DNS zone keeps its own
  setting, which the domain's computers use, until it is told to refuse every
  update (`windows_updates: "refuse_all"`, the dialog's box unticked). The
  dialog shows the server's setting (§19.2, #7389).
- `dns_zone_update_acl` — one row per authorized writer, ordered by `seq`
  (first-match). Each row identifies a writer by *either* `tsig_key_id`
  (FK → `dns_tsig_key`) *or* `ip_cidr`; a `CHECK (num_nonnulls(...) = 1)`
  enforces exactly one. `action` / `name_scope` / `name_pattern` /
  `record_types` drive the fine-grained BIND9 `update-policy` path (P2).

Secrets never surface: a TSIG entry references a key by id/name, and the
Fernet-encrypted secret is resolved to a *name* only when the ACL renders
into the config bundle. API responses expose `tsig_key_name`, never the
secret.

### 19.2 Driver capability model

Backends differ in what they can express, so the driver ABC carries a
`DynamicUpdateCaps` descriptor (`supports_ip_acl`, `supports_tsig_acl`,
`supports_name_scoping`, `supports_per_type`, `coarse_enum_only`). The API
consults it **before** accepting an ACL:

| Backend | ip | tsig | name-scope | per-type | notes |
|---|---|---|---|---|---|
| **BIND9** | ✅ | ✅ | ✅ | ✅ | coarse `allow-update` + fine `update-policy` |
| **PowerDNS** | ✅ | ✅ | ⬜ | ⬜ | coarse per-zone metadata (`ALLOW-DNSUPDATE-FROM` / `TSIG-ALLOW-DNSUPDATE`). IP grants or TSIG grants, not both in one ACL: PowerDNS would require the address **and** the key, so the mix is a 422 (#4569) |
| **Windows DNS** | ⚠️ | ✅ | ⬜ | ⬜ | coarse zone enum (`None` / `Secure` / `NonsecureAndSecure`); an IP entry → `NonsecureAndSecure` + loud warning |
| **Route53 / Azure / Cloudflare / Google** | ⬜ | ⬜ | ⬜ | ⬜ | no RFC 2136 → 422 `DYNAMIC_UPDATE_UNSUPPORTED` |

An entry the group's driver can't honour is rejected (422); a
lossy-but-accepted mapping comes back as a `warnings[]` entry (e.g. an IP
entry is UDP-spoofable → recommend TSIG).

### 19.3 API

- `GET /dns/groups/{gid}/dynamic-update-caps` — what the group's driver(s)
  can express (the UI greys unsupported controls; `supported=false` ⇒ the
  whole feature 422s).
- `GET /dns/groups/{gid}/zones/{zid}/update-acl` — the current ACL +
  `dynamic_update_enabled` + resolved `tsig_key_name`s + standing warnings +
  an opaque `version` (hash of the stored flag and ordered entries).
- `PUT /dns/groups/{gid}/zones/{zid}/update-acl` — full ordered replace
  (optionally flips `dynamic_update_enabled` in the same call, and for Windows
  DNS takes `windows_updates`: `allow` or `refuse_all`). Superadmin;
  every mutation is audited; validation runs the driver capability gate.
  Send the `version` you read as `expected_version`: if the stored ACL has
  changed since, the call answers 409 (`ACL_VERSION_CONFLICT`) and changes
  nothing. `expected_version` is optional — omit it and the replace is
  unconditional, as before. The response carries the new `version`. Every
  ACL replace is serialised per zone, so the check and the write are one
  step. The MCP `propose_set_zone_update_acl` pins the version current when
  it is proposed, and Apply refuses if the ACL has changed since.

All three gate behind the default-on `dns.dynamic_update_acl` feature
module. MCP: `find_zone_update_acls` (read, default-on) +
`propose_set_zone_update_acl` (write, preview/apply, **default-off** —
security-sensitive).

### 19.4 Rendering (BIND9)

The renderer picks **one** clause per zone by what the ACL needs:

- **Coarse (P1)** — all grants are unscoped, all-type, no `deny`: a single
  `allow-update` address-match-list mixing IP + TSIG:

  ```
  allow-update { 10.0.0.0/24; key "dc01-ddns."; };
  ```

- **Fine-grained (P2)** — any grant carries a `name_scope`, a `record_types`
  restriction, or is a `deny`: a BIND `update-policy` block (TSIG-identity
  only — IP entries are rejected at validation, since update-policy can't
  match on source IP):

  ```
  update-policy {
      grant spatium-loop. zonesub ANY;                   # internal loopback
      grant dc01-ddns. subdomain wks.example.com. A AAAA;
      grant dhcp01-ddns. zonesub PTR;
      deny  dc01-ddns. name _locked.example.com.;
  };
  ```

  `name_scope` maps to the ruletype (`zonesub` / `subdomain` / `name` /
  `wildcard` / `self` / `selfsub` / `selfwild`); a name is required for
  `subdomain`, `name`, `wildcard` and `self`. `record_types`
  becomes the trailing type list (omitted ⇒ BIND's standard set).

  `selfsub` and `selfwild` (#3582) match on the signing key's own name, which
  must sit inside the zone: `selfsub` lets the key update that name and
  everything under it, `selfwild` everything under it but not the name itself
  (checked against a live BIND 9.20 with `nsupdate`). They take no name. BIND
  ignores the rule's name field for the `self` family and refuses one that is
  not the identity, so the renderer always writes `.`. `tcp-self`, `6to4-self`
  and `external` are deliberately not offered: the first two trust a TCP source
  address and `external` needs a separate authorisation daemon.

Either way the internal loopback grant is always kept so control-plane
record ops keep flowing, and every TSIG key in the bundle renders a
`key { … }` block (previously only the group loopback key did) so an
operator key referenced in a clause is always defined.

### 19.5 Drift — ingest-back (Alt.1)

A dynamic zone accepts records the control plane didn't create; those live
only in the daemon and would be dropped on a full re-render (cold
boot, from-scratch re-seed). The agent closes the loop: the BIND9 agent AXFRs
each dynamic zone from loopback (signed with the group loopback key — the
zone stanza grants `allow-transfer { key … }` for exactly this, nothing is
opened to the network) and POSTs the live record set to
`POST /dns/agents/ingested-records`. The control plane mirrors any record
it doesn't already manage as an ordinary `DNSRecord` stamped
`import_source="ddns_external"`, so externally-injected records become
UI/IPAM-visible and survive a re-render.

The PowerDNS agent runs the same loop (issue #1524) reading each dynamic
zone back over the loopback REST API (`GET /zones/{zone}`, with the API key
the driver manages) instead of an AXFR. Before that, the loop ran for BIND9
only: RFC 2136 records written to a PowerDNS zone never appeared in
SpatiumDDI, and an external value sharing a `(name, record_type)` with a
managed rrset was silently REPLACEd away by the next reconcile.

**Split-horizon: a report is filed under the view it read.** With views,
one zone name can be one zone row per view, each with its own records, and
BIND answers a transfer from the first view whose `match-clients` take it.
So a loopback transfer signed with the group key reads whichever view
admits the loopback address. The BIND9 agent therefore reads each view's
copy with that view's own transfer key (the key from #920 that selects
exactly one view) and names the view in the report. The control plane files
it under the zone row the control plane itself reads from that view (the
same rule drift and Sync with servers use); a shared zone rendered into
several views is filed only from its first operator view, so the views'
copies do not take turns rewriting its mirror rows. A report that names no
view (an older agent, PowerDNS, or a group whose views carry no transfer
key) is filed only when the group holds a single row of that name. In every
other case nothing is filed and the endpoint answers
`skipped: view_ambiguous` or `view_not_read`: the control plane never
guesses a view, because a guess mirrors one view's records into another
view's zone, where that view's clients are answered them.

**A learned record keeps the view it was written in.** A zone rendered into
several views loads one copy per view, and an RFC 2136 update lands in one
of them. A record learned from a report that names its view is stored scoped
to that view, so it renders into that view's copy only rather than into every
view's. A zone rendered into a single view, or a group with no views, keeps
learned records unscoped. A learned record's view never changes which views
the zone itself renders into, and a report from one view never matches or
removes a record learned in another. A report that names no view (an agent
built before the field) stores unscoped records as before, and the control
plane logs `dns_ingest_report_without_view` (once per server and zone, then at
debug) when the zone is in more than one view. Learned records stored unscoped
before this change stay unscoped. A learned record keeps its view when the
zone later stops rendering into that view: it is then served nowhere, is not
removed by reports from the zone's other views, and is listed (blocking the
delete) when that view is deleted, until an operator removes it.

**Conflict rule: control-plane-managed names win.** An incoming record
whose `(name, record_type)` collides with a managed row is skipped; only
external-only names are mirrored. Zone-management + DNSSEC RRs (SOA, apex
NS, RRSIG/NSEC*/DNSKEY/CDS/CDNSKEY, private-type 65534) are never ingested.

**A re-render keeps what named holds (#2850, BIND9).** The mirror protects a
record only once it exists and the agent has fetched a bundle carrying it,
which is at least one sweep after the update. Every agent start renders each
zone from the cached bundle, and every structural apply re-renders it, and the
swap sets named's own zone file and its journal aside. So before the swap the
BIND9 agent reads each dynamic zone back as named would load it (its file with
the journal applied, `named-compilezone -j`; on a running named, after the
freeze that writes the zone out) and appends to the staged file every RRset
the control plane does not account for. "Accounts for" means the render has
that name and type (its copy wins, as in the conflict rule above), or the
control plane once shipped it to this server and has stopped: each dynamic
zone's file has a `<zone>.db.owned` sidecar listing what the render wrote,
which applied record ops then update. That second half is what keeps a record
the control plane deleted while the agent was down from coming back. A power
cut or a full disk can leave that list ending in half a line (or empty, or in
NUL bytes). The next record op marks it before adding its own line, and the
next render reads it as damaged: it takes the list's whole lines on top of the
previous render's records, and where named has rewritten the zone file and the
list has lost even its SOA line, it carries nothing back
(`bind9_owned_sidecar_damaged`, #6445). The one record whose own line was cut
short is not in those lines: if the control plane never sends it again and
later deletes it in a full write, it is carried as a third party's. A name
the render holds a CNAME for, or a third-party CNAME at a name the render
uses, is left out and logged (`bind9_dynamic_records_not_carried`). The
agent fails closed. If `named-checkzone` refuses the merge, if named's copy
cannot be read back, or if a running named refuses to freeze a zone it still
serves, the zone is held back on named's own copy (#1403) rather than losing
the records. A zone file the checker reads and refuses is the exception:
named cannot load it either, so the render replaces it, as it did before
#2850, and `bind9_dynamic_records_lost` names the zone whose RFC 2136 records
went with it. A zone whose live file is still exactly a render, with no
journal, is not read back.

**A refused zone keeps its journal too (#6147).** A zone whose new file
`named-checkzone` refuses stays on its last good copy (#1403), and that copy is
the zone file together with the journal beside it, where the newest records
wait until named writes the file. On a running named the journal is linked
next to the kept file. At a start the agent writes out the file with the
journal applied, which is what named would have loaded. A journal that does not
fit its file is left out, because named does not load a zone over one. With no
room to stage the kept copy it goes in by hard link, and where that fails too
the apply fails with nothing changed. This holds for every primary zone, dynamic
or not.

**An apex NS with no address (#6242).** BIND will not load a zone whose apex NS
names a host inside it with no A or AAAA record (a CNAME does not count; a
wildcard or a delegation does, as in named), and refuses a dynamic update that
would leave one, including the removal of the last address. The control plane
accepts the write, since the address may be the next record added, and says so:
`zone_warning` on record create, update, bulk create, bulk delete, template
apply and zone-file / spreadsheet import, a warning on a server-import preview
and on a Copilot apply. A single record delete answers 204 with no body, so it
is reported on the zone page. The zone page says whether the zone is served from
its last good copy, was never loaded, or is served as before the refused
change, and lists the changes each server has not taken (the zone's
`server-state`, `refused_changes` and `held`). `refused_changes` names records,
so it is empty for a caller without `read` on `dns_record`, and `held` is
`unknown` where a server's report was cut short before naming the zone. Adding
the address queues an apex NS that was answered with an error again, so it is
published without another edit. A refused removal of an address is not queued
again if the NS record is removed instead, and once it has failed for good the
zone page does not list it: the server answers the old address until its next
full render. Only BIND9 groups: other engines accept the zone.

**A mirror the third party deleted stays deleted.** The reverse also happens
inside that window: a third party deletes a record the ingest has already
mirrored, and the mirror row stays in the bundle until the next sweep reports
the zone without it. Rendered over named's copy at a start, the record was
served again, the next sweep read it back off named, and the row was never
swept. So the bundle marks each mirror row `learned`, and for a learned RRset
named's copy wins: one named no longer holds, and is known to have held, is
left out of the staged file (`bind9_deleted_mirrors_withdrawn`) and dropped
from the `.owned` sidecar, and the next sweep then removes the row. "Known to
have held" is this agent's last ingest sweep having read it (kept in
`ingest-seen/<zone>.keys` under the agent's state directory; not consulted for
a zone in views, since a sweep reads one view) or the agent having shipped it
here (`.owned`). A learned record named never held is one a peer server
learned, on its way here, and is rendered as before; a managed record is
never withdrawn, and keeps "the render wins". Same unit as above: a value
deleted from an RRset that keeps others comes back from the mirror.

Two costs of failing closed. A zone whose read-back times out is held, and on
every later apply it spends up to the 300 s checker timeout reading the zone
back while the zone is frozen. And a zone an operator has frozen with `rndc
freeze` refuses the agent's own freeze, so the first apply holds that zone
back, and the reload's thaw then clears the operator's freeze.

**A start does not move a serial backwards (#2864, BIND9).** With named
stopped, nothing freezes the zone, and the render carries the control plane's
`last_serial`. If named had served a later serial (because an RFC 2136 update or an
earlier apply moved it), the agent reads it from the previous zone file and its
journal, and from the signed copy for an inline-signed zone. The zone keeps
that serial if its data is unchanged, and serves one past it otherwise, the
same rule a running named's freeze applies. A secondary that already holds the
higher serial keeps transferring. A serial that cannot be read leaves the
render's. Where only the serial differs between the next render and the file
named loaded, the agent keeps the file's serial, so a zone nothing changed in
is not reloaded at every later apply (#6140).

As with the ingest's own rule, the RRset is the unit. A third party's apex NS
record is not carried, and neither is an extra value at a name and type the
control plane manages. Records are carried per zone and per view, so renaming
a view loses its zones' third-party records.

**Audit.** Every batch that adds or removes mirror records writes one
`dns.record.external_ingest` audit row on the zone (not one per record, so
a churning writer cannot flood the log): the added records in `new_value`,
the removed ones in `old_value`, with counts and the posting server, names
capped at 50 per batch. Mirror rows are hard-deleted when the writer
withdraws them, since a restorable copy of a record the writer removed
would be wrong; the audit row is the history. The agent never ships an
empty set after a failed AXFR, so an empty report is a real withdrawal and
is applied (and audited), not floor-guarded.

**One agent server in the group: the report is the whole truth.** Records
in it that are not mirrored are added, mirrors missing from it are removed.

**Two or more enabled agent servers: the report is read as a change (issue
#2654).** Every agent server renders the zone as an independent primary
with its own journal, and an RFC 2136 writer normally updates only one of
them (the SOA MNAME). Before #2654 the mirror row was written with no record
op, so the other servers never served the record (half the lookups answered
NXDOMAIN), and their own reports, which lacked it, deleted the mirror again
on every sweep. Now each server's previous report is kept
(`dns_ingest_snapshot`, one row per server and zone), and:

| What the report shows, compared with that server's previous one | What happens |
|---|---|
| A record **appeared** and has no mirror | A writer added it. Mirror it, and queue an op adding that value to every **other** enabled agent server in the group. |
| A record **vanished** and has a mirror | A writer deleted it. Drop the mirror and queue an op removing that value from every other server. |
| A mirrored record is **missing** and the server never reported it | The server is behind (it joined later, or predates the fix). Queue an add of that value to that server alone, unless one is already queued for it or failed in the last 6 hours. Never a delete. |
| The server still holds a record whose mirror is **gone** | Behind the other way. Queue a removal of that value from that server alone, on the same conditions. |
| A change to a value for which one of **our** ops is still queued for this server, or was applied in the minute before its previous report or since | Not acted on this sweep. It is most likely our own write landing, not the writer's, and reading it as the writer's would push a deletion back to the server the writer just re-added the record on. It is looked at again on the next report. |
| A managed record now owns the mirror's name and type | The mirror row is dropped and **no op is sent**, exactly as in the one-server path. The managed row is often an import of the very record the servers serve (Sync with servers, the scheduled pull), so a wire delete would remove a live record everywhere. |

So removal on one server deletes the record everywhere only when that
server **had** it and then lost it. A server that simply never received a
record is corrected, not believed. The server a record was learned from is
never sent an op for it: it already holds it.

**Every op is per value, never a whole-RRset replace.** An operator's edit
ships the complete RRset the database holds at that name (#773); these do
not. The database only knows the values that have been reported, so a
replace would wipe any other value the target server holds at that name: a
writer's value not reported yet, or one whose report was deferred. The ops
carry `rrset_action` `add` / `delete_value`, which BIND9 applies as
`update add` / `update delete <rdata>`, PowerDNS as a splice into the live
RRset, and Technitium as `overwrite=false` / a delete of that value. They go
through the same `DNSRecordOp` queue every record edit uses and wake the
agents. A record arriving on two servers in the same sweep is mirrored once
(reports for one zone are serialised on the zone row).

* **Paused server.** Its reports are ignored while the group has another
  enabled agent server: it is sent no ops, so what it holds says nothing
  about what the others should serve. Its stored report is **kept as it was
  when it was paused**, so when it is enabled again a record a writer added
  or deleted on it during the pause reads as a change and is propagated,
  instead of being corrected away. A server whose agent was simply offline
  is handled the same way. The stored report is never aged out: however
  long a server was away, what it held when it left is the right baseline.
  **Re-enabling waits for that report.** Re-enabling a server forces its
  agent to re-render every zone from the database (#2281), and the
  re-render replaces each zone with the database's copy: forced at once, it
  landed a second or two after the re-enable and wiped a record learned
  during the pause before any report could mirror it. So for a BIND9 or
  PowerDNS agent in a group with dynamic zones, the re-enable only records
  that a re-render is owed (`dns_server.zone_resync_pending_since`); the
  ingest endpoint releases it once that server has reported every dynamic
  zone of its group, and the 60 s agent stale sweep releases it after 7
  minutes regardless. The cost: until then (up to one 180 s sweep) the
  server still serves its pre-pause copy of managed records and
  non-dynamic zones; changes made after the re-enable reach it as ordinary
  record ops meanwhile.
* **Agentless member** (Windows DNS, `technitium_api`, cloud). It does not
  run the ingest loop and is not sent these ops. A group whose only agent is
  a single BIND9 or PowerDNS server behaves as a one-server group.
* **Moves.** A server's or zone's stored reports are dropped when it changes
  group; the next report is treated as the first, which only ever adds
  mirrors and corrects that server.
* **A correction that keeps failing** (the op reaches `failed` after its
  retry budget) is queued again after 6 hours, not on every 180 s report.

**Sync with server(s) imports reach the other servers too (#2654).** A
record that *Sync with server* / *Sync with servers* or the scheduled pull
imports from one agent server is queued to the group's other enabled agent
servers as a per-value add, so the sync stays additive on every server. A
record whose name and type has an op still queued to the server being read
is **not imported** that run (`skipped_in_flight`): a record whose delete has
not reached that server yet would otherwise come straight back as a row and
be re-sent to the servers that already dropped it. The next sync looks
again. The push phase of the sync could not cover the other servers: on an
agent-managed BIND9 server the control plane has no RFC 2136 path of its
own, so the push reports an error per record instead (a separate, unchanged
gap). Agentless groups are unchanged: they are written through their
primary, as before.

---

## 20. Encrypted transports — DoT / DoH / DoQ + encrypted forwarding (issues #50, #741)

Two independent halves, each default-off so an existing install renders a
byte-identical `named.conf` until an operator opts in:

* **Inbound** — serve DNS-over-TLS (RFC 7858) and DNS-over-HTTPS
  (RFC 8484) to local clients. DNS-over-QUIC (RFC 9250) is the third
  listener, **Technitium-only today**; BIND9 and PowerDNS DoQ is tracked
  in [#2886](https://github.com/spatiumnorth/spatiumddi/issues/2886).
* **Outbound** — forward to upstream resolvers over TLS instead of
  plaintext port 53.

Both are configured per **server group** under DNS → group → Options →
*Encrypted transports*, and both are **additive**: the plain Do53 listener
on :53 stays up, so turning DoT on never cuts off existing clients.

### 20.1 Certificates

The listeners serve a certificate from the existing
`appliance_certificate` store — the same one behind the Web UI cert and
the embedded ACME client (#438). Issue or upload once under
**Certificates** (left menu, Administration → Identity; the page is
`/admin/certificates`), then point the group at it
(`dns_server_options.tls_certificate_id`; the group's certificate picker has a
**Manage certificates** link to the page). The page is the same on every
install type — Docker Compose and Kubernetes included — and offers upload /
CSR / Let's Encrypt; only activating a certificate as the Web UI certificate is
appliance-specific, and there a certificate you add is only stored unless you
tick **Use it as this appliance's Web UI certificate** (#6426). The store is also reachable through the API —
`POST /api/v1/appliance/tls/upload` (PEM + key),
`POST /api/v1/appliance/tls/csr`, or `POST /api/v1/appliance/acme/issue`
for Let's Encrypt. The group's certificate picker lists whatever is stored
there.

The FK is `ON DELETE SET NULL`, so deleting a certificate can never delete
a group's options row. That leaves one state worth understanding: listener
flags on, certificate gone. **Both agent renderers treat that as
listener-off** and the server keeps serving Do53. This is deliberate — a
`tls` block whose `cert-file` doesn't exist makes `named` refuse to start,
which would take plain DNS down too. Degrading is the safe direction; the
agent logs `bind9_encrypted_listener_skipped_no_cert`.

Renewal rewrites `cert_pem` **in place** on the same row, so the group's
pointer stays valid. The cert material rides inside the hashed config
bundle, which means a rotation shifts the ETag and the long-poll delivers
it; `app.services.dns.cert_rotation.wake_dns_groups_serving_cert` publishes
an advisory wake from both the ACME renewal task and the manual
paste-back-signed-cert path so it lands in seconds rather than on the
safety tick.

### 20.2 Ports

| Knob | Default | Notes |
|---|---|---|
| `dot_port` | 853 | RFC 7858. |
| `doh_port` | 443 | RFC 8484 — but see below. |
| `doh_path` | `/dns-query` | Must be absolute; enforced by BIND's `endpoints`. |

The API rejects a listener on port 53 (the Do53 listener already binds
it), DoT and DoH sharing a port, and — **on appliance installs only** —
DoH on 443, where the web UI already serves HTTPS and the DNS workload
runs with `hostNetwork`. Use 8443 there and publish it in the DoH URL you
hand clients. Docker / Kubernetes operators own their own topology, so
443 is allowed there.

Firewall: DoT/DoH ports are operator-chosen, so unlike Do53's fixed 53
they can't live in the supervisor's static per-role port table. The
control plane derives the live ports from the assigned group's options
(only when a certificate is actually linked) and ships them on the role
assignment as `dns_encrypted_tcp_ports`; the supervisor opens exactly
those, so turning a listener off closes its port on the next apply.

### 20.2.1 Reaching the listener — per deployment

The listener port lives in the **database**. Everything below is about
making that port reachable from outside the DNS process, and each
topology needs a different thing:

| Deployment | What to change | 443 conflict? |
|---|---|---|
| **Appliance (k3s)** | Nothing — the DNS workload is `hostNetwork`, so it binds the host directly. The supervisor opens the port automatically (above). | **Yes** — the web UI owns 80/443. The API rejects either listener on those ports here; use 8443. |
| **Docker Compose (main stack)** | Add the `docker-compose.dns-encrypted.yml` overlay. It carries entries for `dns-bind9`, `dns-technitium` and `dns-dnsdist`; only the service in the profile you start comes up. | **No** — the frontend publishes `${HTTP_PORT:-8077}:80` and never binds 443. Container-side 443 is private to the DNS container. |
| **Compose (standalone agent files)** | Uncomment the port lines in `docker-compose.agent-dns-bind9.yml` / `-technitium.yml`. The overlay does **not** apply to these files — it names the main stack's services, and merging it here would try to create image-less `dns-bind9` / `dns-dnsdist` services. PowerDNS's standalone file has no dnsdist front, so DoT/DoH is unavailable there. | No. |
| **Kubernetes / Helm** | Set `dnsBind9.dotPort` / `dohPort` or `dnsTechnitium.dotPort` / `dohPort` / `doqPort` (appliance chart), or the same per-server keys (umbrella chart), to declare the containerPort + Service port. Raw manifests: uncomment the blocks in `k8s/dns/`. | Depends on your Ingress/LoadBalancer — you own the topology, so 443 is allowed. |

```bash
docker compose -f docker-compose.yml \
               -f docker-compose.dns-encrypted.yml \
               --profile dns-bind9 up -d
```

The ports are an **overlay**, not part of the base compose file, because
Compose cannot publish conditionally: binding 853 / 443 unconditionally
would break `up -d` on any host already using them — for a feature that
ships off by default. Opting in keeps the base stack a true no-op, the
same discipline the rest of #50 follows.

The vars split host and container side deliberately:

```
- "${DNS_DOT_HOST_PORT:-1853}:${DNS_DOT_PORT:-853}/tcp"
- "${DNS_DOH_HOST_PORT:-8443}:${DNS_DOH_PORT:-443}/tcp"
```

The **container** side must match the port configured in the UI — the
agent renders the daemon config from the DB, not from these variables, so
a mismatch publishes a mapping to a port nothing is listening on. The
**host** side is just where it lands; the DoH default is 8443 so nothing
has to bind a privileged port. Every variable is documented in
`.env.example`.

Technitium gets its own host-port band (`DNS_DOT_HOST_PORT_TECHNITIUM` and
friends, defaulting to 6853 / 6444 to match its 6053:53 base mapping) so
all three drivers can run side by side, plus a third mapping the other two
don't have:

```
- "${DNS_DOQ_HOST_PORT_TECHNITIUM:-6853}:${DNS_DOQ_PORT:-853}/udp"
```

DoQ shares DoT's port **number** and differs in protocol — 853 is the RFC
default for both — which is why `doq_port` is a separate field from
`dot_port` rather than a checkbox on the DoT listener, and why the two
defaults above collide on purpose.

### 20.3 Upstream forwarding

`forward_transport` is `do53` (default), `tls`, `https` or `quic`. The last
two are Technitium-only and the API refuses them for a group containing a
BIND9 server: **BIND has no client-side HTTP or QUIC transport**, so
DoH-upstream and DoQ-upstream are not expressible on that driver (#741).
See the driver table in §20.4.

With `tls`, forwarders default to port 853 unless an entry pins its own
(`ip@port`), and each renders with the generated `tls spatium-upstream-tls`
statement. **The group transport applies to the group's resolver forwarders
only.** A conditional forward zone has its own transport (§20.3.2); before
#2121 it inherited this one, which broke every forward zone pointing at a
plain-DNS upstream as soon as the group switched to DoT.

`forward_tls_verify` (default on) adds `ca-file` + `remote-hostname` for
strict validation, and the API refuses verification-on without a hostname
— there would be no name to check the upstream certificate against.
Verification failures **fail closed** (SERVFAIL), never a silent downgrade
to plaintext. Turning verification off gives opportunistic DoT: encrypted
against a passive observer, but not against an active on-path attacker.

One hostname applies to every forwarder in the group, because the common
case is a single provider's anycast pair (1.1.1.1 + 1.0.0.1 both present
`cloudflare-dns.com`). Mixing upstreams that present different certificate
names means one of them fails validation — use one group per upstream.

Note the trap this creates: a brand's filtering variants sit on adjacent
addresses but do **not** share a certificate name. `1.1.1.1` presents
`cloudflare-dns.com`, `1.1.1.2` presents `security.cloudflare-dns.com` and
`1.1.1.3` presents `family.cloudflare-dns.com`; Quad9 splits the same way
across `dns.quad9.net` / `dns10.quad9.net` / `dns11.quad9.net`. So
`1.1.1.1` alongside `1.1.1.3` breaks exactly like Cloudflare alongside
Google, while looking deliberate. Since #877 the API refuses that
combination outright when verification is on, rather than letting it
SERVFAIL in production.

### 20.3.1 Resolver presets (#877)

Rather than expecting operators to remember both halves, `GET
/api/v1/dns/forwarder-presets` serves a curated catalogue of well-known
public upstreams — addresses, the DoT hostname each presents, and what it
filters by default. The Forwarders card offers them as a picker that fills
the address list and `forward_tls_hostname` in one action, with a one-click
"Switch to DoT" nudge when the group is still on plaintext 53.

The catalogue lives at `backend/app/data/dns_resolver_presets.json` behind
`app/services/dns/resolver_presets.py`, and is served from the backend
rather than hardcoded in the frontend so the picker, the API's conflict
check and the `list_resolver_presets` Copilot tool all read one table.
Entries are verified against each provider's own documentation; a preset
carrying a stale hostname is worse than no preset, because it fails closed
on every query.

Two levels of checking sit on top of it:

* **Hard refusal (422)** when the forwarder list spans two catalogued
  upstreams with different certificate names and verification is on. This
  case cannot work, so it is refused rather than warned about.
* **Advisory (UI only)** when the typed hostname is not the documented one
  for a recognised address set. Deliberately not a refusal: providers list
  several names in one certificate — Cloudflare's covers `one.one.one.one`
  as well as `cloudflare-dns.com` — and the catalogue records only the
  canonical one, so a hard error would reject working configurations.

Unrecognised addresses carry no opinion at either level. An internal
resolver or an uncatalogued provider must stay configurable.

### 20.3.2 Forward zones carry their own transport (#2121)

A `type forward` zone's upstream transport is **the zone's own setting**,
`forward_transport` on the zone (`do53` default, `tls`, plus `https` / `quic`
on a Technitium-only group), with `forward_tls_hostname` as the name the
upstream's certificate is checked against. It does not follow the group's
`forward_transport`.

The reason is the common case. A conditional forwarder usually points at
something internal that speaks plain DNS on port 53 and nothing else —
Tailscale's MagicDNS at `100.100.100.100`, an Active Directory domain
controller, a cloud VPC resolver — and its certificate, if it has one, is not
the group provider's. Inheriting the group's DoT sent the zone's queries to
`100.100.100.100:853` over TLS, validated against `cloudflare-dns.com`;
nothing answers there, and with `forward only` every name in the zone
SERVFAILed.

Rules, enforced by the API (422) and mirrored in the zone form:

* An encrypted transport requires `forward_tls_hostname`, a host name. A zone
  is always verified: there is no opportunistic per-zone DoT.
* `tls` needs every server in the group to be BIND9 or Technitium; `https`
  and `quic` need every server to be Technitium. Windows DNS and the cloud
  drivers forward plain DNS only.
* The #877 rule applies per zone: an encrypted zone whose forwarders span two
  catalogued upstreams with different certificate names is refused, because
  one hostname cannot validate both.
* A `do53` zone pointed at an encrypted-only upstream (Mullvad) is refused.

Rendering. Over TLS a zone's forwarders default to port 853. **An entry with
an explicit `@53` is always plain DNS**, whatever the zone's transport —
TLS to port 53 is a handshake nothing answers. On BIND9 each distinct
hostname gets its own top-level statement, named from the hostname
(`tls spatium-zone-tls-<name>-<hash> { ca-file …; remote-hostname "<name>"; … };`),
rendered above `options` so it exists before any zone names it; zones that
share a provider share the statement. The group's `spatium-upstream-tls`
is used by the group's forwarders only. A zone BIND9 cannot render
faithfully (`https` / `quic`, or `tls` with no usable hostname) is skipped
and logged as `bind9_forward_zone_skipped`, never downgraded to plain DNS or
to unverified TLS. On Technitium a plain-IP zone forwarder becomes
`tls://<hostname> (<ip>)` (or the DoH / DoQ form); an entry naming its own
scheme or port is kept as written.

The agent renderer and the control-plane preview template share one helper
(`app/drivers/dns/_forwarders.py`, copied byte for byte into the agent), so
the preview shows what the agent renders — including `ip@port`, which the
template used to emit verbatim as an unloadable `1.1.1.1@53;`.

**Upgrade.** The migration sets every existing zone to `do53`, including
forward zones in groups that forward over TLS today. A forward zone that
really did want DoT must be switched back on the zone, with its hostname.
The fix is in the **agent**: an agent older than #2121 ignores the zone's
transport and keeps inheriting the group's, so upgrade the DNS agents along
with the control plane. A new agent talking to an older control plane reads
a zone with no transport as plain DNS.

### 20.4 Driver support

| Driver | Inbound DoT / DoH | Outbound over TLS |
|---|---|---|
| **BIND9** | Native (`tls` + `http` statements) | Yes (`forwarders { … tls … }`) |
| **PowerDNS** | Via the dnsdist front (#146 Phase 2) | N/A — pdns Authoritative doesn't recurse or forward |
| **Technitium** | DoT + DoH + DoQ served natively, no sidecar ([§4B.3c](../drivers/DNS_DRIVERS.md)). Cert must be PKCS #12 — the agent converts the PEM the bundle ships. | Forwards over DoT, **DoH and DoQ** — the only driver that can, since BIND has no client-side HTTP transport |
| Windows DNS, cloud drivers | Not supported — we don't run their listeners | — |

On PowerDNS the listeners are `addTLSLocal` / `addDOHLocal` on the dnsdist
sidecar, which terminates TLS and forwards plaintext to pdns over the
container network. That front is **docker-compose-only** today (see
`charts/spatiumddi-appliance/values.yaml`), so DoT/DoH on the PowerDNS
driver is docker-compose-only too. BIND9 needs no sidecar.

One dnsdist-specific hazard worth recording: `dnsdist --check-config`
reports OK for a config whose `addTLSLocal` cert path doesn't exist, and
the daemon then dies *fatally* on real startup. Because the front's reload
loop stops the running instance before starting the new one, trusting
`--check-config` alone would take the whole front down — Do53 included —
on nothing worse than a half-written cert. The entrypoint therefore
pre-flights every `*.crt` / `*.key` path referenced by the rendered rules
and keeps the current instance serving if any is unreadable.

### 20.4a Zone transfers over TLS (XoT, #3568)

*Inbound, as a secondary:* a per-primary `tls_hostname` on the secondary zone
(§ zone validation, `master_options`) pulls the zone over TLS from a primary
that serves XoT.

*Outbound, as a primary:* the group option `allow_transfer_tls_only` renders
the group's `allow-transfer` (and every zone-level override, which shadows
it) as `allow-transfer transport tls { … }`, so secondaries pull zones
through the DoT listener of §20.2 with the same certificate. It needs DoT
enabled and BIND9 only (422 otherwise), and the agent renders it only while
the DoT listener itself is rendered: without a usable certificate the group
falls back to plain transfers rather than to none. **Read before enabling:**
BIND applies the list to the TLS transport only, so transfers over plain TCP
stop matching it, including the control plane's own drift and ingest reads.
Enable it when every consumer of the group's zones speaks XoT. Default off;
On the DNS page, in the server group's Options tab, in the Encrypted transports (DoT / DoH) card (shown while DNS over TLS is on).

### 20.5 Verifying

```bash
# DoT, with strict validation
kdig +tls @dns.example.com -p 853 www.example.com A
dig +tls +tls-hostname=dns.example.com @<ip> -p 853 www.example.com A

# DoH
dig +https=/dns-query @<ip> -p 8443 www.example.com A
curl -H 'accept: application/dns-message' \
     'https://dns.example.com:8443/dns-query?dns=<base64url-query>'

# Upstream is genuinely encrypted — capture on the upstream link and
# confirm no plaintext :53 leaves the box
tcpdump -ni any 'port 53'
```

---

## 21. Query outcomes — the answer half of the query log (issue #914)

`dns_query_log_entry` recorded the *question* and nothing about the
*response*. BIND's `queries` logging category is request-side by design:
it logs a query as it arrives and never mentions what was sent back. So
the Logs → DNS Queries surface could prove a query reached the server,
and could not distinguish the five outcomes an operator is actually
triaging:

| What happened | What it means | Where to look next |
|---|---|---|
| No row at all | the query never reached this server | resolver config, DHCP option 6, firewall |
| `NOERROR` with answers | DNS is fine | not DNS — routing, or the service itself |
| `NOERROR` with **0** answers (NODATA) | the name exists, but has no record of that type | the record type, or an AAAA-only client |
| `NXDOMAIN` | the record does not exist | the zone, or a typo |
| `REFUSED` | an ACL or view is rejecting this client | `allow-query`, view `match-clients` |
| `SERVFAIL` | DNSSEC validation or a broken forwarder | validation, the upstream |

All of them collapsed into "there is a row" or "there is not", and the
most common real outcome — a query that *was* answered, just not the way
the user expected — was indistinguishable from one that was refused.

### 21.1 Where the data comes from

BIND 9.20 ships `responselog`, a second logging category (`responses`)
carrying one line per response:

```
23-Aug-2026 13:20:09.490 responses: info: client @0x7f83 127.0.0.1#57018 \
    (www.example.com): view internal: response: www.example.com IN A \
    NOERROR 1 1 2 +E(0)K (127.0.0.1)
```

The trailing counts are answer / authority / additional. SpatiumDDI
parses the RCODE and the **answer count** — the second is what makes
NODATA visible, and NODATA is a genuinely different fault from NXDOMAIN
that reads identically without it.

The line is routed to the same `queries_channel` the query log already
uses, so no second shipper thread, log file or bind mount is involved.
The control plane tells the shapes apart at ingest by separator
(`: response: ` vs `: query: `, neither of which can occur inside a DNS
name or a view name) and stamps the outcome onto the query row it
belongs to, matched on client address + ephemeral source port + qname +
qtype. A response whose question cannot be found is **dropped, not
stored**: a row with an outcome and no question answers nothing, and
inventing a query row for it would double-count every query in the
analytics rollups the same table feeds.

### 21.2 Enabling it

Per DNS server group, under **Query Logging** → *Record the outcome of
each query*. Default **off**, and it requires query logging to be on,
because the response lines are written to the channel the query-log
block defines. A caller that explicitly asks for the impossible pair
gets a 422 rather than a toggle that rewrites `named.conf` and produces
nothing; a caller simply turning query logging *off* has asked for
nothing impossible, so response logging is cleared alongside it — the
only coherent resulting state, and the alternative would leave no single
call that disables query logging at all.

It roughly **doubles query-log volume**: named writes a second line per
query. That volume is why the query log keeps a short window in the
first place (24 h by default, at most a week — `log_retention_hours`,
Settings → Data Retention), so treat this as a troubleshooting switch rather than a
permanent setting on a busy resolver.

> **`rndc reconfig` applies neither `querylog` nor `responselog`.**
> Both are live switches, and reconfig deliberately preserves whatever
> the running server was last told. Verified against BIND 9.20: with
> `responselog yes;` in a freshly-swapped config and a clean reconfig,
> `rndc status` still reported `response logging is OFF` (#914); and a
> named started with query logging off stayed off after a reconfig that
> added the `queries` category, with or without `querylog yes;`, and
> one started with it on stayed on after a reconfig that removed it
> (#2249). Without a `querylog` statement BIND decides query logging from
> the `queries` category only when named *starts*. So the agent renders
> `querylog yes;` when query logging is on, and after each structural
> reload issues an explicit `rndc querylog on|off` and
> `rndc responselog on|off`, reading the desired state back off the
> config it just swapped in. Without that, both toggles would appear to
> work and change nothing until the daemon was next restarted; with
> response logging on, every response line would also be dropped as an
> orphan, because its query line never arrives.

### 21.3 Which drivers fill it

| Driver | `rcode` |
|---|---|
| BIND9 (agent-managed) | yes, when response logging is enabled |
| PowerDNS (agent-managed) | no — its detail log carries no RCODE field |
| Technitium | no — query-log polling is deferred (#742), and its API does expose the rcode when it lands |
| Windows DNS, cloud drivers | no — they ship no query log at all |

**`NULL` means UNRECORDED, never `NOERROR`.** Every surface keeps the
two apart: the API returns `null`, the grid renders *not recorded* in
italics rather than a dash beside a successful lookup, the analytics
breakdown counts them under an explicit `UNKNOWN` key rather than
omitting them, and the copilot tool spells the reason out in the field
itself. A server with the toggle off shows one honest bar instead of an
empty panel that reads as "no failures".

### 21.3a How the answer was produced (issue #4251)

`dns_query_log_entry.answer_source` (`authoritative` / `cache` /
`forwarded` / `recursion`) and `answer_upstream` say how the server
produced the answer. The details modal shows them as "Answered by" and
the filter bar filters on them (`answer_source` on
`POST /api/v1/logs/dns-queries`; the value `unknown` selects rows with none).

| Driver | `answer_source` |
|---|---|
| PowerDNS Authoritative | yes, from its own per-query verdict: `packetcache HIT` is `cache`; a non-empty `N RR(s)` answer is `authoritative`. `0 RR(s)` is left unknown, since it is NXDOMAIN, NODATA or REFUSED and the line does not say which |
| BIND9 | no. The `queries` and `responses` categories carry nothing about cache, zone or upstream (the trailing address is the interface the query arrived on). Reporting it needs dnstap, which the BIND image is not built with; tracked in #3580 |
| Technitium, Windows DNS, cloud drivers | no query log shipped |

`NULL` means the server did not say, never "authoritative": nothing is
inferred from zone membership or the rcode. `answer_upstream` is stored
and returned but no driver fills it yet; it is the slot for dnstap's
forwarder / resolver addresses.

### 21.4 Individual RPZ hits

`GET /api/v1/dns-threat/rpz/hits` returns the per-hit rows behind the
blocklist rollups — timestamp, client, name, trigger, policy and the
feed that matched. Those rows have been stored since #699 and were
reachable from no endpoint, so "show me the three lookups this PC made
in the last ten minutes that were blocked" was unanswerable; only "this
client has N hits and its top name is X" was. PASSTHRU rows are excluded
by default, because a PASSTHRU is an explicit *allow* and listing it
among blocks makes a working allowlist read as an infection —
`include_passthru=true` answers the opposite question, why a listed name
got through.

> **The pipeline behind them was dead on the agent path.** named logs a
> policy rewrite to its own `rpz` category, and the agent's BIND9
> renderer — the one every agent-managed server actually runs — never
> emitted `category rpz { queries_channel; };`. The control-plane Jinja
> template has carried it since #699, which is why the gap survived
> review: the code was right in the file nothing renders from. Fixed in
> #914 along with `rpz-passthru`, whose absence left the entire
> exception half of the attribution dark and the `policy != PASSTHRU`
> filters in `services/dns_threat/rpz.py` unreachable. Same class as
> `allow_transfer` (#734) and `forward_policy` (#899): a setting that is
> stored, shipped, and rendered nowhere. The lesson from §8.2 applies
> unchanged — **assert on the rendered config, not the stored row**.

### 21.1 Reading a whole group at once (issue #2120)

A group behind one load-balanced address spreads a client's queries
across its servers, so "did this client ask for this name?" has no
single-server answer. Logs → DNS Queries therefore reads one server, one
server group, or every server: `POST /logs/dns-queries` and
`/logs/dns-queries/analytics` take an optional `server_id` and an
optional `group_id`, each row names the server that logged it, and the
analytics roll up across the selection. The selection is always narrowed
to the servers the caller may read. See
[`OBSERVABILITY.md` §4½](../OBSERVABILITY.md).

`/logs/dns-queries/analytics` also takes the grid's `q`, `qtype`,
`client_ip` (an address, a prefix or a CIDR), `view` and `rcode`
filters (issue #4072). Omitted, it rolls up the whole window as before.
The analytics strip's **Analytics follow filters** checkbox sends them;
it is off by default, remembered for the browser session, and the strip
header names the filters it is showing.

### 21.5 Filtering by view, and exporting the log (issues #4170, #4171)

The DNS Queries tab's filter bar has a **View** select for split-horizon
groups. It lists the selected server's (or group's) *configured* views, so a
view can be picked before it has had traffic; the "By view" analytics card
sets the same filter. While a view filter is on, a chip in the bar names it,
and **Clear** resets it. With "All servers" selected the select is hidden
(views belong to one group), but an active view still shows its chip. The
Copilot's `query_dns_query_log` and `find_dns_queries` tools both take a
`view`.

**Export CSV / Export JSONL** downloads exactly the rows the current filters
select (scope, search, QType, Client IP, View, Result, Since). The same is
available by API, with the filters as query parameters and the same read
permission as the query log:

```
GET /api/v1/logs/dns-queries/export.csv?server_id=…&view=external&rcode=NXDOMAIN
GET /api/v1/logs/dns-queries/export.jsonl?group_id=…&since=2026-11-14T00:00:00Z
```

Columns: `ts` (UTC, ISO 8601), `server`, `client_ip`, `client_port`, `qname`,
`qclass`, `qtype`, `flags`, `view`, `rcode`, `answer_count`,
`answer_source`, `answer_upstream`, `raw`. A blank
`rcode` means the outcome was never recorded, as in the grid. The file is
streamed, newest first, capped at 100,000 rows; the response headers
`X-Export-Rows`, `X-Export-Row-Cap` and `X-Export-Truncated` say what it
holds, and the page shows a "narrow the filter" note when it was capped. CSV
cells starting with `=`, `+`, `-` or `@` are prefixed with `'`. Every export
writes an `audit_log` row (`action=export`, `resource_type=dns_query_log`)
whose `new_value` holds the filter, format and row count. The filename is
`dns-queries-<server or group>-<UTC YYYYMMDDTHHMMZ>.<csv|jsonl>`. The DHCP
activity tab has no export yet.

### 21.6 How far the threat scores go (issue #7104)

DNS threat analytics scores the query log hour by hour. A run comes every 15
minutes and scores the running hour and the one before it. An hour that nobody
scored has no row, and neither has an hour without a query, so the counts alone
cannot show that the newest hours are missing.

`GET /api/v1/dns-threat/summary` therefore says how far they go:

- `scored_until` is the start of the newest scored hour on the whole install,
  whatever `hours` was asked for. A muted client counts too: its hour was
  scored. It is `null` when nothing was ever scored.
- `up_to_date` is `false` when that hour began more than two hours ago. While
  the runs come, it is an hour and a quarter at most.

When it is `false`, Logs → DNS Threat and the DNS tunneling card on the
Dashboard's Security tab give no all-clear. They name the newest scored hour and
say that nothing newer has been scored. Either no queries were logged since
(query logging was switched off, or no client asked anything), or the scoring
stands still: look at Workers and Beat under Platform Health on the Dashboard.
The Copilot's `get_dns_threat_summary` has the same two fields, and so have its
other DNS threat searches when they find nothing.
An open DNS tunneling, beaconing or DGA alert does not close by itself as long as
`up_to_date` is `false` (#7121). Its message says which hour it is waiting for.

Only the newest hour counts here. The runs themselves see to it that the hours
before it are whole (#7148). The first run of an hour looks at the last 24 hours
and scores every hour of which the query log has more queries than were counted:
the hours that went by while nothing ran, the hour in which the runs stopped, and
queries that a DNS agent could deliver only later. The oldest hour comes first and
the running hour last, so `scored_until` stays old until the gap is filled. What
the query log no longer has cannot be scored: after a break of more than a day,
the hours before that have no row or an unfinished one, and this is not reported.

---

## 21a. Query-log sampling — 1 in N with exact counters (issue #4730)

At high query rates the query log is either cut off or becomes the largest table in the install. **Options → Query logging → Sample 1 in N queries** (`query_log_sample_rate`, per server group, default `1` = every query) makes the agent ship one query line in N. The agent sees every line, so the choice is made where the volume is paid: the control plane and the outage spool carry roughly 1/N of the lines.

The counts stay exact. For every query the agent counts total, qtype, rcode (when response logging is on), client and name over the interval and ships those counters in the same batch as the sampled lines. Because they share one `batch_id` they replay idempotently after an outage exactly as the rows do (#1077). The control plane adds them to per-minute buckets in `dns_query_log_counter` (pruned with the query log).

The sampler is a deterministic every-Nth counter over query lines. Always kept, whatever N is: response-policy (RPZ) hits and any line that is not a plain query or response, and every SERVFAIL / REFUSED query with its response (needs response logging; a sampled-out query is held briefly so an error response can bring it back). Each stored row carries `sample_rate` and `sample_weight` (how many queries it stands for: N for a sampled row, 1 for an always-kept one).

The Logs page marks a sampled log: a "sampled 1 in N" chip on the analytics strip, a notice above the list and `×weight` on each row. When a window holds sampled data, **total, qtype, rcode, top names and top clients** are the exact counters (names and clients are each batch's heaviest keys, the tail is not listed); the per-view split is a sample-weighted estimate. Names and clients are approximate by construction: a name that is never among an agent batch's 100 heaviest keys is summed into an unlisted remainder, so a long tail of rare names is missing from the top-N (the total is not). With **Analytics follow filters** on and a filter set, every figure is instead a sample-weighted estimate over the matching logged rows, because the counters hold one dimension each and cannot be filtered. Unsampled groups read exactly as before. Applies to BIND9 and PowerDNS agents. The SERVFAIL / REFUSED carve-out needs response logging: BIND9's query line carries no RCODE, so with response logging off nothing can be recognised as an error and every query is sampled alike (the rcode counter is then empty and analytics show those queries as `UNKNOWN`); PowerDNS logs no response line at all. Changing the rate ships the lines already buffered at the old rate before the new one applies.

Consumers of stored rows: the top-DNS-clients report, the MCP `query_logs` count and the analytics sum `sample_weight`; the syslog / SIEM stream (#4545) forwards the stored rows, so its events carry `sample_rate` and `sample_weight` for the collector to scale by. DNS threat analytics scores the **sampled** rows: its 25-query floor, fan-out counts and beaconing timing see roughly 1/N of the traffic, so keep sampling off (or low) on groups where threat scoring matters. Not yet done: a keep-list of names or clients that bypass sampling, an adaptive rate above a lines-per-second threshold, and tying the syslog / SIEM stream (#4545) to the full stream.

## 22. Zone name scope — public, private, undelegated (issue #986)

`validate_fqdn` only ever told you a zone name was *syntactically* a
domain. So `corp.example.com`, `ad.contoso.local`, `lab` and `acme.lan`
all rendered identically in the zone table — while the first is a name
the public internet resolves, the second collides with mDNS, and the last
two sit on top-level domains nobody has delegated.

Every zone is now classified against IANA's root-zone list and shown as a
pill in the zone table, an icon on the zone detail, a live hint under the
name field as you type, and a column on every importer preview. It is
derived at serialisation from the zone name — **no column, nothing
stored**, so it changes on its own when IANA delegates a new TLD and you
refresh the list.

### 22.1 The four scopes

| Scope | Rule | Examples | Pill |
|---|---|---|---|
| `reverse` | Under `in-addr.arpa` / `ip6.arpa` | `10.in-addr.arpa`, `8.b.d.0.1.0.0.2.ip6.arpa` | neutral **Reverse** |
| `reserved` | Matches the special-use table | `.local`, `.localhost`, `.test`, `.example`, `.invalid`, `.onion`, `.alt`, `home.arpa`, `example.com/.net/.org`, `.internal`, `.corp`, `.home`, `.mail` | **Private** (amber for `.local`) |
| `public` | Last label is a delegated IANA TLD | `.com`, `.io`, `.xn--p1ai`, `.arpa` | **Public** |
| `undelegated` | None of the above | `.lab`, `.lan`, `.intranet`, `.private`, typos | **Undelegated** |

**The order is load-bearing.** Reverse is tested first because `.arpa` is
a real delegated TLD, so a reverse zone would otherwise read as *Public* —
and they are always ours (#41 auto-creates them), so they must not read
as *Private* either. Reserved comes before public because `example.com`
sits under a delegated TLD and is still reserved, as does `home.arpa`.
Within reserved, the longest suffix wins, so `home.arpa` is not shadowed
by a one-label entry.

Matching is **label-wise, never a string `endswith`**: `mylocal` is not
under `.local`, and `notexample.com` is not `example.com`.

### 22.2 What the pills mean, and what they deliberately do not

Nothing here refuses anything. `.local` is a warning because Microsoft
told a generation of admins to build Active Directory on it and plenty of
real installs run it; an authoritative `.local` zone collides with
mDNS / Bonjour on the same LAN, and clients may get either answer. That
is worth saying once, in a tooltip — not worth a 422 that would lock an
existing estate out of its own DNS.

`undelegated` is the same shape. The name works today and is protected by
nothing: ICANN could delegate the TLD, and any query that escapes your
resolvers leaks to the root. The hint points at `.internal`, which ICANN
reserved in 2024 for exactly this.

> **`.lan`, `.intranet` and `.private` are deliberately *not* in the
> reserved table.** They are the three names operators most often assume
> are safe. SSAC's name-collision work considered them and did not
> protect them, so listing them as reserved would tell you they are
> blessed when they are exactly as unprotected as a typo.

### 22.3 Where the list comes from

Two sources, one effective answer:

* **Bundled** — `backend/app/data/iana_tlds.json`, regenerated at
  release-prep by `make tld-registry` (`scripts/refresh_iana_tlds.py`);
  `make tld-registry-check` answers "is the bundled copy behind IANA?"
  without writing anything. Always present, so classification works on an
  air-gapped install that has never made an outbound call.
* **Snapshot** — a one-row `tld_registry_snapshot` table filled by
  **Settings → DNS → TLD Registry → Refresh now**
  (`POST /api/v1/dns/tld-registry/refresh`, superadmin, audited).

The snapshot wins **only when its version is newer** than the bundled
one. That direction matters: a fresh release ships a newer bundled list
than a year-old snapshot, and silently preferring the stored copy would
make an upgrade lose TLDs. The Settings card says which one is in use and
why, so a refresh that appears to change nothing is explained rather than
mysterious.

In Postgres rather than on disk, because a node-local file does not
propagate across a multi-node control plane — one node would call `.foo`
public while its neighbour called it undelegated. Same reasoning as the
#886 branding logo.

**There is no scheduled fetch.** TLD churn is a handful of entries a
year, which does not justify a standing connection to a third party
(non-negotiable #17). The refresh is listed in
[`docs/PRIVACY.md`](../PRIVACY.md) §3.2 and sends nothing about the
install — it is an unauthenticated GET of one public file.

The **special-use table is never overridable by a refresh**. Those
entries change by RFC and by ICANN action, and none of that appears in
IANA's root-zone download; `scripts/refresh_iana_tlds.py` preserves the
table verbatim and refuses to run if it is missing.

> **The download guard is the load-bearing part.** A payload with fewer
> than 1,000 entries, or missing `com` / `net` / `org` / `arpa`, is
> rejected with a 502 and **nothing is written** — the previous snapshot,
> or failing that the bundled list, stays in force. Storing a truncated
> download would relabel every public zone in the estate as
> *Undelegated* in one action, with no error anywhere. The script and the
> product share one parser (`parse_tld_payload`) rather than keeping two
> copies of that guard, and a test asserts they resolve to the same
> source function — two validators meant to agree is the bug class §8.1
> catalogues.

### 22.4 Domains (#85) with no registry or no RDAP service

A Domain with no registry behind it can never have RDAP data. Rather than
querying anyway and reporting "no RDAP server" as an outage, the refresh
**skips** it: `whois_state` goes to `n/a`, `whois_last_checked_at` and
`next_check_at` are still stamped so the beat sweep paces itself, and the
result carries a `skipped_reason`. This mirrors the ASN side, where a
private AS number sits at `n/a` and the RIR is never queried. The sweep
counts these under `skipped_no_registry`, never under `unreachable` —
folding them together would report every `.lan` row as a broken registry
on every tick, which is the mislabelling this exists to remove.

A *public* name whose TLD IANA lists no RDAP server for is not one of
these: it is asked at the registry's own RDAP server (`.io`, `.de`) or over
port-43 WHOIS (#6190, `docs/features/IPAM.md`), and reads `n/a` only when
the registry offers no WHOIS server or one SpatiumDDI cannot read, or its
terms forbid storing the data.

**The decision is made in two stages, and the split is load-bearing.**

A `reserved` or `reverse` name is settled locally: those namespaces have
never been served by a registry and never will be, so nothing outbound
happens at all.

`undelegated` is *not* settled locally, because the TLD list above is a
snapshot — the one bundled with this release, plus whatever the operator
last refreshed. A TLD delegated since that snapshot classifies
`undelegated` while RDAP would answer perfectly well, and skipping it
would freeze `expires_at` forever, leaving `domain_expiring` alerts
sitting on data that never updates and no hint on the Domains page that a
TLD-registry refresh is the cure. So the decision is handed to IANA's
**live** RDAP bootstrap, which is authoritative and self-heals. An
unreachable bootstrap is deliberately distinct from "no registry": the row
goes to `unreachable`, because reading an IANA outage as "no registry
exists" would mark every domain in the estate `n/a` in one tick.

**Delegated TLDs without RDAP ([#6189](https://github.com/spatiumnorth/spatiumddi/issues/6189)).**
Many registries run no RDAP service (`.edu`, `.io`, `.co`, `.us`, `.de`,
`.eu`, among others). When the bootstrap loaded and names no server for a
`public` name's TLD, the row is `n/a` as well, not `unreachable`, and is
picked up by itself if the TLD later gains RDAP. A row that had data from
before (its TLD left the bootstrap) keeps its registrar, expiry and name
servers, the page says they are no longer updated, and `domain_expiring`
still evaluates the last known expiry date. Expiry for these TLDs needs
port-43 WHOIS, which is not built
([#6190](https://github.com/spatiumnorth/spatiumddi/issues/6190)).

`whois_na_reason` on every domain read says which case an `n/a` row is:
`reserved`, `reverse`, `undelegated` or `no_rdap_service`. It is null in
every other state. `undelegated` means the TLD is not in SpatiumDDI's
own list, so the page says that and not that the TLD is undelegated: a TLD
delegated since the list was cut, with no RDAP server, reads the same way.

An IDN TLD typed in its own script is matched in its `xn--` form, which is
the only form IANA lists, both for the scope and for the RDAP lookup.

The privacy improvement survives that: an internal-only name like
`corp.lan` still reaches no registry. The bootstrap is a cached GET of one
static public file that any real lookup fetches anyway, and it carries no
domain name.

### 22.5 Surfaces

| Where | What |
|---|---|
| `ZoneResponse.name_scope` + `name_scope_detail` | Every zone read, REST and MCP alike. Derived, never stored |
| Zone table | Scope column + an *All scopes* filter |
| Zone detail | Pill beside the name, reason in the tooltip |
| Create / edit zone | Live hint under the name field, classified server-side (`GET /dns/tld-registry/classify`) so there is exactly one implementation of the rules |
| Importer previews (#128 / #744) | Scope column per zone row — a bulk import is where an estate full of `.lan` zones first becomes visible, and the last point before it is committed |
| Domains (#85) | Same pill; non-public rows, and public ones whose TLD has no RDAP service, sit at `whois_state = n/a` with `whois_na_reason` |
| Copilot | `list_dns_zones` reports `name_scope` and accepts it as a filter |

No new MCP tool (non-negotiable #13 — one field on an existing read), and
none for the refresh, which is an off-prem call. Not a feature module
(#14) — it extends the existing zone resource rather than adding a
top-level family.

---

## 23. Reference summaries — drift report coverage, PowerDNS-only records, pools

_Moved here from the README feature tour (#3410), so the detail stays in the documentation._

### Record-level drift report

per zone, AXFR the live zone from every server in the group and diff it against the database: *extra on server* (someone edited the host by hand), *missing on server* (a change never landed), *in sync*. Strictly read-only — it never applies anything, and the Sync path stays the way you push. A changed value shows as a missing+extra pair, because the diff key includes the value. Split-horizon zones carry a caveat banner: a transfer is addressed by zone *name*, so the server answers from whichever view matches the control plane's source address. **Driver coverage: every driver except PowerDNS**, which implements no record pull at all. Windows Path B, the cloud drivers and agentless Technitium (`technitium_api`) pull over an API; agent-managed BIND9 and Technitium use a TSIG-signed AXFR, because their agents grant transfer to the group's key rather than to an address ([#734](https://github.com/spatiumnorth/spatiumddi/issues/734)) — a group with no TSIG key reports that rather than a bare refusal

### PowerDNS-only record types

synthesised at query time by `pdns_server`, so they have no BIND9 equivalent:
  - **ALIAS** — an apex CNAME-equivalent. Lets `example.com` itself point at a cloud load balancer's hostname, which a real CNAME can't do at the apex without breaking the SOA / NS rrset
  - **LUA** — scripted answers (health-aware, client-aware, arithmetic). **Security boundary worth stating plainly:** LUA record scripts execute inside the `pdns_server` process, so anyone who can author one has code execution in your DNS daemon. **Creating a LUA record, or changing an existing one's value, needs a superadmin** (#3637) — the DNS Editor role, which otherwise holds `admin` on `dns_record`, is refused with a 403 on the record create / update, bulk create, zone-file and spreadsheet import, and create-zone-from-template routes, and the refusal is audited. The snippet menu offers `ifportup` / `ifurlup`, which make the DNS server probe TCP ports and fetch URLs, so it is held to the same bar as GSLB pool health checks. Deleting a LUA record follows the ordinary record `delete` permission, and existing LUA records keep serving. The PowerDNS agent turns `enable-lua-records` on for every PowerDNS server (a global setting, not per-zone metadata)

### DNS pools (GSLB-lite)

health-checked DNS round-robin.

- One DNS name returns one record per healthy + enabled member; members flip in / out of the rrset as state changes
- **Health checks**:
  - `tcp` — open-connection probe
  - `http` / `https` — status-code match with optional TLS verification
  - `icmp` — echo-request via `iputils-ping`
  - `none` — always healthy (for pools that just want manual-enable + multi-RR semantics)
- Per-pool interval (default 30 s), timeout, and consecutive-failure / consecutive-success thresholds so single flapping checks don't churn records
- **Operator UX**:
  - Top-level `/dns/pools` page — every pool across every zone with live health summary
  - Per-zone Pools tab on the zone detail page
  - Manual enable / disable per member, like a load-balancer pool
- **Driver-agnostic** — members render as regular A/AAAA records via the normal record pipeline, so BIND9 + Windows DNS serve them unchanged
- **Tradeoff (UI-warned)** — TTL races. DNS is cached client-side; a member dropping out doesn't take effect until TTL expires. This is not a real L4/L7 load balancer. Default TTL is 30 s with an inline pointer to the LB-mapping roadmap item.

## 24. Secondary zone health (issue #4732)

Drift (§12) and the zone-transfer log look at the primary. Nothing said whether
a **secondary** received a zone and kept it current: one whose transfers fail
keeps serving its old copy until the SOA expire timer runs out and then answers
SERVFAIL.

**What is reported.** A BIND9 agent reads each secondary / stub zone it holds
from `rndc zonestatus` (the serial, `next refresh`, `expires`) and the SOA
timers off the SOA it serves, and posts them every two minutes to
`POST /api/v1/dns/agents/secondary-state`. They are stored per server and zone
in `dns_secondary_zone_state`; every time column is NULL until reported, and
NULL is "unknown", never "fine". Other drivers do not report yet.

**What is derived.** `expires` is the last good refresh plus the SOA expire, so
the control plane works the last successful refresh out from it, and a refresh
is due one SOA refresh after that and retried every SOA retry. Missed attempts
are therefore an **estimate** from the secondary's own timers; rndc names no
failure reason, so none is shown. named never refreshes or retries faster than
5 minutes whatever the SOA says, so those two timers are floored at 300 s, and a
report is judged as of the moment it was taken. A copy named has dropped
(`zone not loaded`, once it expires) is reported `loaded: false`, which closes
its expiry. `expiring` needs a missed refresh as well as an expiry inside the
rule's window. Verified against BIND 9.20.30 / 9.20.31. States: `in_sync`, `lagging` (behind the
newest copy any server of the group holds), `stale`, `failing`, `expiring`,
`expired`, `never_transferred`.

**Where it shows.** Server detail, Zones tab, **Secondary health**;
`GET /api/v1/dns/servers/{id}/secondary-health` and
`GET /api/v1/dns/groups/{gid}/zones/{zid}/secondary-health`; and the
`find_dns_secondary_health` Copilot tool.

**Alerts**, both seeded **disabled** (Alerts, then enable). One event per
secondary server and zone, so a single failing server is named:

* `dns_secondary_transfer_failed`: an estimated N consecutive missed refreshes
  (default 3), or an expired copy (critical).
* `dns_secondary_zone_stale`: no successful refresh within N x the SOA refresh
  (default 3), or the copy expires within the window (default 1 day, critical).

A zone in the Trash, a paused server, a server in maintenance or being removed,
and a report older than 30 minutes are never evaluated (a silent agent is
`server_unreachable`'s). Restoring the zone resumes evaluation; purging it
deletes its rows and closes its alerts.

## 25. "What does this client see?" simulator (issue #4726)

`GET /api/v1/dns/tools/simulate?group_id=…&client_ip=…&name=…&record_type=A`
(optionally `tsig_key` and `destination_ip`), the **What does this client
see?** button on a server group's page, **Tools, DNS Simulator**, and the
`simulate_dns_query` Copilot tool answer a split-horizon support question from the control plane's own
state, **without sending a query**. It needs read on DNS groups, zones, records and
blocking lists (the response names list rules); a resource-bound API token is refused.

The result names, in order, each with a one-line reason:

* **blackhole** — a client the group's `blackhole` list matches gets no
  response at all, before any view is considered.
* **view** — views are tried in `(order, name)` order and a view needs both
  `match-clients` and `match-destinations` (pass `destination_ip` to evaluate
  the latter) to match; the first match wins. Address-match lists follow BIND:
  the first element that matches decides, `!` excludes, named ACLs are
  followed (the trace names the ACL and entry), and `key <name>` matches the
  `tsig_key`. A group with views where none matches answers `REFUSED`.
* **zone** — the longest-suffix zone the view renders; "exists only in another
  view" is called out. `allow-query` (zone, then view, then group) is checked
  for names a zone holds; a name no zone holds is governed by the recursion
  rules below.
* **response policy** — the blocking-list rule that acts first, with the
  agent's rendering semantics: an exact owner beats a wildcard and the closest
  wildcard beats a farther one; an exception for `N` covers `N` and `*.N` and
  overrides a block of the same owner (the overridden rules are listed); a
  list assigned to a view applies only to that view's clients. BIND applies
  response policy only to queries it would recurse for, so in a `recursion no`
  view, or for a client outside `allow-recursion` / `allow-query-cache`, no
  rule acts, even on a name a local zone holds, unless a list sets
  `recursive-only` to no (section on per-list RPZ options). A list's policy
  override (`nxdomain` / `nodata` / `drop`) is applied, and a rewritten record
  carries TTL 5 (BIND's default `max-policy-ttl`) unless a list sets another,
  never more than the policy zone's 60.
* **answer** — the authoritative RRset (relative CNAME / NS / MX targets read
  relative to the apex, a CNAME into another zone of the same view chased when
  the client may recurse), NODATA, NXDOMAIN, a delegation referral (followed
  by the server itself when the client may recurse), a forward, or recursion
  (the forwarders are named; the upstream answer itself is not computed). A
  name no zone holds is `REFUSED` when recursion is off or the cache ACL
  excludes the client, and a referral to the root hints when only
  `allow-recursion` excludes it.

Along a CNAME chain the first name a blocking rule covers decides the answer,
and an exception on any name ends policy for the rest of the chain. The name a
rewrite points at is not checked again. A geo-steering view gets no blocking
list when the group also has operator views: none is rendered for it. When part
of an answer has to be looked up elsewhere (a CNAME or DNAME target outside the
zones held here), the response is marked `partial`.

A view with [rebinding protection](https://github.com/spatiumnorth/spatiumddi/issues/4728)
answers `SERVFAIL` when an answer fetched from another server (recursion, a
forwarder or forward zone, a stub zone, a delegation the server follows) holds
a denied address. Upstream answers are not computed, so the simulator adds a
**rebinding** step at each such point with the ranges that apply to the type
asked. The allowed domains are matched against the name that owns the address
record, not the name asked, so the step for an allowed name still says that an
alias leading outside them is refused. Zones the server holds (secondaries
included) and response-policy records are not filtered.

A forward zone is REFUSED to a client that may neither recurse nor read the
cache; one that may only read the cache gets a referral. A forward zone
with no forwarder, and a secondary or stub zone with no primary, are not served
(the agent renders none) and are noted. The data of a **secondary or stub**
zone lives on its primaries, so the answer is `UNKNOWN`, never a guessed
NXDOMAIN.

Limits are listed in the response's `notes`: `localnets` cannot be evaluated
and counts as not matching, the SOA and the apex NS set are generated by the
agent and are not computed, and DNSSEC and negative caching are not modelled.
The rules are BIND9's: a group with Windows, cloud, PowerDNS or Technitium
servers is told that those may answer differently. The answer is the cold-cache
one: a client the zone's `allow-query` refuses can still be served from the
view's cache, which only a live query shows.

**Verify live** (in the UI) sends the same name and type to one enabled server
of the group on port 53, through `POST /api/v1/tools/dig`, so it needs the
`tools.network` feature module and the `use_network_tools` permission, and only
runs when pressed. The query leaves from the control plane's own address, not
the simulated client's, and carries no TSIG key: a difference can mean only
that the server treats the two addresses differently. TTLs are not compared. A
`SERVFAIL` for a partly computed answer that rebinding protection filters is
reported as not compared.

## 26. Delegation health (issue #4736)

A zone can be served correctly and still be unreachable because the delegation
above it is wrong: the parent's NS set names a retired server, glue points at an
old address, the parent and the zone's own apex NS disagree, or the parent
publishes a DS the zone no longer signs with. `delegation.py` computes the
records a delegation should hold when you create it; the delegation health check
re-compares them afterwards.

**What is compared.** What the parent publishes (NS set, glue, DS) against what
the zone serves (apex NS, the addresses of its in-zone NS names, the DS the
signer reported, #49). Findings: `lame` (a parent nameserver that does not
answer authoritatively for the zone), `ns_mismatch`, `glue_missing`,
`glue_mismatch`, `single_ns` (warning), `ds_mismatch`, `ds_stale` (the parent
holds a DS for an unsigned zone), `ds_missing` (warning), `no_delegation`.
Status is `unhealthy` when any finding is an error, `warning` when only
warnings, `healthy` otherwise. `skipped` (nothing to compare: no parent, a
secondary / stub zone, a public zone with the lookup off) and `error` are
never read as healthy, and never raise the alert.

**Where the parent's side comes from.** A zone whose parent is a primary zone in
the same server group and view is compared against that parent's own records,
and its nameservers are probed (an SOA query, recursion off, must come back with
the AA bit): no traffic leaves the install. A zone with no parent in the group
whose name the scope classifier (section 22) calls `public` is looked up in the
public DNS: a recursive resolver finds the parent's nameservers, which are then
asked for the delegation. That is an outbound connection, so it has its own
switch, off by default, listed in [PRIVACY.md](../PRIVACY.md). Private, reverse
and undelegated names are never looked up. An address that sits in an IPAM
subnet marked do-not-probe (#722) is not probed.

**Switches** (Settings, DNS, **Delegation health**): the scheduled sweep
(`dns_delegation_check_enabled`, every six hours, skipped in platform
maintenance mode) and the public lookup (`dns_delegation_public_lookup_enabled`).
Each query has a 3 s timeout, a zone gets 40 s in all, and a sweep stops after 20
minutes and starts with the stalest zones next time.

**Where it shows.** Zone detail, **Delegation** (with Check now); the
**Delegation health** list under DNS; `GET /api/v1/dns/delegation-health`,
`GET` and `POST .../zones/{zid}/delegation-health[/check]`; and the
`find_dns_delegation_health` Copilot tool (it reads the stored result and sends
nothing). The alert `dns_delegation_unhealthy` (seeded **disabled**) raises one
event per zone: critical for an error finding, warning for a lone warning.

## 27. Dangling records (issue #4723)

IPAM and DNS drift apart: a host is decommissioned and its IPAM row freed or
deprecated, but its A / AAAA record, which arrived through an import, DDNS or a
direct zone edit, keeps resolving. `GET /api/v1/dns/dangling-records` lists the
forward records whose address IPAM says nobody holds, computed live from the
signals SpatiumDDI already keeps:

| Reason | Meaning |
|---|---|
| `no_subnet` | the address is in no live subnet, so IPAM knows nothing of it |
| `unallocated` | in a subnet, but with no IPAM row or one marked `available` |
| `decommissioned` | the IPAM row is `deprecated`, or its `decom_date` (#46) has arrived |
| `dead` | the row is `allocated` but discovery (#23, as in the stale-IP report #45) has not seen it for `stale_days` (default 90); never-seen rows only with `include_never_seen=true` |

A record is flagged only when **no** IPAM row for that address is healthy (the
same address can live in two spaces). Filters: `group_id`, `zone_id`, `reason`;
paged with `page` / `page_size`; `counts` tallies every flagged record per
reason. Records in a view carry `view_id` / `view_name`. Records mirrored from
an integration (Kubernetes, Tailscale, NetBird) or managed by a DNS pool are
left out, since the next sync would re-create them. A zone-bound API token sees
only its own zones. A `dead` verdict skips `auto_from_lease` rows and, for
never-seen rows, subnets under `do_not_probe` (#722), set on the subnet itself
or inherited from a block above it or from its IP space: discovery never probed
them. The IPAM evidence fields (`ip_address_id`, `subnet`, `ip_status`, dates)
are returned only to a caller who can also read `ip_address` and `subnet`; the
reason is always returned.

The report endpoint deletes nothing. The **Dangling records** page (DNS section)
lets you tick rows, shows the exact records in a confirm dialog and then calls
each zone's bulk-delete. To do it by API, send a
zone's flagged `record_id`s to that zone's `POST .../records/bulk-delete`: it
soft-deletes to Trash (one batch restore), retracts the records from the
servers and audits each one. Also the `find_dangling_dns_records` Copilot tool.

## 28. Zone transfer log (issue #4495)

A BIND9 server logs every zone transfer it serves and every request it refuses.
SpatiumDDI used to collect none of it, so "who transferred this zone?" and "who
asked and was turned away?" had no answer short of reading `named`'s own log.

**What is collected.** The BIND9 agent routes named's `xfer-out` and `security`
log categories to the file its query-log shipper already tails
(`/var/log/named/queries.log`), whether or not query logging is on; both
categories also keep their default destinations (syslog / stderr). The lines
travel on the same stream as queries, with the same batching and the same
outage spool, and the control plane parses them at ingest into one row per
`started` / `completed` / `refused` / `failed` line: time, server, zone, view,
client address and port, AXFR or IXFR, the TSIG key the client signed with,
serial and bytes. A signed transfer carries the key on both its
`started` and `ended` lines. NOTIFY lines are not kept (they are the primary
talking to its own secondaries). The agent's own loopback AXFRs (the dynamic
zone ingest-back, #641) are not stored; a loopback refusal is. A refused request
for a zone the group does not hold is kept, unattached to any zone: that is what
a probe looks like. Because `security` also carries every denied query and
bad TSIG signature, the agent's shipper drops those lines before its buffer and
outage spool; only transfer lines of that category are shipped. BIND9 only; PowerDNS, Windows DNS and
Technitium are follow-ups, and the cloud drivers have no transfers.

**Where it shows.** The **Transfers** tab on a zone, `GET
/api/v1/dns/groups/{gid}/zones/{zid}/transfers` (filters `result`, `client_ip`,
`hours`; `limit` up to 500 and `offset`), gated like the rest of the zone, and
the `find_zone_transfers` Copilot tool (on by default). Kept for 30 days, like
RPZ hits, not the 24 hour query-log window: a transfer is a rare event and "who
read the zone last week" is the question. There is no setting for it.

**Alerts**, both seeded **disabled** (Alerts, then enable; collection does not
wait for them). One event per zone and client address:

* `dns_transfer_refused`: at least N requests refused within an hour (default 3).
* `dns_transfer_unexpected_client`: a transfer completed in the last day to an
  address that is not one of the group's servers (host or last agent address),
  loopback, or an address or network in the zone's `allow_transfer` /
  `also_notify` (the group's where the zone leaves it unset; a named ACL is
  expanded), and not signed with a key SpatiumDDI generated for the group: its
  own TSIG key or, with views, a view's transfer key (the control plane's
  own AXFRs, such as the drift report, identify themselves that way). `any` and
  `none` are keywords, not peers.

A zone in the Trash is never evaluated. Per-server log lines are only as
current as the agent, so a server on an older agent contributes nothing.

## 29. Query-log detections — DNS threat analytics (#699)

Four independent detections run over the query log SpatiumDDI already
collects (§21 and [OBSERVABILITY.md](../OBSERVABILITY.md), the agent log viewer).
There is no extra capture and no response inspection: the BIND9 query log
records the question, never the answer. The module is
`security.dns_threat`; its REST surface lives under `/api/v1/dns-threat/`.

| Detection | What it looks for |
|---|---|
| **Tunneling** (iodine / dnscat2 / dnsteal) | Long, high-entropy labels, many unique subdomains under one parent domain, and an elevated TXT / NULL / CNAME ratio. |
| **DGA** | A *crop* of implausible registrable names. Structurally the inverse of tunneling (many different parents, not many children under one), so it scores separately. |
| **C2 beaconing** | Inter-arrival regularity. A callback on a timer barely varies, which almost nothing human-driven does. It catches a beacon using one short, ordinary name that scores zero on content. |
| **RPZ hit attribution** | A single blocked lookup is not a problem, but a host generating thousands of them is an infected machine announcing itself. Per-hit rows are in §21.4. |

Surfaces:

- A **Threat** tab on the Logs page, and a card on the Security dashboard,
  both deep-linked to the client IP.
- An alert rule that fires from the detections (see
  [OBSERVABILITY.md §9.1](../OBSERVABILITY.md#91-in-app-alerts-framework-native)).

Two things to know before turning it on:

- **It is default-off, because it reads the names clients look up.** The
  module is enabled per install under Features & Integrations (`/admin/features`), in line with
  the [privacy statement](../PRIVACY.md).
- **It needs query logging on at least one DNS group.** With no query log
  there is nothing to score.

Reading the detections needs the `read` action on `server` (see
[PERMISSIONS.md](../PERMISSIONS.md)); the delegated DNS Editor role does
not hold it.
