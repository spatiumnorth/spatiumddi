---
layout: default
title: Privacy
description: SpatiumDDI collects no telemetry, no analytics and no account data — and this page lists every outbound connection the software can make, what each one sends, and how to turn it off.
---

# Privacy: your data stays yours

SpatiumDDI collects **no telemetry, no usage analytics, no crash
reports, and no account or registration data**. There is no
phone-home, no license server, no sign-up, and no project-controlled
endpoint the software talks to. Everything you put in it — zones,
records, leases, subnets, credentials, query logs, audit history —
lives in *your* PostgreSQL on *your* infrastructure, and the
maintainers have no way to see it and do not want it. The
documentation site and the web UI use no analytics or tracking
scripts.

The software makes no outbound connection you did not configure, with
one exception: a **daily anonymous check of GitHub for a newer
release** (an unauthenticated GET; GitHub sees your IP address and
nothing about your install). Turn it off under **Settings →
Application → Updates → Check for GitHub Releases**, or run fully
air-gapped — every feature works with no internet access at all.
Optional features that do reach third parties (Fingerbank device
profiling, the Operator Copilot's LLM provider, Let's Encrypt,
blocklist feeds, cloud DNS / integration mirrors, the whois and RBL
tools) are off until you configure them,
and the table below lists exactly what each one sends and to whom.
There is no telemetry endpoint to opt out of, because there is no
telemetry endpoint. That is a design constraint, not a current state:
[CLAUDE.md](https://github.com/spatiumnorth/spatiumddi/blob/main/CLAUDE.md)
non-negotiable #17 forbids adding one, and a CI test
(`backend/tests/test_outbound_hosts_documented.py`) fails the build
when a hostname appears in the backend or the agents that is not
documented on this page.

---

## 1. What is never collected

| | |
|---|---|
| Usage analytics / product telemetry | None. No counters, no feature-usage pings, no "anonymous statistics" toggle, because there is nothing behind it. |
| Crash / error reporting | None. Errors go to your structured logs and the in-app diagnostics table. No Sentry, no Bugsnag, no third-party error sink. |
| Accounts / registration / licensing | None. SpatiumDDI has no account system of its own, no activation, no entitlement check, and no trial timer. Apache 2.0, run it. |
| Your DDI data | Never leaves your PostgreSQL unless you configure something that sends it (an integration to your own controller, a backup target you own, an alert webhook you point somewhere). |
| Web UI tracking | The frontend loads no external script, font, image, or CDN asset. `frontend/index.html` pulls exactly one file: the app bundle from your own server. (Until #1353 the MFA enrolment screen fetched its QR code from `api.qrserver.com`, sending the TOTP secret with it; see §8.) One exception, on one page: the API reference at `/api/redoc` shows ReDoc's "API docs by Redocly" footer logo, an image your browser fetches from `cdn.redoc.ly` when you open that page, carrying nothing but your IP address and the usual browser headers (the Content-Security-Policy allows it there and nowhere else). Blocked or air-gapped, the page loses only the logo. |
| Docs site tracking | `www.spatiumddi.com` is a static Jekyll site with no analytics tag, no tracker pixel, and no third-party font or CDN include. |

## 2. The one connection that is on by default

**Daily GitHub release check** — `GET https://api.github.com/repos/spatiumnorth/spatiumddi/releases/latest`

Fired once a day by Celery Beat
(`backend/app/tasks/update_check.py`), so the UI can tell you a newer
release exists. It is:

* **unauthenticated** — no token, no identifier, no cookie;
* **empty in the outbound direction** — the request carries no version
  string, no install id, no counts, no hostnames. Nothing about your
  deployment is in it;
* **anonymous to us and visible only to GitHub** — GitHub sees the
  source IP address and an HTTP client User-Agent, exactly as it would
  if you loaded the releases page in a browser. SpatiumDDI's
  maintainers operate no server in this path and receive nothing.

It is on by default because it is genuinely empty and because an
operator who does not know a security fix shipped is worse off than
one whose firewall logged a daily GET to GitHub. If you would rather
it did not happen, one toggle stops it:

**Settings → Application → Updates → Check for GitHub Releases** (or
`PlatformSettings.github_release_check_enabled = false`). With it off,
the task returns immediately and opens no socket. Nothing else in the
product degrades — you simply do not get the "update available" pill.

## 3. Every outbound connection, in full

This table is normative. A hostname that appears in `backend/app` or
in an agent package under `agent/` — or a public IP address in an agent
package — and not here fails CI (see §8).

### 3.1 Enabled by default

| Connection | What is sent | Turn it off with |
|---|---|---|
| `api.github.com` — daily release check | Anonymous GET. GitHub sees your IP + User-Agent; nothing about the install. | Settings → Application → Updates → *Check for GitHub Releases* |

That is the whole list.

### 3.2 On demand — only when an operator clicks

| Connection | Feature | What is sent |
|---|---|---|
| `api.github.com` | The Releases view / Appliance → Fleet → Upgrade images (`services/appliance/releases.py`) | Anonymous GET for the release list and appliance-image asset names. |
| `data.iana.org` | Settings → DNS → TLD Registry → *Refresh now* (#986) | **Nothing.** An unauthenticated GET of one public file, `data.iana.org/TLD/tlds-alpha-by-domain.txt`. |
| The RDAP hosts of §3.3 (`data.iana.org`, the RIR hosts, the TLD registries' own servers), and for a domain whose TLD IANA lists no RDAP server for, the registry RDAP and WHOIS hosts of §3.3 | The *Refresh WHOIS* button on a Domain or an ASN (#85, #6190) | The domain name or ASN being looked up. These are public registry queries, so the registry learns what you asked about. This is the manual twin of the scheduled refresh in §3.3, which is **not** on-demand. |
| `crt.sh` | TLS certificate → *Certificate Transparency* cross-reference | The hostname being checked. Explicitly on-demand, never run by the scheduled probe, and the matching copilot tool ships disabled. (The separate scheduled Certificate Transparency watch, which is off by default, is in §3.3.) |
| RBL / DNSBL zones (`zen.spamhaus.org`, `bl.spamcop.net`, …) | Administration → DNS Blocklists (DNSBL / RBL), or an IP address's Reputation section | A DNS query encoding the IP being checked, to the list operator's resolver. |
| The host's own name (a name lookup only) | Appliance → Logs & Diagnostics → *Run check*, and the diagnostics bundle and support bundle, which each run the self-test while generating (#3307). The support bundle runs it on appliances only | A DNS query for this host's own hostname, sent over UDP to each nameserver in the host's `/etc/resolv.conf`, to check the configured resolver answers (any reply, NXDOMAIN included, counts). It is a name the install owns, so it needs no internet: an air-gapped install passes (#4799). Earlier releases looked up `registry-1.docker.io` here, which always failed offline; that lookup is gone. Never scheduled, never run at startup. |
| Public resolvers | Tools → DNS propagation check | The name being queried, to each resolver in the chosen set. |
| Whois / RDAP servers | Tools → whois | The name or IP being looked up. |

Everything in this section is a per-click action with a visible result
(the self-test lookup also runs when you generate a diagnostics or support
bundle); nothing here runs on a schedule. (The RDAP lookups behind a Domain or ASN
*do* also run on a schedule, once you have created such a row. They are
listed in §3.3 for that reason.)

### 3.3 Off until you configure them

| Connection | Feature | Default | What is sent |
|---|---|---|---|
| The DNS root servers, or your forwarders — **from your managed BIND9 servers** | Trust-anchor telemetry ([RFC 8145](https://www.rfc-editor.org/rfc/rfc8145)) | **off** — a per-server-group option (DNS → server group → Options → *DNSSEC Validation*, or `trust_anchor_telemetry` on the group options API). Every group renders `trust-anchor-telemetry no;` unless you turn it on | About once a day, a query for `_ta-<key tags>` toward the root, naming which DNSSEC root keys this resolver trusts. No data about your zones, clients or install beyond the key tags and the address the query leaves from. See §3.5. |
| RBL / DNSBL zones | Scheduled DNSBL monitoring | off — `dnsbl_monitoring_enabled=false`, **and** every catalogue list ships disabled, so both a master switch and a per-list opt-in are required | A DNS query encoding each monitored IP, to the list operator's resolver. |
| The public DNS: the system resolver, then the nameservers of the zone's parent (for `example.com` those of `com`, which are not enumerable here) | DNS delegation health (#4736), for a zone whose name the scope classifier calls **public** and which has no parent zone in its server group | off — `dns_delegation_public_lookup_enabled=false`, and the scheduled sweep itself is off (`dns_delegation_check_enabled=false`). A zone with a parent in its own group, and every private, reverse and undelegated zone, is checked against the group's own records and nameservers and sends nothing off-prem. A manual "Check now" on a public zone honours the same switch | Ordinary DNS queries for the zone's name (NS, DS, SOA) and its nameservers' names (A, AAAA), sent to the resolver and to the parent's nameservers. The zone names you serve are the payload; nothing else. |
| `standards-oui.ieee.org` | MAC vendor database refresh | `oui_lookup_enabled=false` | Nothing — a CSV download. |
| `api.fingerbank.org` | DHCP device profiling | off; requires **your** Fingerbank API key | **Sends observed fingerprints**: DHCP option 55, option 60, and the client MAC address. The most identifying outbound call in the product — read `docs/features/DHCP.md` before enabling it. |
| `api.openai.com`, `generativelanguage.googleapis.com`, Azure OpenAI (`<your-resource>.openai.azure.com`), Anthropic | Operator Copilot | off; no provider is configured out of the box | **Sends prompts and tool results** — which can include hostnames, subnets, record data and, from the audit log, the source IP addresses of changes — to whichever provider you point it at. Can be fully on-prem: Ollama, vLLM and LocalAI all work through the `openai_compat` driver, in which case nothing leaves your network. If **Copilot Watch** (#4405, off by default) is enabled it makes the same connection unattended, on a schedule and when an alert changes, and is limited to on-prem providers unless an operator allows a hosted one. |
| `acme-v02.api.letsencrypt.org`, `acme-staging-v02.api.letsencrypt.org`, or any ACME directory you name | Embedded ACME client (#438) | off | A standard ACME order: the domains you are requesting a certificate for. Those names end up in public Certificate Transparency logs — that is how public CAs work, not something SpatiumDDI adds. |
| `crt.sh` | **Scheduled Certificate Transparency watch** (#4735). Celery Beat fires `ct-watch-check` every 5 minutes; it looks up at most three due domains per tick, five seconds apart, each domain once per its own interval (default 24 h, 1 to 168 h). | **off.** The `security.ct_watch` feature module ships disabled, and nothing is looked up until you add a domain to watch (by hand, or by ticking zones in a picker; no zone is ever added automatically). Switching the module off stops the task, as does maintenance mode. | **The watched domain names.** Every lookup is `GET https://crt.sh/?q=%<domain>&output=json&exclude=expired`, so crt.sh, and anyone who can see its traffic, learns which domains you are watching and when. Nothing else is sent: no certificate data, no identifier of your install. The request goes through the control plane's guarded fetch (http / https only, the SSRF checks, no redirects, an 8 MiB response cap and a timeout). |
| Blocklist feed hosts (Hagezi, OISD, AdGuard (incl. the HostlistsRegistry mirror that serves URLhaus), 1Hosts, StevenBlack, phishing.army, easylist.to, … — the catalogue is `backend/app/data/dns_blocklist_catalog.json`) | RPZ blocking lists | off per list | Nothing — an HTTPS download of the list, once per refresh interval, per list you subscribed to. |
| `adguardteam.github.io` (`/HostlistsRegistry/assets/services.json`) | Content filtering — per-service blocking catalogue (#3298) | off — the `dns.content_filtering` module ships disabled, **and** its services feed is a separate switch on the Blocklists page that is off until an operator turns it on | Nothing — a plain HTTPS `GET` of one JSON file, once a day while enabled, over TLS with the usual SSRF guard, a size cap and no redirect to another host. No identifiers, no query data. The file (GPL-3.0, AdGuard) is cached in the database and is never bundled with SpatiumDDI. |
| `api.cloudflare.com`, `api.hetzner.cloud`, `api.linode.com`, `api.vultr.com`, `api.digitalocean.com`, plus the AWS / Azure / Google SDK endpoints | Agentless cloud DNS drivers | off; one server row per provider | Zone and record operations, with **your** credentials, to **your** tenant. |
| `api.meraki.com`, `api.netbird.io`, `api.tailscale.com`, `login.tailscale.com`, `api.ui.com` | Vendor-hosted integration mirrors (Meraki, NetBird, Tailscale, UniFi cloud) | off; one target row each | Read-only API calls with your credentials to your own tenant. Self-hosted integrations (Proxmox, OPNsense, PAN-OS, FortiGate, Kubernetes, Docker, …) reach only the address you type. |
| Your vCenter Server (the host and port you enter on the vSphere page) | VMware vSphere integration mirror (#4740) | off — the `integrations.vsphere` module is disabled by default, and nothing is contacted until you add a target | A vSphere Automation REST session opened with **your** vCenter username and password (HTTP Basic, TLS verified unless you untick it), read-only inventory and guest-networking calls, then the session is deleted. Nothing goes anywhere else. |
| The grid master URL **you** enter (Infoblox WAPI, `https://<your grid master>/wapi/<version>/`) | **Commercial DDI mirror** (#4729). Beat sweeps `migration.ddi_mirror` targets every 30 s, each at its own interval (default 15 min, minimum 60 s). | off; `migration.ddi_mirror` ships disabled, and nothing is contacted until you add a source. TLS is verified by default; turning that off is an explicit per-source setting. | Read-only `GET` requests (paged, one at a time) with **your** credentials, to the one address you typed, listing its networks, ranges, fixed addresses, host / A / PTR records, zones and views. Nothing is written to the source. |
| `data.iana.org/rdap/dns.json`, then the RDAP server the IANA bootstrap names for the domain's TLD (for example `rdap.verisign.com` for `.com`; the host depends on the TLD, so it is not enumerable here) | **Scheduled domain registration refresh** (#87). Celery Beat fires `refresh_due_domains` every hour; each Domain row is re-queried once its `next_check_at` has elapsed, by default every 24 h (`domain_whois_interval_hours`, 1 to 168). Creating a Domain row also queues an immediate lookup. | **Armed by data, and switchable.** The first Domain row you create starts a daily off-prem query for that row. **Features & Integrations → Domains** (`network.domains`) is the switch. It is **off on a fresh install**, so nothing is sent until you turn it on to create the first Domain row; on an install upgraded with Domain rows already present it resolves on (no row is seeded; an explicit setting always wins), so registration tracking keeps working. Off, the Domains pages and API answer 404, and the hourly sweep and the lookup queued at create time make no RDAP call at all. A name with no registry (reserved, reverse, or undelegated per the IANA list) is marked `n/a` and not queried. A fresh install makes no such call. | The domain name. The bootstrap fetch (cached 6 h) sends nothing. |
| `rdap.identitydigital.services` (`.io`) and `rdap.denic.de` (`.de`), **HTTPS** | **Domain registration refresh at a registry's own RDAP server** (#6190): these two registries run one that IANA's bootstrap does not list, so SpatiumDDI names it itself. Asked first for `.io` and `.de` domains, by the same sweep, create-time lookup and *Refresh WHOIS* button as the row above, and by the Copilot's `lookup_whois_domain` tool once you enable it. If IANA lists the TLD later, IANA's server is used instead. At most once every 24 h per domain by the sweep, one name at most once a minute, queries to one server at least 3 s apart, 20 names per TLD per sweep, and the same pause after a rate refusal as for WHOIS below. When the server fails, the WHOIS row below is used for the same lookup; a "no such domain" answer is not asked again over WHOIS. | **The same switch**: `network.domains`, off on a fresh install. On an install that already has Domain rows under `.io` or `.de`, upgrading starts daily lookups by itself while the module is on. | The domain name. Sent directly, not through `HTTP_PROXY`; no redirect is followed and a server that does not resolve to a public address is not contacted. The answer is reduced to registration facts before it is stored: no contact name, phone number or address. |
| `whois.iana.org`, then the WHOIS server IANA names for the TLD: `whois.nic.io` (`.io`), `whois.nic.us` (`.us`), `whois.nic.me` (`.me`), `whois.denic.de` (`.de`) and `whois.educause.edu` (`.edu`). The host comes from IANA's answer, so a registry that moves its server is followed. All **TCP 43, unencrypted** | **WHOIS lookup of the domain registration refresh** (#6190), for a TLD the RDAP bootstrap lists no server for. `.us` and `.me`, plus `.io` and `.de` only when their RDAP server above fails for another reason than a rate refusal: the same sweep, create-time lookup and *Refresh WHOIS* button as the row above. **`.edu`: only when a person presses *Refresh WHOIS*** (or calls `POST /domains/{id}/refresh-whois`), because the registry does not allow automated lookups; the sweep, adding the domain, *Bulk refresh WHOIS* and the Copilot tool (also over MCP) send nothing, to IANA or the registry. A row answered this way is asked by the sweep at most once every 24 h, one name at most once a minute however often *Refresh WHOIS* is pressed, queries to one server are at least 3 s apart, one sweep asks at most 20 names per TLD, and a refusal for rate reasons pauses that server for 1 h, doubling up to 24 h. | **The same switch**: `network.domains`, off on a fresh install. On an install that already has Domain rows under `.io`, `.us`, `.me` or `.de`, upgrading starts daily lookups by itself while the module is on; `.edu` rows stay unasked until Refresh. Registries have their own terms of use for WHOIS; turning the module off stops the sweep, the create-time lookup and the button. The Copilot's `lookup_whois_domain` tool is a separate switch: disabled by default, and once enabled it makes the same lookup for the name it is asked about, except for `.edu`. | `whois.iana.org` gets the **TLD only** (`edu`), cached 6 h. The registry gets the domain name, and only for `.edu`, `.io`, `.us`, `.me` and `.de`, the registries SpatiumDDI reads; for any other TLD no domain name is sent. `.co` is never asked: its registry does not allow storing the data. A server that does not resolve to a public address is not contacted. Contact names, phone numbers and addresses in an answer are not stored. |
| `rdap.arin.net`, `rdap.db.ripe.net`, `rdap.apnic.net`, `rdap.lacnic.net`, `rdap.afrinic.net` | **Scheduled ASN registration refresh** (#85). Beat fires `refresh_due_asns` every hour; each public ASN row is re-queried once due, by default every 24 h (`asn_whois_interval_hours`, minimum 1). The RIR is chosen from the bundled IANA delegation table, so this path does not contact `data.iana.org`. Private ASNs are skipped. | **Armed by data.** ASN rows can only be created through the `network.asn` module, which ships off, so a fresh install has no rows. The sweep does nothing while `network.asn` is off (#2279), so switching the module off stops it even when rows exist. | The AS number. |
| `rpki.cloudflare.com` (default) or `rpki-validator.ripe.net` (`rpki_roa_source`) | **Scheduled RPKI ROA refresh.** Beat fires `refresh_due_roas` every hour; every public ASN row without ROAs yet, or whose ROAs are due, is reconciled against the source's global ROA dump (about 100 MB, streamed once per sweep). Default cadence is 4 h (`rpki_roa_refresh_interval_hours`, 1 to 168). | Same as the ASN refresh: no rows, no call on a fresh install, and the sweep does nothing while `network.asn` is off (#2279). | **Nothing.** A GET of the public dump; ASN numbers are matched locally. |
| `stat.ripe.net`, `www.peeringdb.com`, `ris-live.ripe.net`, `rpki.cloudflare.com`, `rpki-validator.ripe.net` | BGP Looking Glass enrichment and prefix-hijack monitoring (`bgp_monitoring_enabled`); the two RPKI hosts are also reached by the scheduled ROA refresh above | off — the `network.asn` feature module; its scheduled ROA refresh and hijack poll do nothing while it is off (#2279), and the hijack poll also needs `bgp_monitoring_enabled`; the RIS Live stream is a separate process behind `BGP_RIS_LIVE_ENABLED` (default false) | The ASN or prefix being enriched. |
| Your NetBox or phpIPAM instance (the URL you type; no project-controlled host) | IPAM migration importers (`ipam.import.netbox`, `ipam.import.phpipam`; #36, #4734) | **off** — nothing is contacted until a superadmin runs a test, preview or commit against a URL they enter; nothing is stored, and the URL and credentials are used for that one request | Read-only API calls (GETs, plus one login POST when phpIPAM is given a user and password) with **your** token, app code or user / password, to the address you typed; TLS is verified unless you tick the opt-out. Never scheduled. |
| Your alert / notification endpoints (Slack webhook, generic webhook, SMTP relay) | Alerting; scheduled report email (#4494) | off until a channel is configured (and, for reports, a schedule created) | The alert payload, or the scheduled report as a mail, to the URL or relay you entered. |
| Your typed-event webhook URLs (Admin → Webhooks) | Event webhooks, including `alert.fired` / `alert.resolved` (#2145) | off until a subscription is created | The event body, HMAC-signed, to the URL you entered. For changes: the audit row (action, resource, result, the user's name and sign-in source, the **source IP address** of the request, old and new values with credentials redacted). For alerts: rule, severity, subject, message, timestamps, link. |
| Your audit-forward endpoint (syslog collector, webhook URL or SMTP relay) | Audit forwarding | off | Audit rows, to the URL, host or relay you entered: action, resource, result, the user's name and sign-in source, the **source IP address** of the request, and the old and new values with credentials redacted. A row can hold the old and new values of an edit and the whole of a permanently deleted address, reservation, pool or DNS record (host names, MAC addresses, descriptions, tags, custom fields). Typed-event webhooks carry the same values. |
| Your dnstap collector (the host and port in a DNS server group's Options → dnstap) | **BIND9 dnstap** (#5974), sent by the DNS agent on each server of the group, not by the control plane | **off** — dnstap is off for every group, and its default target when switched on is a file inside the DNS server's container, which sends nothing | **Client identities.** One record per DNS message of the chosen types (client and server address and port, transport, name asked, type, response code, time), optionally sampled or limited to named zones, as plain unencrypted JSON over TCP or syslog UDP to the address you typed. |
| Your syslog collector (a syslog forward target's host and port) | **DNS query log and DHCP activity log forwarding** (#4545) | **off** — two per-target switches, both false on every new and every existing target; syslog targets only | **Client identities.** One event per DNS query (client address and port, name asked, type, response code, server) or DHCP log message (MAC, IP, Kea message code, server), optionally filtered or sampled, to the host and port you entered, over UDP, TCP or TLS. Nothing is sent until you tick a stream on a target. |
| Your backup destination (S3, Azure Blob, GCS, WebDAV, SMB, FTP, SCP, NFS, a git repository, or any HTTPS receiver you name) | Backup targets | off; local volume by default | The encrypted backup archive, to the destination you configured. The `https_put` kind sends it to a URL you type — an Artifactory or Nexus repository, a presigned S3 URL, an internal receiver — so it goes exactly where you point it and nowhere else; the URL is checked against the SSRF guard and redirects are not followed, so the archive cannot be re-sent to a third address. The `nfs` kind connects to the server and export you name, over AUTH_SYS, which is unauthenticated (see SYSTEM_ADMIN.md). The `git` kind runs `git` against the HTTPS or SSH repository URL you type and pushes each archive there as a commit; credentials are your token or deploy key, the SSH host key is pinned to the `known_hosts` you supply, and the URL is checked against the SSRF guard. |

### 3.4 Appliance host (OS-level, not the application)

The OS appliance is a Debian host, and a Debian host talks to the
network the way Debian hosts do:

| Connection | Default | Change it under |
|---|---|---|
| `pool.ntp.org` — time sync | on | The disk installer's **Time source** screen (or the `ntp_servers` preseed key) sets it at install; Appliance → Fleet → Services → NTP changes it afterwards. Point it at an internal server or a unicast peer. Leaving it blank at install means **no time source at all** ([#1002](https://github.com/spatiumnorth/spatiumddi/issues/1002)): the installer comments out Debian's own `pool` directive and the `/run/chrony-dhcp` sourcedir, and seeds the platform's server list empty so the control plane's first config push does not put the pool back. `chronyd` then runs with no sources and reports `Not synchronised`, which is what an air-gapped site with a trusted RTC is asking for. Clearing the server list under Appliance → Fleet → Services → NTP does the same thing on an appliance that is already running |
| `github.com` — SSH public keys, **only if you ask** | off | The disk installer's **SSH public key** screen: typing a bare username there fetches `https://github.com/<user>.keys`. Typing a URL fetches that URL instead, and picking "Paste" or "No key" fetches nothing. One `GET`, no request body, nothing about the install is sent |
| The control-plane URL you type — an `/api/v1/version` probe | off (Additional-node installs only) | The disk installer probes the URL you entered before it wipes the disk, so a typo is caught while it is still correctable. One `GET` to **your own** control plane |
| Your default gateway — one ICMP echo | on (pre-flight screen) | The installer's pre-flight check pings the LAN gateway to show whether it answers. LAN-local; there is deliberately no internet-reachability probe |
| Debian APT mirrors (`deb.debian.org`, `security.debian.org`) | host default | Appliance → Fleet → Services → APT sources — managed repositories, an internal mirror, or a proxy |
| `ghcr.io` — container image pulls at slot upgrade | only during an upgrade | Not needed at all if you upgrade from an uploaded slot image; the ISO already carries every image it runs |

None of this is SpatiumDDI-specific traffic and none of it carries
your DDI data.

### 3.5 DNS and DHCP servers SpatiumDDI runs

The connections above are made by the control plane or the appliance
host. The DNS and DHCP service containers otherwise reach the control
plane and the addresses you configure on them (forwarders, failover
peers, DDNS targets) — plus whatever answering your clients' queries
needs, since they are DNS servers: a recursive BIND9 group with no
forwarders resolves from the root servers, as any recursive resolver
does. SpatiumDDI picks no upstream for them.

**PowerDNS ALIAS records** resolve their targets at query time through
the group's own forwarders, over plain DNS (port 53): the list you set
under the group's server options, which a PowerDNS group otherwise does
not use. With no forwarders, or with forwarders over TLS, HTTPS or QUIC
(which PowerDNS's `resolver=` cannot speak, and which SpatiumDDI will not
downgrade to plaintext), ALIAS expansion is off and the API refuses a new
ALIAS record. Builds before #1353 rendered `resolver=1.1.1.1,8.8.8.8`
into every PowerDNS server instead, sending ALIAS targets to Cloudflare
and Google; an upgrade replaces it. A PowerDNS group that already serves
ALIAS records and has no forwarders stops expanding them (A and AAAA
queries for those names get no answer) until you set forwarders.

BIND9's **trust-anchor telemetry** is turned off too. BIND's default is
on: a validating resolver sends a `_ta-<key tags>` query toward the root
about once a day, so the root operators can measure how ready resolvers
are for a root key rollover (RFC 8145, section 5). SpatiumDDI renders
`trust-anchor-telemetry no;` for every BIND9 server group, existing ones
included after an upgrade, unless you turn the option on for that group
(helping that measurement is the reason to). Turn it off again in the
same place. The DNS agent writes the statement, so a BIND9 server keeps
BIND's default until its agent image is upgraded too.

BIND's other related default, `root-key-sentinel` (RFC 8509), is left at
BIND's `yes`: it only changes how named answers a client that asks
`root-key-sentinel-is-ta-<tag>` / `-not-ta-<tag>` names, and sends
nothing on its own. PowerDNS Authoritative does not validate, and
Technitium sends no RFC 8145 queries, so neither has an equivalent
setting.

PowerDNS's own **security-status polling** (a TXT query for
`auth-<version>.security-status.secpoll.powerdns.com`, which names the
version you run) is turned off: SpatiumDDI renders an empty
`security-poll-suffix`. Builds before #1353 sent it from every
PowerDNS server at startup and periodically; the setting takes effect
the next time the PowerDNS container starts, which an upgrade does.
The optional **dnsdist front** (Docker Compose only) has the same
feature, also on by default, querying
`dnsdist-<version>.security-status.secpoll.powerdns.com` through the
container's system resolver; its entrypoint now writes an empty
`setSecurityPollSuffix("")`, which turns it off from the next restart.

## 4. Air-gapped operation

For the step-by-step install, see [`deployment/AIRGAP.md`](deployment/AIRGAP.md).

Every feature works with all of the above blocked. Builds before #1353
were the exception: a PowerDNS server group needed a route to `1.1.1.1` /
`8.8.8.8` to start (§3.5). This is not a claim about the happy path — it is non-negotiable #5 in the project's
own build rules: **DNS and DHCP service containers cache their
last-known-good config locally and keep serving when the control plane
is unreachable**, and by the same logic nothing in the control plane
requires an internet round-trip to function.

Concretely, on an air-gapped install:

* the appliance ISO ships every container image in its rootfs, so
  install and first boot need no registry;
* upgrades are an uploaded `.raw.xz` slot image, verified against its
  SHA-256 sidecar;
* the release check fails, logs a warning, and stamps
  `latest_check_error` — it does not retry in a loop or block anything.
  Turning it off removes even that;
* blocklists, OUI data and device profiling are simply features you do
  not enable.

## 5. The support bundle

`POST /system/support-bundle` (#875) produces the diagnostics archive
you would attach to a bug report. It is **generated locally and
uploaded nowhere** — the response is a download; SpatiumDDI has no
endpoint to send it to.

Because a bug report on a public repository is public, the bundle is
scrubbed in two tiers:

* **Secrets are hard-excluded in every mode**, including the
  unscrubbed one — Fernet-encrypted values, bcrypt/argon2 hashes, PEM
  blocks, JWTs, pre-shared keys and TSIG secrets, matched by field
  name *and* by value shape.
* **Identifiers are pseudonymised**, not deleted: IP addresses,
  hostnames, MAC addresses and usernames are replaced with stable
  synthetic values derived by HMAC from your install's `SECRET_KEY`.
  Topology survives (the same /24 maps to the same synthetic /24, with
  the host octet preserved) so the archive is still diagnosable, and
  the mapping is unguessable outside your install. Synthetic IPv4
  lands in `240.0.0.0/6`; the IPv6 interface identifier is discarded
  rather than mapped, because SLAAC embeds the MAC address.

The **decode map** — the only thing that can reverse the
pseudonymisation — is a separate endpoint and is **never included in
the archive**. It does not leave your install unless you deliberately
send it to someone.

## 6. The mobile app

The [SpatiumDDI mobile app](https://github.com/spatiumnorth/spatiumddi-mobile)
lives in its own repository and carries the same promise: it speaks
only to **your** control plane's REST API, at the address you enrol it
against. It has no backend of its own, no analytics SDK, and no
account. Enrolment is a QR code minted inside your authenticated
session (#906), carrying your control plane's address, an API token
you created, and the TLS certificate fingerprint the client pins.

## 7. Who can see what, inside your install

Privacy from the outside world is one half; the other half is that
SpatiumDDI is built to be delegated without handing over everything:

* group-based RBAC with per-resource grants — a department admin can
  hold one subnet or one zone (`docs/PERMISSIONS.md`);
* every mutation is written to an append-only, hash-chained audit log
  before the response returns (non-negotiable #4), so administrative
  access is recorded rather than assumed;
* credentials at rest (provider secrets, cloud tokens) are
  Fernet-encrypted with your `CREDENTIAL_ENCRYPTION_KEY` (the chart
  and appliance generate one; on Compose you set it, otherwise a key is
  derived from `SECRET_KEY`) and never returned by the API in a normal
  response — endpoints report `*_set: true`, not the value. A few can be
  shown on purpose: a superadmin who confirms with a password or TOTP code
  can reveal the agent bootstrap keys and the SNMP community (every reveal
  is audited). The agent bootstrap keys are not stored encrypted; they are
  values in the control plane's environment (`.env`, Helm values, or
  `/etc/spatiumddi/.env` on the appliance).

## 8. Keeping this page true

A privacy statement rots the first time somebody adds a convenience
fetch. Three guards keep this one honest:

* **`backend/tests/test_outbound_hosts_documented.py`** walks
  `backend/app` and the four shipped agent packages
  (`agent/{dns,dhcp,looking-glass,supervisor}/spatium_*`) for hostname
  literals, and the agent packages for public IP addresses in string
  values, and asserts every one of them appears on this page. A new
  outbound host fails CI until it is documented here, with its default
  and its payload. Editing this file or an agent package runs that
  suite (both are declared carve-outs in
  `.github/scripts/ci-backend-must-run.txt`).
* **`frontend/src/lib/outbound-hosts.test.ts`** does the same for the
  Web UI: every hostname in a string literal, template or JSX text under
  `frontend/src`, in `frontend/index.html`, and in the web tier's
  `frontend/default.conf.template` (its Content-Security-Policy), must
  appear on this page.
  It matches every host rather than only `src=` / `fetch(` uses, because
  a URL built into a variable and handed to an `<img>` later is
  indistinguishable from a link by syntax. That is exactly how the MFA
  enrolment screen sent each user's TOTP secret, inside the `otpauth://`
  URI, to `api.qrserver.com` to draw its QR code, from the release that
  added MFA (2026.05.05-1) until #400's Content-Security-Policy began
  blocking the request in 2026.06.13-1. The code is now drawn in the
  browser. If your account enrolled MFA on a release in that range,
  disable and re-enrol it to get a secret nobody else has seen. The test
  runs in the Frontend Lint job, which runs on every pull request,
  including one that only edits this page.
* **CLAUDE.md non-negotiable #17** — *No telemetry.* Never add an
  outbound connection that is not operator-configured and documented
  here; anything default-on needs an issue and a decision, not a PR.

The guard covers Python source under `backend/app` and the agent
packages; the agents' `tests/` directories are not shipped and are not
scanned. It looks for IP addresses in the agents only: in the backend
they are almost all example addresses in tool descriptions, and the
hardcoded PowerDNS resolvers in §3.5, which this page once missed,
are IP addresses in agent code, which a hostname scan cannot see.
Its hostname scan reads hosts out of `http://` and `https://` URLs, and
(since #3307) also a bare hostname literal handed to a resolve or connect
call (`gethostbyname`, `getaddrinfo`, `create_connection`, `connect`, a
dnspython `resolve` / `query`), directly or through a variable assigned a
literal; a hostname written bare anywhere else (a resolver name in a
config template, a `tls://` endpoint) is not seen. The things it cannot see, and which therefore need a
human: hostname literals in the appliance's **shell** scripts under
`appliance/mkosi.extra/usr/local/bin/` — the guard reads Python only, so
§3.4's rows were written by hand and the next `curl` added to the
installer will pass CI with nothing to catch it; the same for the
agent images' entrypoints and config files under `agent/*/images/`;
connections a bundled daemon (BIND9, PowerDNS, dnsdist, Technitium,
Kea, GoBGP) makes on its own built-in defaults, which appear in no
SpatiumDDI source at all; hosts assembled at runtime from operator
input (which is the point — those are *your* endpoints); public IP
addresses in the backend; and the feed catalogues in
`backend/app/data/`, whose entries are all opt-in downloads covered by
the blocklist row above.

If you find a connection this page does not describe, that is a bug —
please [open an issue](https://github.com/spatiumnorth/spatiumddi/issues/new).

## Appendix — hostnames in the source that are not connections

The guard in §8 matches text, so these appear in `backend/app` or an
agent package and are listed here to keep the check honest. **None of
them is contacted.**

**Documentation and homepage links** (shown in the UI or written in a
comment, never fetched): `github.com` (issue links in agent docstrings —
the installer's SSH-key fetch in §3.4 is a separate use),
`www.spatiumddi.com` (the ACME
client's User-Agent string, as RFC 8555 asks for), `fingerbank.org`,
`aistudio.google.com` (the "get an API key" link in an error message),
`bacnet.org`, `kea.readthedocs.io`, `adaptivecards.io` (the `$schema`
identifier in a Teams-format webhook payload — a schema URI, not a
URL that is dereferenced), `www.opengis.net` (the GML namespace in the
E911 PIDF-LO renderer — likewise an XML namespace identifier, written
into the document we *emit* and never fetched; the accompanying
`urn:ogc:def:crs:EPSG::4326` CRS reference is a URN precisely because it
names a coordinate system rather than locating a resource), and the DNSBL
catalogue's homepage fields:
`www.spamhaus.org`, `www.spamcop.net`, `www.barracudacentral.org`,
`www.uceprotect.net`, `www.sorbs.net`, `psbl.org`.

**Placeholders in examples, defaults and error messages** — these are
where *you* type your own address: `app.example.com`,
`ddi.example.com`, `dns.example.com`, `ipam.example.com`,
`netbox.example.com`, `nc.example.com`, `nextcloud.example`,
`nexus.example` (the example receiver URL on the `https_put` backup
destination's form — an address you replace with your own Artifactory,
Nexus or internal receiver), `my-resource.openai.azure.com`,
`pdns.internal`, `tdns.internal`,
`api.meraki.cn` (named in a docstring as the regional shard a
China-based operator would enter).

**In the Web UI** (`frontend/src`, checked by the second guard in §8),
none of them loaded by the browser: links in help text
(`en.wikipedia.org`, the timezone list; `docs.docker.com`;
`app.netbird.io` and `unifi.ui.com`, where to find an API key); example
values in placeholders (`automation.example.com`, `boot.example`,
`cloud.example.org`, `collector.example.com`, `example.com`,
`idp.example.com`, `k8s.example.com`, `login.example.com`,
`netbird.example.com`, `netbox.internal`, `proxy.internal`, and the
URL shapes of a public calendar feed and of chat webhooks:
`calendar.google.com`, `hooks.slack.com`, `discord.com`); and two form
presets the control plane contacts only once you save a provider with
them, as your own endpoint: `login.microsoftonline.com` (the Entra ID
OIDC discovery URL) and `host.docker.internal` (a local Ollama for the
Copilot).

**In-cluster addresses**, which never leave the node:
`spatium-control-spatiumddi-api.spatium.svc.cluster.local` and
`spatium-control-spatiumddi-api-local.spatium.svc.cluster.local` — the
Kubernetes service names an appliance supervisor uses to reach the
control plane it is already part of (the `-local` one keeps that
traffic on the supervisor's own node) — and
`kubernetes.default.svc.cluster.local`, the API-server service name the
cluster-health check resolves from inside its own pod.

---

*Questions about anything on this page are welcome as a GitHub issue or
discussion. If a future release adds an outbound connection, it will be
in the table above and in the CHANGELOG before it is in your install.*
