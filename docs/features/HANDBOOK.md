---
layout: default
title: Network Handbook
---

# Network handbook

A readable description of this network, made from live data, to print, keep with
a runbook, or hand to the next person. **Reports, Network Handbook**, or the
`/api/v1/handbook` routes. Feature module `reports.handbook`, on by default.

## What is in it

A cover (scope, date, who generated it, totals, and the state of every
chapter), then:

| Chapter | Holds |
|---|---|
| Overview | Counts, "who serves what" per DNS and DHCP server, server groups, and (superadmin only) appliances and their versions |
| Sites | One section per site, parents before children: notes, subnets with VLAN, gateway, DHCP range and use, devices, zones, circuits, contacts, the emergency location and custom fields. Subnets with no site are collected at the end. With no sites defined, subnets are grouped by IP space |
| Customers and contacts | Customers with what they own, providers with the circuits they supply |
| DNS service | Server groups, forwarders and views, servers with role and version, zones with record counts and DNSSEC state, DNS pools |
| DHCP service | Server groups and HA roles, servers, Windows failover relationships, scope names and reservation counts per site, option template names |
| Services | The service catalogue with customer, SLA, term and what each is bound to |

It is not an export: there are no DNS records, leases, addresses or MAC
addresses in it. Use the IPAM, zone and lease exports for those.

Things worth knowing:

- A subnet's site and customer are the ones set on the subnet. A block or space
  assignment is not inherited.
- DNS and DHCP servers have no site of their own. The overview places a server
  in the site whose subnet holds its address. An agent that registered itself
  stores its name, not an address; the handbook then prints the address the
  agent last connected from, which behind NAT or a container network is not
  the one clients use.
- The zones of a site are the forward zones its subnets use (their own, or the
  ones inherited from block or space) and the reverse zones linked to them.
- Where two IP spaces hold overlapping networks, each of those subnets is
  followed by its space's name (or "space A", "space B" for a reader who may
  not read spaces).
- A disabled DHCP scope is marked "(off)".

## Scope, detail and format

- **Scope:** the whole install, one site (with or without its child sites), or
  one customer.
- **Detail:** *Auto* prints full tables up to 30 sites and 1,500 subnets, and
  above that the 10 fullest subnets per site; above 100 sites, one line per
  site. *Summary* always shortens; *Full* never does. No table prints more than
  2,000 rows, and the page says how many it left out.
- **Format:** PDF (Letter or A4), one Markdown file, or a zip with one Markdown
  file per chapter and per site. Two runs over the same data differ only in the
  generated time, so the Markdown can be kept in git. The page remembers the
  paper size you chose last in this browser.
- **Customer notes** and **service costs** are left out unless you tick them.
- A customer's handbook lists no devices. It does carry the notes and emergency
  location of each site the customer is at, which other customers may share, so
  read it before you hand it over.
- Two exports are built at a time on each API process; a third waits.

The PDF's built-in fonts cover Western European text. Japanese, Chinese and
Korean are set in standard CID fonts that the PDF viewer supplies. Greek,
Cyrillic and other left-to-right alphabets are set in DejaVu Sans, embedded in
the file (the container images carry it). Scripts that need right-to-left or
joining layout (Arabic, Hebrew, the Indic scripts) and emoji print as `?`, and
the cover says how many characters; the Markdown formats keep it all.

## Permissions

`read` on `handbook` opens it (the builtin **Viewer** and **Auditor** roles have
it). On top of that, every chapter needs the same reads as the pages it is made
from, granted for the whole type: a grant on one subnet or one zone does not
open the chapter. A chapter you may not read is left out, and so is a part of a
chapter (for example the zones of a site), and both are named on the cover.

Tenant users and API tokens bound to particular subnets or zones are refused.

Each export writes an `audit_log` row (`export` on `handbook`) with the format,
scope and chapters.

## Secrets

The handbook reads no stored credential: no password or password hash, API or
agent key, token, pairing code, TSIG or DNSSEC private key, SNMP community,
backup passphrase or destination secret, kubeconfig or user account. Each part
reads a fixed list of columns, and tests refuse a secret column on that list and
check that a marker put in every secret column reaches no export.

Text people type is different: a note, a description or a custom field can hold
a password somebody pasted there. Every value is screened as it is loaded, and
what looks like a secret reads `[REDACTED]`: `password:`, `community:`, `PSK:`
and similar, key blocks, token prefixes, credentials in a URL, webhook paths,
and custom fields named like a credential. The cover says how many pieces were
removed. It is a screen for shapes, not a proof: "the password is hunter2" in a
sentence gets through, so **read a handbook before you share it outside**. It
also holds internal addresses, names and contact details.

## API

| Route | Returns |
|---|---|
| `GET /api/v1/handbook/outline` | Chapters with their state and page estimate, and the totals |
| `GET /api/v1/handbook/export.pdf` | The PDF (`page_size=letter` or `a4`) |
| `GET /api/v1/handbook/export.md` | One Markdown file |
| `GET /api/v1/handbook/export.zip` | Markdown files, zipped |

Parameters: `scope` (`all`, `site`, `customer`), `site_id`, `customer_id`,
`include_child_sites`, `chapters` (repeat it; `overview`, `sites`, `customers`,
`dns`, `dhcp`, `services`), `detail` (`auto`, `summary`, `full`),
`include_customer_notes`, `include_costs`.

The Operator Copilot has `find_handbook_outline` and `get_handbook_chapter`,
with the same permission checks.
