<p align="center">
  <img src="docs/assets/logo.svg" alt="SpatiumDDI Logo" />
</p>

<h1 align="center">SpatiumDDI</h1>

<p align="center">
  <strong>Self-hosted DNS, DHCP, and IPAM — one control plane, real servers underneath.</strong><br/>
  A modern, open-source alternative to commercial DDI platforms.<br/>
  Built in the open by <a href="https://www.spatiumnorth.com">SpatiumNorth</a>, Montréal.
</p>

<p align="center">
  <a href="https://github.com/spatiumnorth/spatiumddi/releases/latest"><img src="https://img.shields.io/github/v/release/spatiumnorth/spatiumddi?label=release" alt="Latest release"/></a>
  <a href="https://github.com/spatiumnorth/spatiumddi/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/spatiumnorth/spatiumddi/ci.yml?branch=main&label=CI" alt="CI"/></a>
  <a href="https://github.com/spatiumnorth/spatiumddi/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue.svg" alt="License: Apache 2.0"/></a>
  <a href="https://www.spatiumddi.com"><img src="https://img.shields.io/badge/docs-spatiumddi.com-informational" alt="Docs"/></a>
  <a href="docs/PRIVACY.md"><img src="https://img.shields.io/badge/telemetry-none-2ea44f" alt="Telemetry: none"/></a>
  <a href="https://catalog.redhat.com/en/software/container-stacks/detail/6af49e43879a2dda6c257559"><img src="https://img.shields.io/badge/Red%20Hat%20OpenShift-Partner%20Validated-EE0000?logo=redhatopenshift&logoColor=white" alt="Red Hat OpenShift: Partner Validated"/></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/spatiumnorth/spatiumddi"><img src="https://api.scorecard.dev/projects/github.com/spatiumnorth/spatiumddi/badge" alt="OpenSSF Scorecard"/></a>
  <a href="https://www.bestpractices.dev/projects/19149"><img src="https://www.bestpractices.dev/projects/19149/badge" alt="OpenSSF Best Practices: passing"/></a>
  <a href="https://artifacthub.io/packages/helm/openshift/spatiumddi"><img src="https://img.shields.io/endpoint?url=https://artifacthub.io/badge/repository/spatiumddi" alt="Artifact Hub"/></a>
  <a href="https://discord.com/invite/ANJAnvg2Dd"><img src="https://img.shields.io/badge/Discord-Join%20the%20community-5865F2?logo=discord&logoColor=white" alt="Discord"/></a>
</p>

**Contents:** [Try it](#try-it) · [Why it exists](#why-spatiumddi-exists) · [What it does](#what-it-does) · [Who it is for](#who-it-is-for) · [How it compares](#how-it-compares) · [Deployment options](#deployment-options) · [FAQ](#faq) · [Architecture](#architecture) · [Privacy](#privacy-your-data-stays-yours) · [Documentation](#documentation) · [Upgrading](#upgrading) · [Project status](#project-status) · [Support](#support-the-project) · [Contributing](#contributing) · [License](#license)

---

> Install the [latest release](https://github.com/spatiumnorth/spatiumddi/releases/latest), take a backup before every upgrade, and consider [commercial support](https://www.spatiumnorth.com/spatiumddi/pricing) for a production rollout. Feedback is welcome: open an issue or start a discussion on GitHub.

<p align="center">
  <a href="docs/assets/screenshots/dashboard.png"><img src="docs/assets/screenshots/dashboard.png" alt="SpatiumDDI dashboard — utilisation, VLAN, DNS and DHCP status at a glance" width="900"/></a>
</p>
<p align="center"><em>The dashboard. <a href="#more-screenshots">More screenshots</a> below.</em></p>

## Try it

Three ways in, shortest first. They do not sign in the same way: the Codespaces demo uses **`admin` / `admin`** and never asks for a change, Docker Compose starts on `admin` / `admin` and makes you set a real password on first login, and the appliance installer asks for the web UI password, so its `admin` account starts on the password you chose with no forced change.

### 1. Demo in your browser (GitHub Codespaces)

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/spatiumnorth/spatiumddi)

One click builds the full stack from `main` in a fresh Codespace, runs the migrations and seeds demo IPAM, DNS, DHCP and network data, so every screen has something on it. Cold start is about 5–8 minutes on a 4-core machine, and the hours come from your own GitHub account. The demo runs in a locked-down mode: scans, packet capture, the Copilot, the integrations and a few admin actions return 403, while IPAM, DNS and DHCP changes on the seeded data stay open.

### 2. Docker Compose

```bash
git clone https://github.com/spatiumnorth/spatiumddi.git && cd spatiumddi
cp .env.example .env      # then set POSTGRES_PASSWORD and SECRET_KEY (openssl rand -hex 32)

docker compose pull
docker compose run --rm migrate
docker compose up -d
```

Open `http://localhost:8077` and sign in as `admin` / `admin`; you are asked for a new password straight away. To run the bundled DNS and DHCP servers as well, set `DNS_AGENT_KEY` and `DHCP_AGENT_KEY` (`openssl rand -hex 32` for each) and `COMPOSE_PROFILES=dns-bind9,dhcp` in `.env` before `up`; the DHCP server cannot register without its key. Ports, TLS, upgrades, pinning a release and the other DNS engines are in [docs/deployment/DOCKER.md](docs/deployment/DOCKER.md).

### 3. OS appliance ISO

<p>
  <a href="https://github.com/spatiumnorth/spatiumddi/releases/latest/download/spatiumddi-appliance-amd64.iso"><img src="https://img.shields.io/badge/Download%20ISO-amd64%20(Intel%20%2F%20AMD)-2ea44f?logo=linux&logoColor=white" alt="Download the amd64 ISO"/></a>
  <a href="https://github.com/spatiumnorth/spatiumddi/releases/latest/download/spatiumddi-appliance-arm64.iso"><img src="https://img.shields.io/badge/Download%20ISO-arm64%20(Apple%20Silicon%2C%20Graviton%2C%20Ampere)-0969da?logo=arm&logoColor=white" alt="Download the arm64 ISO"/></a>
</p>

Or from a shell:

```bash
curl -LO https://github.com/spatiumnorth/spatiumddi/releases/latest/download/spatiumddi-appliance-amd64.iso   # x86-64
curl -LO https://github.com/spatiumnorth/spatiumddi/releases/latest/download/spatiumddi-appliance-arm64.iso   # arm64
```

- Boot the ISO in a VM (Proxmox, VMware, Hyper-V, QEMU, UTM) or from a USB stick on bare metal. amd64 boots BIOS or UEFI; the `arm64` ISO is UEFI only.
- Answer the installer wizard: role, disk, hostname, admin password, network, timezone. The disk must be 32 GiB or larger.
- First boot takes 2–5 minutes, then the full stack is on `https://<appliance-ip>/` with a self-signed certificate you can replace from the web UI.
- The image is Debian 13 with [k3s](https://k3s.io/) embedded. You never have to touch Kubernetes: the installer, the `/appliance` pages and the one-click A/B upgrades cover it ([why k3s, not Docker Compose?](appliance/README.md#why-k3s-not-docker-compose)).
- One appliance is a complete install. Add more as DNS / DHCP nodes with a pairing code, and promote them to grow the control plane from 1 node to 3, 5 or 7.

Full walkthrough, with a screenshot of every installer screen: [docs/deployment/APPLIANCE_INSTALL.md](docs/deployment/APPLIANCE_INSTALL.md). Design, HA internals and the management pages: [docs/deployment/APPLIANCE.md](docs/deployment/APPLIANCE.md).

Once it is running, [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) gives the setup order: server groups, then zones and scopes, then subnets, then addresses.

## Why SpatiumDDI exists

I'm a network specialist, and I spent years running enterprise DDI. The platforms work. What doesn't work is paying for them by the IP, by the appliance and by the feature, then finding that every zone, scope and subnet you own is locked inside a vendor's data model and a renewal cycle you don't control. Meanwhile the open-source world had every piece (BIND9, PowerDNS, Technitium, Kea) and no single control plane that ran them as one system, with the authentication, delegation and audit trail an organisation requires. That gap is why SpatiumDDI exists.

SpatiumDDI is that control plane. It doesn't just render config for servers somebody else operates: it deploys and runs BIND9, PowerDNS, Technitium and Kea itself, and it manages Windows DNS and DHCP agentlessly over WinRM. It imports existing BIND, Windows, PowerDNS, Technitium, Kea, ISC and NetBox estates, and has a guided Windows cutover instead of a forklift. All of it is Apache 2.0: every feature, on every install, with no licence to count against. SpatiumNorth pays for the work by selling support, deployment and migration, not by metering objects.

## What it does

One line per feature; the linked page has the detail. A modern alternative to Infoblox and EfficientIP that **runs** DNS and DHCP instead of just configuring them: the control plane owns the config of the bundled engines, they register themselves, and they keep serving from their cached config if the control plane is down. Every action in the UI is a REST call, so anything you can click you can script.

### IPAM — [docs/features/IPAM.md](docs/features/IPAM.md)

- **Hierarchical IPAM**: spaces, blocks, subnets and addresses for IPv4 and IPv6, with roles, MAC history and bulk allocation.
- **Subnet operations**: split, merge, find-free and resize, each with a preview before commit.
- **Planning tools**: CIDR calculator, subnet planner, address planner, aggregation suggestions, free-space treemap.
- **Import and export**: CSV, JSON, XLSX, and a printable PDF of a tree or a subnet.
- **Multicast registry**, **NAT cross-reference**, **VLAN / VXLAN**, **subnet classification tags** (`pci_scope`, `hipaa_scope`, `internet_facing`).
- **Platform-wide tags**, **custom fields**, **saved views** and **global search** (`Ctrl+K`) across every resource type.
- **Trash**: deleted spaces, blocks, subnets, zones, records and scopes are restorable for 30 days ([System Admin](docs/features/SYSTEM_ADMIN.md)).

### DNS — [docs/features/DNS.md](docs/features/DNS.md) · [driver internals](docs/drivers/DNS_DRIVERS.md)

- **Bundled engines**: BIND9, PowerDNS or Technitium, chosen per server group; zones and records are authored the same way on each.
- **Authoritative and recursive**: a BIND9 or Technitium group can also be your caching resolver, with forwarders and an access list for who may use it. PowerDNS groups are authoritative only ([which engine does what](docs/features/DNS.md#0-driver-choice--bind9-powerdns-technitium-or-windows-dns)).
- **Records without restarts**: changes go out as RFC 2136 updates or driver API calls, with TSIG keys and per-zone dynamic-update ACLs.
- **Split-horizon views**, **RPZ blocklists** with a curated catalog, **catalog zones**, secondary and stub zones, zone templates, a delegation wizard.
- **DNSSEC**: sign and unsign from the zone page, a reusable policy library, DS export, manual and automatic rollover.
- **Encrypted DNS**: serve DoT and DoH (DoQ on Technitium) and forward upstream over TLS, per group, off by default.
- **GSLB-lite and GeoDNS steering**: health-checked pools, with per-member serving scope by client CIDR or site.
- **Drift reports**: per-server zone serials and a record-level diff of the live zone against the database.
- **Query-log analytics**: top names, clients and query types, answer codes, spike alerts, and optional detections over the query log.
- **Windows DNS**, agentless over RFC 2136 and WinRM ([Windows setup](docs/deployment/WINDOWS.md)); **agentless Technitium** over its HTTP API.
- **Cloud DNS**: Cloudflare, Route 53, Azure DNS, Google Cloud DNS, DigitalOcean, Hetzner, Linode and Vultr.
- **DNS-name conformance**: every name validated on write against the right RFC for its role.

### DHCP — [docs/features/DHCP.md](docs/features/DHCP.md) · [driver internals](docs/drivers/DHCP_DRIVERS.md)

- **Kea**, bundled, with group-level high availability (load-balanced or hot-standby).
- **Scopes, pools, reservations**, option templates, an option-code library and client classes.
- **DHCPv6**: stateful, stateless and SLAAC modes, prefix delegation, DUID reservations, router advertisements.
- **PXE / iPXE profiles** per architecture, and **device policies** compiled from DHCP fingerprints.
- **Windows DHCP**, agentless over WinRM, including failover relationships; **FortiGate** DHCP over the FortiOS API.
- **Lease history**, relay-agent addresses per subnet, rogue-DHCP detection, MAC blocks.

### Migration — [docs/features/MIGRATION.md](docs/features/MIGRATION.md)

- **DNS import** from BIND9, Windows DNS, PowerDNS and Technitium; **DHCP import** from Kea, Windows DHCP and ISC `dhcpd.conf`; **IPAM import** from NetBox. All preview before commit.
- **Windows cutover**: parity check, parallel run, TTL pre-flight, lease handover, the switch with per-item rollback, and a runbook for the change ticket.

### Network modelling

- **ASNs, BGP peering and communities, VRFs, domain registrations, customers / sites / providers, WAN circuits, service catalog, SD-WAN overlays** ([IPAM reference](docs/features/IPAM.md)).
- **BGP Looking Glass**: a receive-only collector that peers with your routers and resolves every learned prefix into IPAM ([docs](docs/features/LOOKING_GLASS.md)).
- **BGP origin monitoring** for your tracked prefixes, from public routing data ([Observability](docs/OBSERVABILITY.md)).
- **E911 dispatchable location**: answer "which room is this phone in" from data IPAM already has; a location source, not call routing ([docs](docs/features/E911.md)).
- **Vertical registries**, off by default: AV over IP, BACnet/IP, industrial / OT, DICOM AE Titles, plus a "do not probe" flag for fragile segments ([docs](docs/features/VERTICALS.md)).

### Discovery and visibility

- **SNMP discovery**, **IP discovery** (ping / ARP sweep), **nmap**, reverse-DNS population, stale-IP report, OUI vendor lookup ([IPAM](docs/features/IPAM.md)).
- **Device profiling** from DHCP fingerprints, and **new-device alerts** when an unknown MAC appears.
- **Network tools**: ping, traceroute, dig, whois, port and certificate tests, packet capture, Wake-on-LAN and scheduled wakes.
- **DNSBL reputation** checks for your public addresses, and **TLS certificate monitoring** for what your records point at.
- **Dashboards**, Platform Insights, Prometheus metrics and InfluxDB push export ([Observability](docs/OBSERVABILITY.md)).

### Integrations — [docs/features/INTEGRATIONS.md](docs/features/INTEGRATIONS.md)

- **Read-only mirrors** into IPAM: Kubernetes, Docker, Proxmox VE, AWS / Azure / GCP, Tailscale, NetBird, UniFi, OPNsense, Palo Alto, Fortinet FortiGate, Cisco Meraki.
- **Active block sync**, the one write path, off by default: push a block to OPNsense, UniFi, Palo Alto or Meraki, or serve it as a feed a FortiGate polls.
- **Ansible dynamic inventory**, typed-event **webhooks**, alert forwarding to syslog, email, Slack, Teams and Discord.

### Identity and operations

- **RBAC with external auth**: LDAP, OIDC, SAML, RADIUS, TACACS+; scoped API tokens ([Auth](docs/features/AUTH.md) · [Permissions](docs/PERMISSIONS.md)).
- **Two-factor sign-in (TOTP)**, password policy, account lockout, session viewer with force-logout.
- **Audit log**: every change recorded, append-only and hash-chained, with a PDF export ([System Admin](docs/features/SYSTEM_ADMIN.md)).
- **Approvals and a self-service request portal**: users ask, an approver with the real permission runs it.
- **Alerts** and **conformity evaluations** against PCI-DSS, HIPAA and SOC 2 policy sets ([Observability](docs/OBSERVABILITY.md)).
- **Backup and restore** to ten destination kinds, with scheduled restore drills; **support bundle**; **factory reset** per section.
- **ACME**: a DNS-01 provider for certbot / lego / acme.sh, and a built-in client for the web UI's own certificate ([docs](docs/features/ACME.md)).
- **Operator Copilot**: chat over your live data with hosted or on-prem models, plus an MCP endpoint ([docs](docs/features/COPILOT.md)).
- **Service control**, maintenance mode, login banner and branding, keyboard-shortcut overlay, diagnostics page for captured errors.

<a id="more-screenshots"></a>
<details>
<summary><strong>More screenshots</strong> (click any image for full size)</summary>

| [IPAM](docs/assets/screenshots/ipam.png) | [DNS](docs/assets/screenshots/dns.png) |
| :---: | :---: |
| [<img src="docs/assets/screenshots/ipam.png" alt="IPAM" width="450"/>](docs/assets/screenshots/ipam.png) | [<img src="docs/assets/screenshots/dns.png" alt="DNS" width="450"/>](docs/assets/screenshots/dns.png) |
| Space / block / subnet tree | Zones and records, per-server sync state |

| [DHCP](docs/assets/screenshots/dhcp.png) | [DHCP leases](docs/assets/screenshots/dhcp-leases.png) | [Global search](docs/assets/screenshots/global-search.png) |
| :---: | :---: | :---: |
| [<img src="docs/assets/screenshots/dhcp.png" alt="DHCP" width="300"/>](docs/assets/screenshots/dhcp.png) | [<img src="docs/assets/screenshots/dhcp-leases.png" alt="DHCP leases" width="300"/>](docs/assets/screenshots/dhcp-leases.png) | [<img src="docs/assets/screenshots/global-search.png" alt="Global search" width="300"/>](docs/assets/screenshots/global-search.png) |
| Scopes, pools, reservations | Live leases from the Kea agents | Ctrl+K across everything |

| [Audit log](docs/assets/screenshots/audit-log.png) | [Reports](docs/assets/screenshots/reports-top-n.png) | [VLANs](docs/assets/screenshots/vlans.png) |
| :---: | :---: | :---: |
| [<img src="docs/assets/screenshots/audit-log.png" alt="Audit log" width="300"/>](docs/assets/screenshots/audit-log.png) | [<img src="docs/assets/screenshots/reports-top-n.png" alt="Reports" width="300"/>](docs/assets/screenshots/reports-top-n.png) | [<img src="docs/assets/screenshots/vlans.png" alt="VLANs" width="300"/>](docs/assets/screenshots/vlans.png) |
| Every change and who made it | Top subnets, owners, most-changed | Routers and their VLANs |

| [WAN circuits](docs/assets/screenshots/wan-circuits.png) | [Roles](docs/assets/screenshots/rbac-roles.png) |
| :---: | :---: |
| [<img src="docs/assets/screenshots/wan-circuits.png" alt="WAN circuits" width="300"/>](docs/assets/screenshots/wan-circuits.png) | [<img src="docs/assets/screenshots/rbac-roles.png" alt="Roles" width="300"/>](docs/assets/screenshots/rbac-roles.png) |
| Carrier circuits, providers, sites | Built-in and custom roles |

</details>

## Who it is for

- **Network teams in enterprise, higher education and the public sector** replacing commercial DDI, or leaving Windows DNS and DHCP one zone and one scope at a time.
- **Managed service providers** running DDI for their clients, with [partner terms](https://www.spatiumnorth.com/spatiumddi/partners) from SpatiumNorth.
- **Homelabs and students** learning how DNS, DHCP and IPAM fit together.

It is the same software for all three. It is self-hosted: there is no SaaS and no hosted tier, and nothing in it calls home.

Who it is not for, today: anyone who wants their DDI hosted for them, and anyone who needs a Terraform provider, an Ansible collection or multi-tenancy right now. Those three are on the [roadmap](ROADMAP.md), not shipped.

## How it compares

| | SpatiumDDI | Commercial DDI (Infoblox, BlueCat, EfficientIP) | IPAM tools (phpIPAM, NetBox) |
|---|---|---|---|
| **Licence** | Apache 2.0; every feature, every install | Commercial, proprietary | Open source |
| **IPAM** | Yes | Yes | Yes |
| **Serves DNS and DHCP** | Yes: it runs BIND9, PowerDNS, Technitium and Kea, and drives Windows and cloud DNS | Yes | No: they record what other servers serve |
| **Self-hosted** | Yes; there is no hosted tier | | Yes |

## Deployment options

| Method | Use it for | Docs |
|---|---|---|
| **OS appliance** (ISO, amd64 and arm64) | The easiest install; air-gapped sites; growing from one node to an HA control plane | [Install](docs/deployment/APPLIANCE_INSTALL.md) · [Design](docs/deployment/APPLIANCE.md) |
| **Docker Compose** | Dev, or one host where you want to own the OS | [DOCKER.md](docs/deployment/DOCKER.md) |
| **Kubernetes + Helm** | Multi-node production; chart published to `ghcr.io/spatiumnorth/charts/spatiumddi` | [KUBERNETES.md](docs/deployment/KUBERNETES.md) |
| **Red Hat OpenShift** 4.22 and 5.0 | The same chart under OpenShift's default policies, from SpatiumDDI 1.0.1; [Partner Validated](https://catalog.redhat.com/en/software/container-stacks/detail/6af49e43879a2dda6c257559) with UBI 9 images | [OpenShift](docs/deployment/KUBERNETES.md#openshift) |

Running directly on a host OS without containers is planned, not implemented; see [BAREMETAL.md](docs/deployment/BAREMETAL.md). Reference layouts from one VM to hybrid cloud are in [TOPOLOGIES.md](docs/deployment/TOPOLOGIES.md), air-gapped installs in [AIRGAP.md](docs/deployment/AIRGAP.md), and running behind your own proxy in [REVERSE_PROXY.md](docs/deployment/REVERSE_PROXY.md).

**Requirements.** Docker Engine 25+ with Compose v2.20+, **or** Kubernetes 1.31 or later with Helm 3.8 or later (the chart's declared floor; CI tests the charts on Kubernetes 1.36 with Helm 4, and the appliance runs k3s 1.36), **or** the appliance on a VM or bare metal with a disk of 32 GiB or more. Red Hat OpenShift 4.22 and 5.0 are covered in [OpenShift](docs/deployment/KUBERNETES.md#openshift).

**Sizing.** A single control-plane node wants 4 vCPU, 8 GiB RAM and a 40 GiB SSD; a Compose host runs in 2 vCPU and 4 GiB. Measured figures for every shape, the minimums, and how to measure your own install are in [SIZING.md](docs/deployment/SIZING.md).

## FAQ

**Is it production-ready?** 1.0.0 is a stable release, and fixes ship as 1.0.x patch releases. Pin a tested release for anything business-critical and take a backup before each upgrade. [GETTING_STARTED.md](docs/GETTING_STARTED.md#project-status) also describes the lowest-risk trial: IPAM only, with your existing DNS and DHCP untouched.

**Does it replace BIND and Kea, or run them?** It runs them. BIND9, PowerDNS, Technitium and Kea ship as containers that SpatiumDDI configures and supervises; it does not reimplement DNS or DHCP.

**Can I run it alongside Windows DNS and DHCP?** Yes. It manages Windows DNS and DHCP over WinRM with nothing installed on the Windows side, and you can stay hybrid or move over gradually with the [guided cutover](docs/features/MIGRATION.md). The Windows-side checklist is in [WINDOWS.md](docs/deployment/WINDOWS.md).

**What does it cost, and what does support cost?** The software is free under Apache 2.0, with no paid edition. Support, deployment and migration are sold by SpatiumNorth; see the [pricing page](https://www.spatiumnorth.com/spatiumddi/pricing).

**Where do I report a problem privately?** Follow [SECURITY.md](SECURITY.md); please don't open a public issue for it. Everything else goes on the [issue tracker](https://github.com/spatiumnorth/spatiumddi/issues).

## Architecture

<p align="center">
  <img src="docs/assets/architecture.svg" alt="SpatiumDDI architecture" width="900"/>
</p>

The **control plane** (FastAPI, PostgreSQL, Redis, Celery) is the single source of truth and exposes one REST API that the web UI, scripts and the Copilot all use. The **data plane** comes in four shapes you can mix: bundled engines (BIND9, PowerDNS or Technitium, and Kea) with a small agent that long-polls for config and caches the last good copy on disk; agentless Windows DNS / DHCP and Technitium; agentless cloud DNS; and read-only integration mirrors. On the appliance, a host-side supervisor applies role assignments, A/B upgrades and host settings from the control plane, and the control plane can grow to 3, 5 or 7 nodes. The services layer only talks to driver interfaces, never to a specific engine. Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [data model](docs/DATA_MODEL.md), [DNS agent design](docs/deployment/DNS_AGENT.md).

**Tech stack**: Python 3.12 · FastAPI · SQLAlchemy 2.x (async) · PostgreSQL 16 · Redis 8 · Celery · React 18 · TypeScript · Tailwind · shadcn/ui · Docker · Kubernetes + Helm · k3s (appliance)

## Privacy: your data stays yours

SpatiumDDI collects **no telemetry, no usage analytics, no crash reports and no registration data**. There is no licence server and no project-controlled endpoint. Everything you put in it lives in your PostgreSQL on your infrastructure.

It makes no outbound connection you did not configure, with one exception: a daily anonymous check of GitHub for a newer release, which you can turn off under **Settings → Application → Updates**. Every feature works with no internet access at all. [docs/PRIVACY.md](docs/PRIVACY.md) lists every connection the software can make, its default, and what it sends.

## Documentation

Full docs at **[www.spatiumddi.com](https://www.spatiumddi.com)**, republished on every push to `main`.

- **Start here**: [Getting Started](docs/GETTING_STARTED.md) · [Changelog](CHANGELOG.md) · [Troubleshooting](docs/TROUBLESHOOTING.md)
- **Features**: [IPAM](docs/features/IPAM.md) · [DNS](docs/features/DNS.md) · [DHCP](docs/features/DHCP.md) · [Auth](docs/features/AUTH.md) · [Permissions](docs/PERMISSIONS.md) · [Integrations](docs/features/INTEGRATIONS.md) · [Migration](docs/features/MIGRATION.md) · [ACME](docs/features/ACME.md) · [Verticals](docs/features/VERTICALS.md) · [Looking Glass](docs/features/LOOKING_GLASS.md) · [E911](docs/features/E911.md) · [Copilot](docs/features/COPILOT.md) · [System Admin](docs/features/SYSTEM_ADMIN.md) · [Observability](docs/OBSERVABILITY.md)
- **Deployment**: [Appliance install](docs/deployment/APPLIANCE_INSTALL.md) · [Appliance design](docs/deployment/APPLIANCE.md) · [Docker Compose](docs/deployment/DOCKER.md) · [Kubernetes](docs/deployment/KUBERNETES.md) · [Bare metal](docs/deployment/BAREMETAL.md) · [Topologies](docs/deployment/TOPOLOGIES.md) · [Sizing](docs/deployment/SIZING.md) · [Air gap](docs/deployment/AIRGAP.md) · [Verifying a release](docs/deployment/RELEASE_VERIFICATION.md) · [Reverse proxy](docs/deployment/REVERSE_PROXY.md) · [Windows setup](docs/deployment/WINDOWS.md)
- **Internals**: [Architecture](docs/ARCHITECTURE.md) · [Data model](docs/DATA_MODEL.md) · [REST API](docs/API.md) · [DNS drivers](docs/drivers/DNS_DRIVERS.md) · [DHCP drivers](docs/drivers/DHCP_DRIVERS.md) · [DNS agent](docs/deployment/DNS_AGENT.md) · [Development guide](docs/DEVELOPMENT.md)
- **Reference**: [Privacy](docs/PRIVACY.md) · [Third-party components](docs/THIRD_PARTY.md) · [NOTICE](NOTICE)

Common tasks: [upgrade a Compose install](docs/deployment/DOCKER.md#8-upgrading) · [reset the admin password](docs/TROUBLESHOOTING.md#resetting-the-admin-password) · [Swagger UI and the versioned `openapi.json`](docs/API.md#2-interactive-documentation) · [run the Copilot on Ollama](docs/features/COPILOT.md#self-host-with-ollama-in-five-minutes) · [turn on DoT / DoH](docs/features/DNS.md).

## Upgrading

Take a backup before every upgrade. The appliance upgrades from **/appliance → Fleet** (Rolling Upgrade, or Upgrade images) as an atomic A/B slot upgrade that carries the OS and the containers together ([details](docs/deployment/APPLIANCE.md)); Docker Compose and Kubernetes upgrade by pinning the new image tag ([Docker](docs/deployment/DOCKER.md), [Kubernetes](docs/deployment/KUBERNETES.md)).

Coming from a CalVer release (`2026.x`)? Read [Upgrading to 1.0.0](docs/deployment/APPLIANCE.md#upgrading-to-100) first: you go through the `2026.10.02-1` bridge release before any 1.x.

## Project status

- **1.0.0** shipped on 20 November 2026 as a stable release. Releases use SemVer from 1.0.0 on.
- **1.0.1** shipped on 27 November 2026, **1.0.2** on 3 December 2026 and **1.0.3**, the current release, on 11 December 2026. Fixes ship as 1.0.x patch releases.
- **Next, 1.1.0**: BIND9 feature parity, DNS query-log filtering and export, DHCPv6 high availability, and appliance installer polish.
- **After that, 1.2.0**: multi-tenancy (phase 1), remote sites with on-prem workers, staged changes with an explicit commit, and approval workflows for bulk operations.
- **Planned, no milestone yet**: an official Terraform provider and Ansible collection.

What shipped, per release, is in [CHANGELOG.md](CHANGELOG.md). What is planned is in [ROADMAP.md](ROADMAP.md) and on the public [project board](https://github.com/orgs/spatiumnorth/projects/2).

## Support the project

SpatiumDDI is built by [SpatiumNorth](https://www.spatiumnorth.com), a Montréal software company. The whole product ships under Apache 2.0, and the company charges for the part that costs something: support, deployment and migration, from the people who wrote the code.

- **Organizations**: if your team runs SpatiumDDI in production, the way to back the project is the support your operators will want anyway. See [pricing](https://www.spatiumnorth.com/spatiumddi/pricing) or [contact us](https://www.spatiumnorth.com/contact). Managed service providers can [partner](https://www.spatiumnorth.com/spatiumddi/partners) to run it for their clients.
- **Individuals**: small tips cover the boring stuff (a domain, a homelab SSD, the occasional cloud VM to test a topology I don't have locally). No tiers, no perks, no obligation.
- **Community**: questions and design discussion in [GitHub Discussions](https://github.com/spatiumnorth/spatiumddi/discussions) and on [Discord](https://discord.com/invite/ANJAnvg2Dd).

<p align="left">
  <a href="https://buymeacoffee.com/mzac"><img src="https://img.shields.io/badge/Buy%20me%20a%20coffee-FFDD00?logo=buy-me-a-coffee&logoColor=000000" alt="Buy me a coffee" /></a>
</p>

## Contributing

Contributions are welcome.

- Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a PR. Every commit needs a DCO sign-off (`git commit -s`), explained there.
- Good first tasks are tagged on the [issue tracker](https://github.com/spatiumnorth/spatiumddi/issues).
- How decisions are made is in [GOVERNANCE.md](GOVERNANCE.md); the code of conduct is in [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Contributors

Thanks to everyone who has opened a pull request against SpatiumDDI.

| | Contributor | Area |
|---|---|---|
| <img src="https://github.com/mzac.png" width="48" alt=""> | [@mzac](https://github.com/mzac) | Maintainer |
| <img src="https://github.com/amoona6.png" width="48" alt=""> | [@amoona6](https://github.com/amoona6) | Appliance unattended installer, firewall sole-etcd-member fix, control-plane node-loss HA recovery |
| <img src="https://github.com/tristanbob.png" width="48" alt=""> | [@tristanbob](https://github.com/tristanbob) | `authlib.jose` → `joserfc` migration, pairing-code prune fix |
| <img src="https://github.com/Cmonnich.png" width="48" alt=""> | [@Cmonnich](https://github.com/Cmonnich) | Technitium DNS driver |
| <img src="https://github.com/waza-ari.png" width="48" alt=""> | [@waza-ari](https://github.com/waza-ari) | Agentless FortiGate cloud DHCP driver |
| <img src="https://github.com/stefanriegel.png" width="48" alt=""> | [@stefanriegel](https://github.com/stefanriegel) | Multi-node appliance field testing and fixes: Technitium zone types and blocklists, cloud DNS health, DHCP server groups, blocklist feed memory, alert evaluator |
| <img src="https://github.com/containerguy.png" width="48" alt=""> | [@containerguy](https://github.com/containerguy) | Hetzner DNS driver on the Hetzner Cloud API, Raspberry Pi 5 appliance profile |
| <img src="https://github.com/AlexeyShalaev.png" width="48" alt=""> | [@AlexeyShalaev](https://github.com/AlexeyShalaev) | Time-partitioned query, activity and RPZ log tables |

Opened a PR and not listed? That is an oversight, not a judgement. Say so on the [issue tracker](https://github.com/spatiumnorth/spatiumddi/issues) and it will be fixed. The list is written by hand when a contributor's first PR merges; a weekly check (`.github/workflows/contributors-check.yml`) opens an issue when someone is missing.

## License

Released under the [Apache 2.0 License](LICENSE).

Bundled components (BIND9, PowerDNS, Technitium, ISC Kea, k3s, and the appliance's Debian userland) are distributed under their own licenses. See [NOTICE](NOTICE) for the attribution manifest, and [Third-Party Components](docs/THIRD_PARTY.md) for the full catalogue.

---

<p align="center">
  Built with ❤️ by <a href="https://www.spatiumnorth.com">SpatiumNorth</a> and the SpatiumDDI community · <a href="https://www.spatiumddi.com">docs</a> · <a href="https://www.spatiumnorth.com">spatiumnorth.com</a>
</p>
