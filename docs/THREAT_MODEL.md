---
layout: default
title: Threat model
description: What SpatiumDDI protects, against whom, how, and the risks that remain.
---

# Threat model

What SpatiumDDI protects, against whom, how, and what is left. For a short
version see the [security overview](SECURITY_OVERVIEW.md). It describes a
supported deployment (Docker Compose, Kubernetes or the OS appliance) set up as
documented. Please report a gap you find [privately](https://github.com/spatiumnorth/spatiumddi/security/advisories/new).

## 1. What is worth protecting

| Asset | Why |
|---|---|
| DNS and DHCP configuration | Whoever can change an answer, a gateway or a resolver can redirect a network |
| DNS and DHCP service | Most of a network stops without it |
| Stored credentials | Directory binds, DNS provider tokens, Windows, firewalls, hypervisors: they open other systems |
| Accounts, roles, sessions, API tokens | They open everything above |
| The audit log | The record of who did what |
| The address plan, leases and query logs | A map of the network, and of people's devices |
| The release and update path | It reaches every install |

## 2. Boundaries

1. **Client to control plane.** Browsers, scripts and the mobile app to the
   API through the web server. Everything that crosses it is untrusted until it
   is authenticated and authorized.
2. **Agent to control plane.** DNS, DHCP and looking-glass agents and the
   appliance supervisor call the control plane; it never connects to them. An agent is sent the configuration of its own server group.
3. **Network to DNS and DHCP service.** Any device on a served network can send
   anything.
4. **Control plane to other systems.** Integrations, directories, DNS
   providers, webhooks, feeds. What they answer is untrusted input.
5. **Control plane to its datastores.** PostgreSQL and Redis are inside the
   control plane. Whoever can write to them is trusted with everything.
6. **Appliance host.** The supervisor is a privileged container: it writes
   host configuration, the firewall and the upgrade slots. Root on an appliance
   node is outside what the product can defend against.
7. **Source to release.** GitHub, its hosted runners, the registry, and the
   components we build on.

## 3. Who we think about

| Attacker | Starts with |
|---|---|
| A. Somebody on a served network | Can send DNS and DHCP packets |
| B. Somebody who can reach the console or API | No account |
| C. A user with limited rights | A valid account or API token |
| D. Somebody on the path between two parts | Can read or change traffic |
| E. A compromised agent host | The agent's token, its key and its group's configuration |
| F. A malicious or taken-over system we talk to | Our requests, and the answers to them |
| G. Somebody who attacks the supply chain | A dependency, an action, a registry account |
| H. Somebody with the disk or a backup | A copy of the data |

Not defended against: a superadmin, the owner of the database, and root on a
control-plane host. Audit entries forwarded to another system stay out of their reach.

## 4. What is in place

| Against | Mitigations |
|---|---|
| A | The DNS and DHCP engines are separate processes from the agents that configure them. Recursion and updates follow access lists, and zone transfers are refused to unknown clients. SpatiumDDI signs its own updates with TSIG, and you can allow others by key or by address. Response rate limiting is available. On the appliance the host firewall drops by default and opens the ports of the roles a node has |
| B | Passwords hashed with bcrypt; sign-in budgets per source, name and install; optional lockout and TOTP; an unknown name costs the same time as a wrong password. The install refuses to start with a placeholder or short `SECRET_KEY`, and the default `admin` password must be changed at the first sign-in. Refresh tokens are in an HttpOnly, SameSite=Strict cookie. Content-Security-Policy, no framing, TLS 1.2 or later where we end TLS |
| C | Tests fail the build when a route has no permission check and is not a listed exception. Refusals are audited. A user cannot give away rights they do not hold. Stored secrets are left out of normal answers; a few can be revealed or are shown once. Some actions ask for the password again. Deletes can need a second person |
| D | With an https address for the control plane, agents check its certificate against the system's certificate authorities, your own, or a pinned fingerprint. Give every agent outside the host or cluster such an address. DoT and DoH for clients and for forwarding. LDAPS and StartTLS |
| E | An agent's token works for its own server. After a compromise, change the agent key first and then delete the server. An agent keeps its last good configuration and goes on serving when the control plane is away |
| F | Time limits and size limits on answers, typed parsing. Certificates are checked by default, except for Windows servers (WinRM), where you turn it on. The HTTPS-upload and Git backup destinations refuse loopback, link-local and cloud metadata addresses |
| G | Pinned versions of the main components, GitHub Actions pinned by digest, Trivy on every released image, CodeQL, secret scanning with push protection. The images and chart of a release are signed with provenance, by the release workflow and for a tag on `main` only, and each image has an SBOM. The code of a first-time contributor does not run in CI before a maintainer has read and approved it |
| H | Credentials are encrypted when they are saved, with a key that is not in the database. A backup holds that key only under your passphrase. A support bundle is by default scrubbed of secrets, with names and addresses replaced as far as they are recognised: read it before you send it |

Across all of them: the changes users and API clients make are in a hash-chained audit log, and the
release process does not publish an image with a known HIGH or CRITICAL finding
when the fixed package can be installed.

## 5. What remains

Known, accepted for now, and public. Plan for them.

| Risk | What to do meanwhile | Tracked |
|---|---|---|
| Traffic between the nodes of a cluster, to PostgreSQL and Redis and between some parts, is not encrypted | Keep cluster nodes on a network you trust, or use a CNI that encrypts | [#4019](https://github.com/spatiumnorth/spatiumddi/issues/4019) |
| The appliance checks an upgrade image against a checksum when one is given, which shows a whole download and not who made it | Download from the project's releases page over HTTPS, and limit who has the right to upgrade | [#1251](https://github.com/spatiumnorth/spatiumddi/issues/1251) |
| Appliance disks are not encrypted, and Secure Boot is not supported | Physical security; storage that encrypts | [#881](https://github.com/spatiumnorth/spatiumddi/issues/881) |
| The database dump in a backup archive is not encrypted | A destination with restricted access and encryption at rest | [SYSTEM_ADMIN](features/SYSTEM_ADMIN.md) |
| Integrations may be pointed at private addresses, since that is their purpose; for most of them a loopback or metadata address is logged and not refused | Give the right to configure integrations to few people; filter the control plane's outbound traffic | [#1263](https://github.com/spatiumnorth/spatiumddi/issues/1263) |
| A RADIUS reply without Message-Authenticator is accepted | Keep RADIUS on a trusted network, or use another provider | [#4916](https://github.com/spatiumnorth/spatiumddi/issues/4916) |
| An appliance cannot be given a private certificate authority for LDAPS and OIDC | A publicly trusted certificate on the directory | [#6686](https://github.com/spatiumnorth/spatiumddi/issues/6686) |
| Agent keys and API tokens are changed by hand, not on a schedule | Change them as your policy asks | [#4738](https://github.com/spatiumnorth/spatiumddi/issues/4738) |
| The sign-in budgets can be spent on purpose, which refuses password sign-ins for 15 minutes at a time | Do not expose the console to the internet; OIDC and SAML sign-in are not affected | [AUTH](features/AUTH.md#sign-in-throttles) |
| The sign-in budgets do not count while Redis is away | Lockout and a second factor | [AUTH](features/AUTH.md#sign-in-throttles) |
| Two maintainers, one organisation, and changes are merged without a required second approval | The source, its tests and its history are public | [MAINTAINERS](https://github.com/spatiumnorth/spatiumddi/blob/main/MAINTAINERS.md) |

## 6. Keeping this page true

Update it when a new kind of connection, agent or sign-in is added. A weakness that is not fixed yet and not public goes
into a private advisory, never here.
