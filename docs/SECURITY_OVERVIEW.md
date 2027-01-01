---
layout: default
title: Security overview
description: Trust boundaries, sign-in, permissions, the audit log, data handling, signed releases and how to report a problem, each with where to check it.
---

# Security overview

One page for a security review of SpatiumDDI: what it does, what it does not
do, and where each statement can be checked. The reasoning behind it, with the
risks that remain, is in the [threat model](THREAT_MODEL.md).

## Trust boundaries

| Part | Trusted with | Reached by |
|---|---|---|
| Control plane (API, worker, PostgreSQL, Redis) | Everything: the source of truth for IPAM, DNS, DHCP, accounts and the audit log | Browsers, API clients and agents, over HTTPS when it is set up as documented |
| DNS and DHCP agents | The configuration they are sent for their own server group | They call the control plane. It does not call them |
| DNS and DHCP service | Answers to clients | The networks you serve |
| Appliance supervisor | The host it runs on | It calls the control plane, like an agent |

## Sign-in and permissions

- Local accounts (bcrypt), LDAP, OpenID Connect, SAML, RADIUS and TACACS+.
  TOTP as a second factor for local accounts. [AUTH](features/AUTH.md)
- Every request is authorized by the API, whatever the console shows. Roles
  grant an action on a resource type, or on one resource, and are given to
  groups. [PERMISSIONS](PERMISSIONS.md)
- Access tokens live 15 minutes by default. Sessions can be listed and ended.
  API tokens are stored as SHA-256 hashes and can be limited in scope.
- Guessing is limited per source, per name and per install. Account lockout is
  available and off by default.
- Deletes can be made to need a second person.

## Audit log

Changes made by users and API clients are written to the audit log in the same
transaction as the change. The application never edits or deletes an entry,
database triggers refuse both, and each entry carries the hash of the one
before it. New entries are checked every night and the whole chain every week.
That makes it **tamper-evident, not tamper-proof**: it shows an entry that was
edited or removed, and not a database owner who rebuilds or shortens the chain.
Forward the entries if that matters to you. They can go to a SIEM as they are written. [OBSERVABILITY](OBSERVABILITY.md)

## Data

- Credentials are encrypted when they are saved (Fernet: AES-128-CBC with
  HMAC-SHA256).
- In a backup archive only the keys are encrypted, with your passphrase. The
  database dump in it is not: keep archives where you would keep the database.
  [SYSTEM_ADMIN](features/SYSTEM_ADMIN.md)
- **No telemetry**: no analytics, no crash reports, no phone-home. One
  connection is on by default, a daily anonymous look at GitHub for a newer
  release, and it can be turned off. Every outbound connection is listed in
  [PRIVACY](PRIVACY.md).
- Runs without internet access. [AIRGAP](deployment/AIRGAP.md)

## Releases and dependencies

- The images and the Helm chart of a release are signed since 1.1.0 (cosign,
  keyless), with SLSA build provenance, and an SPDX SBOM for each image. The commands to check
  them are in [Verifying a release](deployment/RELEASE_VERIFICATION.md).
- An image with a HIGH or CRITICAL finding (Trivy) is not released when the
  fixed package can be installed.
- CodeQL, secret scanning with push protection, Dependabot, and pinned versions of the main components ([list](THIRD_PARTY.md)).
- The [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/spatiumnorth/spatiumddi)
  of the repository is public and measured every week.

## Reporting a problem

Privately, through a
[GitHub security advisory](https://github.com/spatiumnorth/spatiumddi/security/advisories/new).
How we answer, and what we publish, is in the
[security policy](https://github.com/spatiumnorth/spatiumddi/blob/main/SECURITY.md).
Fixed problems are published as
[advisories](https://github.com/spatiumnorth/spatiumddi/security/advisories)
with the affected and the fixed versions.

## What we do not have

No external penetration test and no certification (ISO 27001, SOC 2, FIPS
140-3) at this time.
