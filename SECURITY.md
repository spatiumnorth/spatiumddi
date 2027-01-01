# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| Latest release | Yes |
| Previous release | Security fixes only |
| Older releases | No |

## Reporting a Vulnerability

**Do not report security vulnerabilities through public GitHub issues.**

Please report security vulnerabilities by opening a [GitHub Security Advisory](https://github.com/spatiumnorth/spatiumddi/security/advisories/new) on the repository.

Include in your report:
- Description of the vulnerability
- Steps to reproduce
- Affected component(s) and version(s)
- Potential impact assessment
- Any suggested remediation (optional)

We aim to acknowledge reports within **two business days** and provide an initial assessment within **five business days**. If the issue is confirmed, we will work toward a fix and coordinated disclosure.

Once a report is confirmed, we aim to release a fix within:

| Severity | Target |
|---|---|
| Critical | 7 days |
| High | 30 days |
| Medium | 90 days |
| Low | the next regular release |

These are targets, not guarantees. If we expect to miss one, we tell you why and when to expect the fix.

## Disclosure

Every confirmed vulnerability is fixed privately and disclosed once the fix ships in a release. Disclosure is a published [GitHub Security Advisory](https://github.com/spatiumnorth/spatiumddi/security/advisories) naming the affected versions and the first fixed version, so Dependabot and scanners that read the GitHub Advisory Database flag affected installs.

Advisories rated **high** or **critical** are also assigned a CVE identifier, through GitHub as the CVE Numbering Authority, so scanners that read only CVEs see them too. Low and medium advisories are published on GitHub without a CVE.

## Security Design Principles

- **All auth enforced server-side** — the API validates every request independently of the UI
- **Passwords hashed with bcrypt** — never stored in plaintext
- **JWT access tokens** — short-lived (configurable, default 15 min); refresh tokens hashed before storage
- **Append-only audit log** — every mutation is recorded before the response is returned
- **No hardcoded secrets** — all credentials via environment variables or mounted secrets
- **API tokens hashed with SHA-256** — only the prefix is stored for identification
- **RBAC with group-scoped permissions** — roles are assigned to groups, groups to users

## Known Security Considerations

- A fresh install has the account `admin` with the password `admin`, unless the installer was given another one, and asks for a new password at the first sign-in. Sign in before others can reach it.
- PostgreSQL and Redis belong on an internal network only. Docker Compose does not publish their ports; keep it that way.
- Put TLS in front of the console and the API. The appliance and the Helm chart can do it themselves; with Docker Compose use a reverse proxy ([guide](docs/deployment/REVERSE_PROXY.md)).
- The database dump in a backup archive is not encrypted. Keep archives where you would keep the database.

The [security overview](docs/SECURITY_OVERVIEW.md) describes the whole on one page, and the [threat model](docs/THREAT_MODEL.md) lists the risks that remain.

## Dependencies

- Dependabot watches the Python, npm, container and GitHub Actions dependencies. Everything it cannot see is pinned in [`versions.json`](versions.json) and compared with upstream every week.
- Every container image is scanned before a release. One with a HIGH or CRITICAL finding is not released when the fixed package can be installed. A finding whose fix has not reached the distribution's mirrors yet is reported and does not block. The images are built and scanned again every week.
- Images and the Helm chart are signed, with an SBOM and build provenance: [Verifying a release](docs/deployment/RELEASE_VERIFICATION.md).
