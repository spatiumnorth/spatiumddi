# Docker Compose Deployment

> **For multi-VM / HA / hybrid-cloud deployments**, see
> [`TOPOLOGIES.md`](TOPOLOGIES.md) — six reference topologies with
> diagrams, sizing tips, and a "you have X → start with
> topology Y" picker.

> **No internet on the host?** See [`AIRGAP.md`](AIRGAP.md) for loading the
> images from a tar and for what to turn off.

## Prerequisites

- Docker Engine 25+ and Docker Compose v2.20+
- 2 vCPU and 4 GiB RAM minimum, 4 vCPU and 8 GiB recommended. The containers
  held 1.3 GiB at rest and at most 1.65 GiB under light load, and the host with
  its OS used at most 2.2 GiB (measured on amd64; arm64 alike); the
  recommendation is derived: see [`SIZING.md`](SIZING.md#docker-compose)
- Ports 8077 (frontend, `HTTP_PORT`) and optionally 8000 (API direct access, `API_PORT`) free on the host

---

## 1. Port Reference

| Port | Service | Protocol | Notes |
|---|---|---|---|
| 8077 | Frontend (nginx) | HTTP | Host-published default; configurable via `HTTP_PORT` env var (container listens on 80) |
| 443 | Frontend (nginx) | HTTPS | When TLS is configured (see §5) |
| 8000 | API (uvicorn) | HTTP | Published on `127.0.0.1` only by default (`API_BIND`, `API_PORT`); browsers and remote agents use the frontend |
| 1053 | `dns-bind9` (profile `dns-bind9`) | UDP + TCP | Host port for the bundled BIND9. `DNS_HOST_PORT` changes it (see the 5353 note in §10) |
| 5453 | `dns-powerdns` (profile `dns-powerdns`) | UDP + TCP | Host port for the bundled PowerDNS |
| 6053 | `dns-technitium` (profile `dns-technitium`) | UDP + TCP | Host port for the bundled Technitium |
| 5432 | PostgreSQL | TCP | Internal only — never expose externally |
| 6379 | Redis | TCP | Internal only — never expose externally |

All services communicate on the `spatiumddi` Docker bridge network. Only the frontend and API ports are published to the host, plus the DNS and DHCP ports of whichever service profiles you turn on (see §2, *Running the built-in DNS and DHCP containers*).

---

## 2. First-Time Setup

```bash
# Clone the repository
git clone https://github.com/spatiumnorth/spatiumddi.git
cd spatiumddi

# Create your environment file
cp .env.example .env

# Edit .env — at minimum change POSTGRES_PASSWORD and SECRET_KEY
# SECRET_KEY: openssl rand -hex 32  (the api refuses to boot without a real one)
nano .env

# Fetch the release images (docker-compose.yml pins pre-built images from
# ghcr.io; it has no build: sections, so `docker compose build` does nothing)
docker compose pull

# Run database migrations
docker compose run --rm migrate

# Start all services
docker compose up -d
```

The API automatically creates a default admin user on first startup if no users exist:
- **Username:** `admin`
- **Password:** `admin`
- **Force password change:** Yes — you will be redirected to the change-password page on first login.

Access the UI at `http://your-host-or-ip:8077/` (or `http://localhost:8077/` if running locally). The host port is set by `HTTP_PORT` (default `8077`).


### Running the built-in DNS and DHCP containers

The managed-service containers ship under Compose profiles; opt in when you want them:

```bash
docker compose --profile dns-bind9 up -d                 # BIND9 (default)
docker compose --profile dns-powerdns up -d              # PowerDNS (issue #127)
docker compose --profile dns-technitium up -d            # Technitium (issue #746)
docker compose --profile dns-bind9 --profile dhcp up -d  # BIND9 + DHCP
```

`--profile dns` still works as a back-compat alias for `dns-bind9`. Pick the DNS driver that matches the server group on the control plane: every driver-specific feature (PowerDNS ALIAS / LUA, Technitium DoQ and encrypted-HTTPS/QUIC forwarding, BIND9 views and RPZ) gates on every server in the group running that driver.

Or set `COMPOSE_PROFILES=dns-bind9,dhcp` in your `.env`, and a plain `docker compose up -d` enables both. The DNS container needs `DNS_AGENT_KEY` in `.env` (`openssl rand -hex 32`), and the DHCP container needs `DHCP_AGENT_KEY` the same way: while it is empty the API answers every DHCP agent registration with 503 "DHCP_AGENT_KEY is not configured on the control plane".

That starts `dns-bind9` bound to host port `1053` (udp + tcp), `dns-powerdns` on `5453`, or `dns-technitium` on `6053`. The agent registers with the control plane automatically using `DNS_AGENT_KEY` and appears in the UI under **DNS → Server Groups**.

> **Upgrading from a release that used port 5353?** The DNS host port default changed from `5353` to `1053` in release `2026.05.11-1`, because 5353 is the well-known mDNS port and collides with avahi (default-on in Ubuntu desktop, Fedora and most lab distros). Either point your clients at the new port (`dig -p 1053 …`), or keep the old behaviour with `DNS_HOST_PORT=5353` in your `.env` and recreate the container.

Create a zone and a record in the UI, then verify with `dig`:

```bash
dig @127.0.0.1 -p 1053 <your-record>.<your-zone> A +short
dig @127.0.0.1 -p 1053 -x <your-ip> +short    # reverse (PTR)
```

Record changes reach BIND9 over RFC 2136, typically in under a second and with no daemon restart. Zone, ACL and view changes trigger a config reload.

**Production**: point the agent at your real control plane, expose `53/udp` and `53/tcp`, and run one container per DNS server you want in the group. All servers in a group share the same TSIG key for dynamic updates. DoT / DoH on Compose uses the `docker-compose.dns-encrypted.yml` overlay; see [DNS.md §20.2.1](../features/DNS.md).

### Seeding demo data

To populate a fresh install with a representative dataset (a DNS group with zones and records, a DHCP scope and pool, ASNs and BGP peerings, VRFs, IP space with blocks, subnets and about 30 IPs, SNMP-stubbed network devices, VLANs, domains, custom fields, IPAM templates, alert rules, and a few shared AI prompts), run the seeder. It is useful for screenshots, demos, or trying the AI Copilot:

```bash
python3 scripts/seed_demo.py http://localhost:8000 admin <your-password>
```

- **Idempotent.** Re-running the seed swallows 409s and PATCHes existing rows, so foreign-key pointers converge as new entities are added in later releases.
- **Failures are loud.** Any other refused request is printed as it happens and listed again at the end, and the script then exits 2 instead of reporting `Seed complete`.
- **Out of scope**: AI providers (secrets), webhooks (per-deployment URLs), audit-forward targets and API tokens. Those need real credentials from you.
- The Codespaces demo runs this seeder for you; see [Getting Started](../GETTING_STARTED.md#try-the-demo-github-codespaces).

---

## 3. Environment Variables

| Variable | Default | Description |
|---|---|---|
| `POSTGRES_PASSWORD` | `changeme` | PostgreSQL password — **must change** |
| `SECRET_KEY` | (none) | JWT signing key, and the source of the credential-encryption key when `CREDENTIAL_ENCRYPTION_KEY` is empty. **Required:** the api refuses to boot on the `.env.example` placeholder, anything under 32 characters, or anything that reads like a placeholder, such as `change-me…` (#1222). Use `openssl rand -hex 32`. To replace one an install already uses, see [Rotating `SECRET_KEY`](#rotating-secret_key) |
| `CREDENTIAL_ENCRYPTION_KEY` | (empty) | Fernet key for stored credentials. **Set it** (`python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`): empty derives the key from `SECRET_KEY`, which also signs session tokens. Setting it on a running install is safe, values already stored keep decrypting; see [Moving stored credentials onto a dedicated key](#moving-stored-credentials-onto-a-dedicated-key). A value that is not a valid Fernet key stops the api from booting. Back it up: values written under it are unreadable without it |
| `ALLOW_INSECURE_SECRET_KEY` | `false` | Boot on a placeholder or weak `SECRET_KEY` with a warning instead of refusing. **Local development only** — `docker-compose.dev.yml` sets it; nothing else should |
| `HTTP_PORT` | `8077` | Host port for the frontend |
| `API_PORT` | `8000` | Host port for the API |
| `API_BIND` | `127.0.0.1` | Host address the API port is published on. Widening it (e.g. `0.0.0.0`) lets LAN clients reach the API directly; if you do, narrow `TRUSTED_PROXY_CIDRS` to the frontend's address, since the API believes `X-Real-IP` from those peers (#1221) |
| `TRUSTED_PROXY_CIDRS` | private, loopback, CGNAT and ULA ranges | Peers whose `X-Real-IP` / `X-Forwarded-Proto` the API applies. `*` trusts every peer |
| `FRONTEND_TRUSTED_PROXY_CIDRS` | unset (trust no proxy) | Your own reverse proxy in front of the frontend: the frontend nginx keeps its `X-Forwarded-Proto` and takes the client address from its `X-Forwarded-For`. List only the proxy. See [`REVERSE_PROXY.md`](REVERSE_PROXY.md) |
| `LOGIN_FAIL_MAX_PER_USERNAME` | `20` | Failed passwords per submitted username per 15 minutes before `/auth/login` answers `429` for that name. `0` turns it off. See [Sign-in throttles](../features/AUTH.md#sign-in-throttles) |
| `LOGIN_FAIL_MAX_GLOBAL` | `500` | Failed passwords across the whole install per 15 minutes before every password sign-in answers `429` until the window ends. `0` turns it off. See [Sign-in throttles](../features/AUTH.md#sign-in-throttles) |
| `DATABASE_URL` | auto-constructed | Override only if using an external PostgreSQL |
| `REDIS_URL` | `redis://redis:6379/0` | Override to point at an external Redis |
| `DEBUG` | `false` | Enable FastAPI debug mode |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `15` | JWT access token lifetime |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `7` | Refresh token lifetime |
| `PDNS_PROXY_PROTOCOL_FROM` | unset | PowerDNS behind the dnsdist front only: the front's address or the compose network CIDR. Turns on PROXY protocol between the front and pdns so transfer / update ACLs and the query log see the real client. See [DNS drivers 2.7](../drivers/DNS_DRIVERS.md#27-dnsdist-front-for-powerdns-issue-146-phase-2) |

---

## 4. Resetting the Admin Password (CLI)

If no superadmin can sign in, recover an account from inside the API container:

```bash
# in a terminal: asks for the new password
docker compose exec api python -m app.core.recover_admin --username admin
# without a terminal: -T, and have the password generated and printed once
docker compose exec -T api python -m app.core.recover_admin --username admin --generate-password
```

What it changes, the other options and the refusals are in
[Troubleshooting](../TROUBLESHOOTING.md#resetting-the-admin-password).

---

## 5. TLS / HTTPS

Options A and B put a reverse proxy in front of the frontend. Whatever proxy
you use, read [`REVERSE_PROXY.md`](REVERSE_PROXY.md) too: it covers the
settings that make sign-in, SSO and the login throttle work behind one
(External URL, `FRONTEND_TRUSTED_PROXY_CIDRS`, streaming), with examples for nginx,
Caddy, Traefik, HAProxy and Nginx Proxy Manager.

### Option A: Terminate TLS at the host with nginx (recommended for VMs)

Place a reverse proxy in front of the `spatiumddi-frontend-1` container:

```nginx
server {
    listen 443 ssl;
    server_name spatiumddi.example.com;

    ssl_certificate     /etc/letsencrypt/live/spatiumddi.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/spatiumddi.example.com/privkey.pem;

    location / {
        proxy_pass         http://localhost:8077;
        proxy_set_header   Host $host;
        proxy_set_header   X-Real-IP $remote_addr;
        proxy_set_header   X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto https;
        proxy_http_version 1.1;
        proxy_buffering    off;          # AI chat / log streams
        proxy_read_timeout 3600s;
        client_max_body_size 4g;
    }
}
```

Then set `FRONTEND_TRUSTED_PROXY_CIDRS` in `.env` to the address the proxy
connects from (a proxy on the Docker host itself usually arrives from the
compose network's gateway, e.g. `172.18.0.1`; the frontend's access log shows
it) and set **Settings → Application → Branding & URL → External URL** to the public `https://`
URL. Without the first the frontend nginx overwrites the proxy's
`X-Forwarded-Proto` and client address, so every user shares one login
throttle bucket and SSO callbacks are built as `http://`.

### Option B: Caddy (automatic Let's Encrypt — simplest for appliance installs)

```caddyfile
spatiumddi.example.com {
    reverse_proxy localhost:8077
}
```

Caddy handles ACME certificate issuance and renewal automatically.

### Option C: TLS inside the nginx container

Mount your certificate files and a replacement nginx **template** into the
frontend container. Do not mount a file over
`/etc/nginx/conf.d/default.conf`: the image's entrypoint renders that file at
every start from `/etc/nginx/templates/default.conf.template`
(substituting `API_UPSTREAM_HOST`, `API_UPSTREAM_PORT`,
`NGINX_LOCAL_RESOLVERS` and the trusted-proxy blocks), so a mounted file is
overwritten. Under Compose `API_UPSTREAM_HOST` stays the name `api`, which nginx
looks up again every 10 seconds, because a re-created container has another
address; only in Kubernetes does the entrypoint put the Service's cluster
address there ([#7661](https://github.com/spatiumnorth/spatiumddi/issues/7661)).

Start from the repository's `frontend/default.conf.template` (or the TLS
variant in `charts/spatiumddi/templates/frontend-tls-config.yaml`, which
already has the `listen 443 ssl` server and the certificate paths), keep its
`${...}` placeholders, and mount your edited copy:

```yaml
# In docker-compose.override.yml
services:
  frontend:
    ports:
      - "443:443"
    volumes:
      - /etc/letsencrypt/live/ddi.example.com/fullchain.pem:/etc/nginx/tls/tls.crt:ro
      - /etc/letsencrypt/live/ddi.example.com/privkey.pem:/etc/nginx/tls/tls.key:ro
      - ./default.conf.template:/etc/nginx/templates/default.conf.template:ro
```

### ACME / DNS Challenge (for IPAM-integrated certificate management)

SpatiumDDI ships an [acme-dns](https://github.com/joohoi/acme-dns)-compatible HTTP surface under `/api/v1/acme/` for creating and removing ACME DNS-01 challenge TXT records. External ACME clients (certbot, lego, acme.sh) can complete DNS challenges using SpatiumDDI as the DNS backend by CNAME-ing `_acme-challenge.<their-domain>` to a SpatiumDDI-managed subdomain and updating the TXT record over the acme-dns protocol:

```bash
# Example with lego (supports acme-dns out of the box)
export ACME_DNS_API_BASE=https://spatiumddi.example.com/api/v1/acme
export ACME_DNS_STORAGE_PATH=./acme-dns-accounts.json
lego --email you@example.com --dns acme-dns -d your-domain.example.com run
```

See [`docs/features/ACME.md`](../features/ACME.md) for the full ACME provider specification.

---

## 6. PostgreSQL High Availability (Docker Compose)

The Compose stack runs one PostgreSQL container, and **Compose HA is not supported in 1.0**. For a highly available database, run the OS appliance's multi-node control plane ([Topology 7](TOPOLOGIES.md#topology-7--appliance-multi-node-control-plane-ha-272)) or Kubernetes with CloudNativePG (see `k8s/README.md`).

The repo's `k8s/ha/postgres-docker-compose.yaml` is **not a working HA path**. Layered on this stack, Patroni never starts, the overlay renames the project onto empty volumes, its network does not exist, and `docker-compose.yml` hardcodes `DATABASE_URL`, so pointing `.env` at HAProxy changes nothing. The file's header lists the details. Making Compose HA real is tracked in [#137](https://github.com/spatiumnorth/spatiumddi/issues/137).

---

## 7. Redis High Availability (Docker Compose)

The default single Redis container uses `maxmemory-policy allkeys-lru` for Celery task queues. For HA, run Redis with Sentinel yourself, on three hosts:

- `k8s/ha/redis-sentinel.yaml` is the pattern for Redis' and Sentinel's own settings, and for what a copy does before it starts: it asks the Sentinels which copy is the master. Take that over too. A copy that starts as the master again, because it was the master before, is a second one after a failover, and what is written to it is lost (#6981). The script in the manifest expects the names that Kubernetes gives the pods.
- Give `api`, `worker` and `beat` `sentinel://` URLs in `REDIS_URL`, `CELERY_BROKER_URL` and `CELERY_RESULT_BACKEND`, in an override file: `docker-compose.yml` sets all three itself. `k8s/base/api.yaml` shows what they look like. Name every Sentinel in each of the three. `REDIS_URL` takes them in one URL, with commas. The two Celery settings want a whole URL for each Sentinel, joined with `;`, and each with the password and the database. With one name in them, background jobs are not sent while that Sentinel does not answer (#7103).
- Redis and Valkey in cluster mode do not work. SpatiumDDI connects to one master.

---

## 8. Upgrading

> **A dead client cannot block the migration (#3932).** The bundled Postgres starts with TCP keepalives of 60 s / 10 s / 6 (a vanished peer's session is dropped in about two minutes) and `idle_in_transaction_session_timeout=1h` as a backstop for a stuck live client. It also sets `max_locks_per_transaction=256`, room for a full restore ([#7648](https://github.com/spatiumnorth/spatiumddi/issues/7648)). `migrate` sets a `MIGRATION_LOCK_TIMEOUT_SECONDS` (30) `lock_timeout`; after each timed-out wait it logs `migration waiting on lock held by pid N`, ends `idle in transaction` sessions of the app's role that it is waiting on (`pg_blocking_pids`) and that have been idle over `MIGRATION_STALE_IDLE_TXN_SECONDS` (default 300), and retries, without limit unless `MIGRATION_LOCK_RETRIES` is set, so a migration behind a running backup still waits it out. Changing the `command` recreates the `postgres` container once on the first `docker compose up` after upgrading; an external database needs the same settings applied by its operator.

> **Take a backup before upgrading.** Sign in as a superadmin → **System Admin → Backup → Manual → Build + download**, supply a passphrase you'll remember (or pick a configured destination's **Run now** button). The archive is what brings you back if the upgrade goes wrong: see [Going back to the release before](#going-back-to-the-release-before), and §9 for the full backup / restore surface.

```bash
# Refresh docker-compose.yml and .env.example for any new fields
git pull

# Fetch the new images. This is the step that upgrades: the compose file
# pins pre-built images, so `docker compose build` rebuilds nothing, and
# without a pull `up` keeps running the images already on the host.
docker compose pull

# Run new migrations (safe to run — Alembic is idempotent)
docker compose run --rm migrate

# Recreate every service whose image changed
docker compose up -d
```

`docker compose pull` and `docker compose up -d` act only on the profiles that
are active. If you enable the DNS / DHCP / Looking Glass containers through
`COMPOSE_PROFILES` in `.env`, they are upgraded with the rest. If you start
them with `--profile` on the command line instead, pass the same `--profile`
flags to both `pull` and `up -d`, or those containers keep running the old
images against the newly migrated control plane.

If you skipped the backup and need to roll back: every restore takes a `pre-restore-{ts}.zip` safety dump under `/var/lib/spatiumddi/backups/` automatically (passphrase is the literal string `pre-restore-safety`). That gets you back to wherever the last restore landed — but it does **not** cover an upgrade you ran without a restore in between, so take the backup above. Since 1.0.2 the migrate step also writes a snapshot before it changes the database; [Going back to the release before](#going-back-to-the-release-before) uses it.

### Versions: track latest, or pin a release

Every component (api, worker, beat, frontend, dns-bind9, dhcp-kea) ships at the same tag. Releases up to the bridge are CalVer (`YYYY.MM.DD-N`); from 1.0.0 they are SemVer (`MAJOR.MINOR.PATCH`), and every SemVer release is newer than every CalVer one. The image tag is controlled by `SPATIUMDDI_VERSION` in your `.env`.

> **Reaching 1.0.0 from a CalVer release.** Upgrade to the bridge, the last CalVer release, first. The code that decides whether a version is newer runs in the version you upgrade *from*, and only the bridge and later know that `1.0.0` comes after `2026.x`: an older install is never offered 1.0.0, and its upgrade preflight refuses it. The 1.0.0 release notes name the bridge; see also [Upgrading to 1.0.0](APPLIANCE.md#upgrading-to-100).

**Track latest** is the default: your `.env` ships with `SPATIUMDDI_VERSION=latest`, and the four commands above are the whole upgrade.

**Pin a release** for production, where you want it reproducible with no surprise upgrades:

```bash
# In your .env:
SPATIUMDDI_VERSION=1.0.2

# Then:
docker compose pull
docker compose run --rm migrate
docker compose up -d
```

Bump the pinned version when you are ready to upgrade and re-run the same three commands. Always change it in `.env`: a version written only in front of the command (`SPATIUMDDI_VERSION=... docker compose up -d`) is forgotten, and the next plain `docker compose up -d` puts the old release back over the newer database. The API, the console, DNS and DHCP then stay down until `.env` names the newer release and you run `docker compose up -d` again.

> Pin with the current `docker-compose.yml`: it pulls from `ghcr.io/spatiumnorth/`, where every release tag is published. A copy taken from a release tag up to and including `2026.09.04-1`, or from a checkout older than the organization move (#1100), names `ghcr.io/spatiumddi/` instead, which now answers `denied`. `git pull` first, or change `ghcr.io/spatiumddi/` to `ghcr.io/spatiumnorth/` in your copy.

### Notes

- **Backups.** Besides the Build + download button above, you can pick a configured remote destination's **Run now**. Ten destination kinds ship (local volume, S3, SCP, Azure Blob, SMB, FTP, GCS, WebDAV, NFS, HTTPS PUT), plus selective per-section restore, cross-install secret rewrap and an alembic upgrade on restore. See §9 and [SYSTEM_ADMIN.md](../features/SYSTEM_ADMIN.md).
- **`docker compose run --rm migrate`** runs alembic against your current schema and is safe to run on every upgrade: it exits as a no-op when there are no new migrations.
- **Migrations only go forward.** Setting an older version alone does not work once a release has changed the database: the migrate step refuses, and the API, DNS and DHCP containers are not started. See [Going back to the release before](#going-back-to-the-release-before).
- **Read the CHANGELOG.** The entry for your target version carries any release-specific upgrade notes (for example, operators on Kea HA must read theirs before upgrading).
- **The sidebar shows the running version** in the bottom-left corner and an `update available` badge when a newer GitHub release exists. The version probe runs hourly.


### Going back to the release before

This puts back the database as it was before the upgrade, on the same host with the same `.env`. **Every change made since then is lost.** The "put the snapshot back" call that the migrate step's message names works on the appliance only.

```bash
# 1. The snapshot that the migrate step wrote before the upgrade. Or use the
#    archive you downloaded; it holds the same file, database.dump.
#    Step 3 needs unzip on this host: check that now (unzip -v).
docker compose cp api:/var/lib/spatiumddi/backups/pre-upgrade ./pre-upgrade
ls -l ./pre-upgrade            # stop here if the archive you need is not listed

# 2. Stop everything. Then set SPATIUMDDI_VERSION in .env to the release you
#    came from (a number such as 1.1.0, not "latest").
docker compose stop

# 3. Replace the database with an empty one and load the snapshot into it.
docker compose up -d --wait postgres
docker compose exec -T postgres psql -U spatiumddi -d postgres -v ON_ERROR_STOP=1 \
  -c 'DROP DATABASE spatiumddi WITH (FORCE)' \
  -c 'CREATE DATABASE spatiumddi TEMPLATE template0'
unzip -p ./pre-upgrade/<ARCHIVE>.zip database.dump \
  | docker compose exec -T postgres pg_restore --exit-on-error --no-owner --no-acl \
      -U spatiumddi -d spatiumddi

# 4. Start the old release. Add your --profile flags if you use them.
docker compose up -d

# 5. When you can sign in to the console again, wait a minute, then restart the
#    DNS servers you run here (dns-bind9, dns-powerdns, dns-technitium).
docker compose restart dns-bind9
```

Do not leave out step 5. A DNS server keeps its last records in a volume of its own, so until that restart it answers the records from after the upgrade, although the console shows the zone as synced. Restarted too early it starts from those records again, which is why the minute matters. DNS servers on other hosts need the same restart there.

If you have only set the version back and everything is down, nothing is lost: name the newer release in `.env` again and run `docker compose up -d`.

### Moving stored credentials onto a dedicated key

Until `CREDENTIAL_ENCRYPTION_KEY` is set, every stored credential is encrypted under a key derived from `SECRET_KEY`. Compose does not generate one for you (the helm chart and the appliance do), so on an existing install:

1. Generate a key and add it to `.env`: `CREDENTIAL_ENCRYPTION_KEY=<Fernet.generate_key()>`. Keep a copy somewhere that is not this host; the backup archive's `secrets.enc` carries it too.
2. Restart the stack (`docker compose up -d`). Nothing is lost at this point: new writes use the new key, and the `SECRET_KEY`-derived key stays a read fallback, so every value already stored still decrypts.
3. Move the existing values across: `docker compose exec api python -m app.core.rotate_credential_key`. It re-encrypts every stored credential (the same column walk a cross-install restore uses), records an audit row (`rotate_credential_key`, counts only, never keys), and is idempotent and resumable: a value already under the dedicated key is skipped, so re-running it after an interruption, or after an old pod wrote one more value, is safe. It can run while the stack is up.

The `SECRET_KEY`-derived fallback is never removed, so a missed value still decrypts. To replace a dedicated key that is already in use, stop the stack, set the new one, and run the command with `OLD_CREDENTIAL_ENCRYPTION_KEY` set to the old one (environment only).

### Rotating `SECRET_KEY`

Needed when an install has been running on the `.env.example` placeholder or another weak key: from #1222 the api refuses to start on one, and an upgrade stops there with an error pointing here. It is also how you rotate a key you suspect has leaked.

Rotating it also means backup retention no longer recognises the archives written under the old key, so it keeps them: [delete them by hand](../features/SYSTEM_ADMIN.md#which-archives-retention-deletes).

`SECRET_KEY` does two jobs. It signs session tokens, which simply stop verifying, so everyone signs in again. And unless `CREDENTIAL_ENCRYPTION_KEY` is set, it is the source of the key every stored credential is encrypted with (LDAP binds, integration tokens, AI provider keys, TSIG secrets, backup-target passwords). Those have to be re-encrypted for the new key before the api uses them, or they all become unreadable:

```bash
docker compose stop api worker beat

# Keep the key being replaced IN A FILE, not only in this shell: once .env
# holds the new key, this file is the only copy of the old one, and every
# stored credential is unreadable without it. Strip quotes, because compose
# reads SECRET_KEY="abc" as abc. With no SECRET_KEY line at all, the install
# has been running on the built-in default, which is the placeholder.
# A second run must not overwrite the saved key with the new one, so it
# refuses while a rotation is in progress.
if [ -e .env.old-secret-key ]; then
  echo "A rotation is in progress (.env.old-secret-key exists): rerun only the" \
       "docker compose run line below." >&2
else
  NEW_SECRET_KEY="$(openssl rand -hex 32)"
  if grep -q '^SECRET_KEY=' .env; then
    ( umask 077; grep '^SECRET_KEY=' .env | tail -n 1 | cut -d= -f2- \
        | sed -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/" > .env.old-secret-key )
    # -i.bak works with both GNU and BSD (macOS) sed.
    sed -i.bak "s|^SECRET_KEY=.*|SECRET_KEY=${NEW_SECRET_KEY}|" .env && rm -f .env.bak
  else
    ( umask 077; printf '%s\n' 'change-me-to-a-random-32-char-string' > .env.old-secret-key )
    echo "SECRET_KEY=${NEW_SECRET_KEY}" >> .env
  fi
  unset NEW_SECRET_KEY
fi

# Re-encrypt every stored credential from the old key to the new one.
# `-e OLD_SECRET_KEY` with no value passes it through from this shell, so
# the key never appears on a command line.
OLD_SECRET_KEY="$(cat .env.old-secret-key)" docker compose run --rm -e OLD_SECRET_KEY api \
  python -m app.core.rotate_secret_key
```

Only when that command ends with `Done.`, remove the saved key and start the stack:

```bash
rm .env.old-secret-key
docker compose up -d api worker beat
```

If it reports `NOT COMPLETE`, leave `.env.old-secret-key` where it is: it is the only copy of the old key. Fix what the output names and run the `docker compose run` line again.

The command reports how many values it re-encrypted and records an audit row. It is safe to run again: a value already under the new key is skipped. If `CREDENTIAL_ENCRYPTION_KEY` was already set and you are changing it at the same time, pass the old one as `OLD_CREDENTIAL_ENCRYPTION_KEY` (exported, and `-e OLD_CREDENTIAL_ENCRYPTION_KEY` like above). Leave it unset if the install had no credential key before, including when you are adding one now. If it is set and unchanged, values already moved onto it (see [above](#moving-stored-credentials-onto-a-dedicated-key)) are found under the current key and skipped; only values still under the old `SECRET_KEY`-derived key are re-encrypted.

If the install ran on a **placeholder** key, anyone who knew it could sign requests as any user. After rotating, review **Admin → API tokens** and the users and superadmins list, and check the audit log for changes you do not recognise: a token or account created with a forged session survives the rotation.

---

## 9. Backup and Restore

The full backup + restore surface lives in **System Admin → Backup**: build-and-download, configured remote destinations (local volume, S3 / S3-compatible, SCP/SFTP, Azure Blob, SMB/CIFS, FTP/FTPS, Google Cloud Storage, WebDAV, NFS, HTTPS PUT/POST), scheduled cron + retention, restore-from-file, restore-from-destination, archive proxy-download, selective restore. See [`docs/features/SYSTEM_ADMIN.md`](../features/SYSTEM_ADMIN.md#29-backup-and-restore) for the full operator reference.

The shape that's specific to Docker Compose:

### Local-volume target

A `local_volume` destination writes archives to a filesystem path inside the containers, and two containers use it: the worker writes every scheduled run, and the api writes a manual **Run now** and lists, downloads and restores archives. So the path **must** be one volume mounted on both. Otherwise each container keeps its own copy in its writable layer: scheduled archives never appear in the target's archive list, and every archive is lost at the next container recreate. `docker-compose.yml` mounts `spatium_backups` on both at `/var/lib/spatiumddi/backups`, the path a new target suggests:

```yaml
# docker-compose.yml
services:
  api:
    volumes:
      - spatium_backups:/var/lib/spatiumddi/backups
  worker:
    volumes:
      - spatium_backups:/var/lib/spatiumddi/backups
volumes:
  spatium_backups:
```

To use another path, mount a volume there on **both** services. **Test connection** on the target warns when its path is not on a mounted volume. Restore's `pre-restore-{ts}.zip` safety dump is written to the same directory.

Upgrading from a compose file that had this volume commented out (every release up to and including `2026.09.04-1`): archives written before the upgrade exist only inside the running api and worker containers. Copy them out before the upgrade recreates the containers — `docker compose cp api:/var/lib/spatiumddi/backups ./backups-api`, and the same for `worker`.

### Out-of-band PostgreSQL dump (fallback only)

The in-app backup is the supported path — it captures the encrypted master key, the alembic head, and every Fernet-encrypted column in a single zip. A bare `pg_dump` of the postgres container does **not** capture the master key (which lives in the api container's env), so cross-install restores from a raw dump need the operator to manually copy `SECRET_KEY` (and `CREDENTIAL_ENCRYPTION_KEY`, if it is set) to the destination. Use the in-app backup unless you specifically need a SQL dump for a migration script.

```bash
# Out-of-band dump — diagnostic / migration-script use only
docker compose exec -T postgres pg_dump -U spatiumddi spatiumddi | gzip > postgres-only-$(date +%Y%m%d).sql.gz
```

The dump can only be loaded into an **empty** database. Loaded into the running one it brings no changed or deleted row back, and sign-ins fail afterwards. So these commands replace the database; every change made since the dump is lost:

```bash
docker compose stop
# Only if you upgraded since the dump: set SPATIUMDDI_VERSION in .env back to
# the release the dump was made on.
docker compose up -d --wait postgres
docker compose exec -T postgres psql -U spatiumddi -d postgres -v ON_ERROR_STOP=1 \
  -c 'DROP DATABASE spatiumddi WITH (FORCE)' \
  -c 'CREATE DATABASE spatiumddi TEMPLATE template0'
gunzip -c postgres-only-YYYYMMDD.sql.gz \
  | docker compose exec -T postgres psql -q -U spatiumddi -v ON_ERROR_STOP=1 spatiumddi
docker compose up -d       # add your --profile flags if you use them

# When you can sign in to the console again, wait a minute, then restart the
# DNS servers you run here (dns-bind9, dns-powerdns, dns-technitium). Until
# then they answer the records from after the dump.
docker compose restart dns-bind9
```

DNS servers on other hosts need the same restart there.

### Redis backup

The Compose Redis runs **without AOF persistence** (`redis-server --maxmemory 256mb --maxmemory-policy allkeys-lru`): at most Redis's default periodic RDB snapshots land in the `redis_data` volume, so a Redis restart can lose queued Celery tasks and cached state. That is by design: there's no operator-facing data in Redis — Celery task scratch, session cache, ETag-poll bookkeeping, throttle counters — so a Redis backup is not needed. Cached state is rebuilt and periodic tasks fire again on the next beat tick; a one-off task that was queued but not yet run when Redis restarted (a manual backup run, an ACME order, a scan) is lost and has to be started again. An nmap scan that was lost this way is marked failed after two days (#7253). (The Helm chart does run Redis with `--appendonly yes`.)

The Celery worker stays up through a Redis restart or a Sentinel switch, and the tasks it is running go on, without a second copy starting. A task it had taken from the queue but not yet started can wait up to one hour (Celery's redelivery timeout for Redis) before it runs, if Redis was unreachable at that moment (a restart, a lost Sentinel master). So can a task whose worker is killed after it lost Redis.

---

## 10. Distributed Agent Deployments

For real production use you generally don't want the Kea DHCP agent and the BIND9 DNS agent running on the same host as the control plane. SpatiumDDI ships standalone compose files for that shape:

| File | Purpose |
|---|---|
| `docker-compose.agent-dhcp.yml`           | Kea DHCP agent(s) only — no control plane |
| `docker-compose.agent-dns-bind9.yml`      | BIND9 DNS agent only — no control plane (renamed from `docker-compose.agent-dns.yml` in `2026.05.11-1`) |
| `docker-compose.agent-dns-powerdns.yml`   | PowerDNS DNS agent only — no control plane (issue #127) |
| `docker-compose.agent-dns-technitium.yml` | Technitium DNS agent only — no control plane (issue #746) |
| `docker-compose.agent-looking-glass.yml`  | Receive-only BGP Looking Glass collector only — no control plane (issue #566) |

The agent containers long-poll the remote control plane's API and cache the last-known-good config locally (non-negotiable #5), so the DHCP / DNS services keep serving even if the control plane is briefly unreachable.

The BGP Looking Glass collector can also run **co-located** with the control plane straight from the main `docker-compose.yml`, gated behind the `looking-glass` profile:

```bash
# On the control-plane host — requires LG_AGENT_KEY in .env (see .env.example):
docker compose --profile looking-glass up -d
```

The `looking-glass` service uses `network_mode: host` so BGP (TCP/179) originates from the host's real routable NIC — a router has no route to a bridged/NATed container IP. Use the standalone `docker-compose.agent-looking-glass.yml` (in the table above) instead when the collector needs to run on a separate VM.

### Prerequisites

1. Control plane already running somewhere reachable (e.g. `https://spatium.example.com`).

> **Use the frontend URL, never `:8000`.** On Docker Compose the API publishes on `127.0.0.1:8000` only (`API_BIND`), so from another host that port is refused. The frontend (nginx, `HTTP_PORT`, default `8077`) proxies `/api` to the API and is the path agents use. Set `CONTROL_PLANE_URL` / `SPATIUM_API_URL` to the frontend URL (for example `http://control-plane-host:8077`), or to the HTTPS URL of your own reverse proxy in front of it (`https://spatium.example.com`, see [REVERSE_PROXY.md](REVERSE_PROXY.md)). Do not put a path on the URL. Prefer HTTPS: the agent presents its bootstrap key and receives its configuration over this connection.
2. The pre-shared agent bootstrap key from the control plane. These are the `DNS_AGENT_KEY` / `DHCP_AGENT_KEY` env values the control plane was started with; reveal them from the UI at **Settings → Security → Agent bootstrap keys** (`POST /api/v1/admin/agent-keys/reveal`, superadmin + password-confirm). The agent must present this same key — the control plane rejects bootstrap attempts with an unknown key. The agent exchanges the pre-shared key for a rotating JWT on first contact and caches it locally, so it only needs the bootstrap key once.
3. The agent verifies the control plane's TLS certificate. With a certificate from a public CA there is nothing to do. With a private CA or a self-signed certificate, put that CA next to the compose file as `spatium-ca.crt`, uncomment the `./spatium-ca.crt:/etc/ssl/spatium-ca.crt:ro` volume line, and set `TLS_CA_PATH=/etc/ssl/spatium-ca.crt` in `.env`. `SPATIUM_INSECURE_SKIP_TLS_VERIFY=1` turns verification off instead: lab use only, since anyone on the network path can then read the agent key and serve the agent its configuration. The agent logs a warning on every start while it is off, and `TLS_CA_PATH` wins if both are set. (Until #1220 these files defaulted the skip to `1`; see the upgrade note in the CHANGELOG.)

#### Trusting an appliance control plane's certificate (#4660)

A standalone agent on another host that joins an **appliance** control plane sees the appliance's Web UI certificate, which out of the box is self-signed. Verification fails with `CERTIFICATE_VERIFY_FAILED: self-signed certificate` until the agent is given that certificate, and the agent also checks the hostname, so the name or address in `SPATIUM_API_URL` has to be in the certificate's SANs.

1. **Fetch the certificate.** On the **Certificates** page (**Appliance → Fleet → Web UI Certificate** links to it), press **Download cert** on the active certificate, or `curl -H "Authorization: Bearer <token>" -o spatium-ca.crt https://<appliance>/api/v1/appliance/tls/active/pem`. This is the public certificate only, never the key. Compare its fingerprint with the one shown on the card before you trust it. Mount it as `spatium-ca.crt` and set `TLS_CA_PATH` as in step 3 above.
2. **Check its SANs.** The self-signed certificate covers the appliance hostname, `localhost`, `127.0.0.1`, the appliance's own address and, on a multi-node control plane, the MetalLB VIP. Point `SPATIUM_API_URL` at one of those. If agents must use another name or address (a DNS name, a load balancer, a NAT address), do not expect the self-signed certificate to grow: install a certificate that lists it, on the **Certificates** page by **Upload**, by **Generate CSR** and pasting the signed result back, or by issuing one with the embedded ACME client ([ACME](../features/ACME.md)). Activate it, then download it again (a CA-signed certificate from a public CA needs no download at all; a private CA's certificate or the CA itself goes in `TLS_CA_PATH`).
3. **Skipping verification is lab-only.** `SPATIUM_INSECURE_SKIP_TLS_VERIFY=1` lets anyone on the network path read the agent key and serve the agent its configuration. Use it to prove connectivity, then remove it.

### DHCP-only VM

```bash
# On the DHCP VM (separate host from the control plane):
export SPATIUM_API_URL=https://spatium.example.com
export SPATIUM_AGENT_KEY=<DHCP_AGENT_KEY from the control plane>   # see Prerequisites
export DHCP_HOSTNAME=dhcp-kea-east    # unique across the deployment

# Single Kea node:
docker compose -f docker-compose.agent-dhcp.yml up -d

# Local HA pair (rare in prod — usually each peer goes on its own VM):
docker compose -f docker-compose.agent-dhcp.yml --profile dhcp-ha up -d
```

For a **true HA pair across two VMs**, run the same compose file on each VM with a different `DHCP_HOSTNAME` (say `dhcp-kea-east` and `dhcp-kea-west`) and the same `AGENT_GROUP`. On the control plane, edit the DHCP Server Group's HA mode (hot-standby or load-balancing) and set each server's `ha_peer_url` (only appliance-hosted members are ever filled automatically) to **its own** HA listener URL (`http://<that VM's address>:8000/`). Each server's URL goes into every peer's `peers` list, which is how the partner reaches it. The agent resolves peer hostnames at render time and the `PeerResolveWatcher` thread keeps them fresh if IPs change.

#### Optional: passive DHCP fingerprinting

To enable Phase 2 device profiling (DHCP fingerprint capture +
fingerbank lookup), add the `NET_RAW` capability to the
`dhcp-kea` service in your override file and flip the env toggle:

```yaml
services:
  dhcp-kea:
    cap_add:
      - NET_RAW
    environment:
      DHCP_FINGERPRINT_ENABLED: "1"
      # Optional — interface name for the sniffer. Default "any"
      # works for host-networked containers; bridge-networked
      # containers should set this explicitly.
      DHCP_FINGERPRINT_IFACE: "any"
```

The capability is **not** added to the shipped `docker-compose.yml`
because the feature is default-off and we don't want to grant
sniffing privileges on installs that aren't using it. Set the
fingerbank API key in **Settings → IPAM → Device Profiling** on the
control plane to enable enrichment; without a key the agent still
ships raw signatures, fingerbank lookups just don't run. See
[`docs/features/DHCP.md`](../features/DHCP.md) §17 for the full design and privacy notes.

#### Optional: arpwatch-style new-device detection

To enable Phase 3 new-device detection (issue #459), the agent runs
an additional opt-in L2 sniffer that observes source MACs on the wire
via **ARP + IPv6 Neighbor Discovery** — so it catches statically
addressed and link-local-only hosts that never touch the DHCP server,
not just DHCP clients. First-sightings ship to the control plane,
which classifies them and surfaces unknowns in the new-device-watch
review queue.

It shares the same `NET_RAW` capability as passive fingerprinting (no
new capability is required) and is gated on its own env toggle:

```yaml
services:
  dhcp-kea:
    cap_add:
      - NET_RAW
    environment:
      DHCP_MAC_SIGHTING_ENABLED: "1"
      # Optional — interface name for the sniffer. Default "any"
      # works for host-networked containers; bridge-networked
      # containers should set this explicitly.
      DHCP_MAC_SIGHTING_IFACE: "any"
```

Like fingerprinting, this is **default-off** — flip the toggle (and
grant `NET_RAW` if you haven't already) to arm it. The control-plane
endpoint is a no-op until the new-device-watch feature module is
enabled server-side, so a locally-armed agent that hasn't been wired
up on the control plane just ships into a black hole at no cost.

### DNS-only VM

Pick the compose file that matches the driver on the control plane's
DNSServerGroup:

```bash
export CONTROL_PLANE_URL=https://spatium.example.com
export DNS_AGENT_KEY=<DNS_AGENT_KEY from the control plane>   # see Prerequisites

# BIND9 (default, ubiquitous, RNDC + RFC 2136 DDNS):
export DNS_HOSTNAME=dns-bind9-east
docker compose -f docker-compose.agent-dns-bind9.yml up -d

# PowerDNS (issue #127, native REST API + LMDB embedded backend,
# unlocks ALIAS / LUA in PowerDNS-only groups):
export DNS_HOSTNAME=dns-powerdns-east
docker compose -f docker-compose.agent-dns-powerdns.yml up -d

# Technitium (issue #746, REST API + its own embedded store — no config
# file and no external database; native DoT / DoH / DoQ listeners and
# encrypted upstream forwarding over all three):
export DNS_HOSTNAME=dns-technitium-east
docker compose -f docker-compose.agent-dns-technitium.yml up -d
```

All three compose files share the same `DNS_AGENT_KEY` bootstrap shape
and register against `CONTROL_PLANE_URL` the same way; the only
difference is the image (`dns-bind9` / `dns-powerdns` /
`dns-technitium`) and the driver baked into the image's `AGENT_DRIVER`
env. The control plane gates driver-specific features on **every server
in the group running that driver** — ALIAS / LUA need an all-PowerDNS
group, views and RPZ an all-BIND9 one, DoQ and encrypted-DoH/DoQ
forwarding an all-Technitium one. To run more than one side-by-side,
create a separate `DNSServerGroup` per driver.

For authoritative + secondary pairs, run the same compose file on each
additional DNS VM with a unique `DNS_HOSTNAME` and the same
`AGENT_GROUP`. Zone assignments and view membership are configured on
the control plane.

### Host vs bridge networking

Default ports in both files map to non-53 / non-67 host ports (1053/udp+tcp for DNS, 6767/udp for DHCP) so the containers don't collide with systemd-resolved or a running dhcp client on the host. The DNS default was 5353 prior to release `2026.05.11-1`; it changed to 1053 because 5353 is the well-known mDNS port that avahi (default-on in Ubuntu desktop, Fedora, most lab distros) already binds. Existing deployments that want to keep the old port can set `DNS_HOST_PORT=5353` in `.env`.

For **real DNS / DHCP serving** you want `network_mode: host` so the daemon binds 53 / 67 directly and, for DHCP, receives L2 broadcasts on the host NIC. Add to the service definition:

```yaml
services:
  dhcp-kea:
    network_mode: host
    # ...remove the `networks:` + `ports:` keys when host-networked.
```

### Observability

Once registered, the agent shows up on the control plane's Dashboard and in DHCP → Servers or DNS → Servers. Heartbeat / online status updates every 30s.
