# Kubernetes Manifests

## Directory Structure

```
k8s/
├── base/              # Core application manifests (namespace, API, worker, frontend, migrations, PodDisruptionBudgets)
├── dns/               # Managed DNS server StatefulSets (bind9)
├── dhcp/              # Managed DHCP server StatefulSets (kea)
├── ha/                # High-availability add-ons (CloudNativePG, Redis Sentinel; the Patroni Compose overlay does not work, #1236)
├── service-control/   # Opt-in RBAC + api patch for GUI service restart (#890)
└── pod-logs/           # Opt-in pod list + log read RBAC for Platform Insights > Containers (#3761)
```

## Managed DHCP servers (Kea)

One StatefulSet per DHCP server row, matching the DNS-agent topology.

```bash
# Create the agent PSK secret (must match DHCP_AGENT_KEY on the control plane,
# i.e. the `dhcp-agent-key` key of spatiumddi-secrets read by base/api.yaml + worker.yaml, #4648)
kubectl create secret generic spatium-dhcp-agent-key \
  --from-literal=SPATIUM_AGENT_KEY=$(openssl rand -hex 32) \
  -n spatiumddi

# Duplicate kea-statefulset.yaml / service-dhcp.yaml per server (dhcp1, dhcp2, ...)
kubectl apply -f k8s/dhcp/kea-statefulset.yaml
kubectl apply -f k8s/dhcp/service-dhcp.yaml
```

A DHCPv4 client's broadcast never reaches a pod behind a Service. Either the
gateway of each client VLAN relays to the server (`ip helper-address`), or the
pod runs with `hostNetwork: true` on a node attached to the client VLAN. The
stock manifests are the relay shape, a LoadBalancer Service on UDP/67: on a
`NodePort` Service the declared `port: 67` is in-cluster only and the
node-facing port is a random 30000–32767 pick, which a relay cannot target.
Relay configuration, the return path and how to check it are in
[Exposing DHCP to clients](../docs/deployment/KUBERNETES.md#exposing-dhcp-to-clients).


## Quick Start (single-node / dev)

```bash
# 1. Create namespace and secrets
kubectl apply -f k8s/base/namespace.yaml
kubectl create secret generic spatiumddi-secrets \
  --from-literal=postgres-password=CHANGEME \
  --from-literal=secret-key=$(openssl rand -hex 32) \
  --from-literal=redis-password=$(openssl rand -hex 32) \
  --from-literal=metrics-token=$(openssl rand -hex 32) \
  -n spatiumddi
# metrics-token is the bearer token /metrics accepts (#1159). It's optional:
# without it, only API tokens can scrape.
# secret-key must be a real key: the api refuses to boot on a placeholder or
# anything under 32 characters (#1222). k8s/base/secrets.yaml.example shows
# the shape but is not applied by `kubectl apply -f k8s/base/`. Replacing the
# key of an install that has data: see "Rotating SECRET_KEY" below.

# 2. Deploy a standalone PostgreSQL (not HA — for dev/test only)
kubectl run postgres --image=postgres:16-alpine -n spatiumddi \
  --env=POSTGRES_USER=spatiumddi \
  --env=POSTGRES_PASSWORD=CHANGEME \
  --env=POSTGRES_DB=spatiumddi \
  -- postgres -c max_connections=369   # see "Postgres connection budget" below
# Give it a Service under the name DATABASE_URL expects. In the HA
# path CNPG creates `postgres-rw` itself; here the expose creates it
# (#1547 — a bare `kubectl run` pod has no Service at all).
kubectl expose pod postgres --name=postgres-rw --port=5432 -n spatiumddi

# 2b. Deploy a standalone Redis (not HA — for dev/test only)
kubectl run redis --image=redis:8-alpine -n spatiumddi
kubectl expose pod redis --port=6379 -n spatiumddi

# 3. Run migrations
kubectl apply -f k8s/base/migrate-job.yaml
kubectl wait --for=condition=complete job/spatiumddi-migrate -n spatiumddi --timeout=120s

# 4. Deploy application
kubectl apply -f k8s/base/configmap.yaml
kubectl apply -f k8s/base/api.yaml
kubectl apply -f k8s/base/worker.yaml
# The stock api / worker / beat env targets the HA Sentinel topology
# (k8s/ha/redis-sentinel.yaml, #1547): sentinel:// URLs with the
# Secret's redis-password interpolated in. For this standalone
# (no-auth) Redis, override the env on the Deployments instead:
kubectl -n spatiumddi set env deployment/api deployment/worker deployment/beat \
  REDIS_URL="redis://redis:6379/0" \
  CELERY_BROKER_URL="redis://redis:6379/1" \
  CELERY_RESULT_BACKEND="redis://redis:6379/2" \
  REDIS_SENTINEL_PASSWORD="" REDIS_PASSWORD=""
kubectl apply -f k8s/base/frontend.yaml
```

## Rotating SECRET_KEY

Needed when the install has been running on the old `k8s/base/secrets.yaml`
placeholder (`CHANGEME-generate-with-openssl-rand-hex-32`): from #1222 the api
refuses to boot on it, so an upgrade crash-loops with an error pointing here.
Also how to rotate a key you suspect has leaked.

`SECRET_KEY` signs session tokens (everyone just signs in again) and is the
source of the key every stored credential is encrypted with, so those have to
be re-encrypted for the new key before the api reads them:

```bash
NS=spatiumddi
kubectl -n $NS scale deploy/api deploy/worker deploy/beat --replicas=0

# Keep the key being replaced in its own secret, then write a new one. The
# `&&` matters: if the old-key secret already exists, a rotation is in
# progress and generating ANOTHER new key would strand whatever the Job has
# already moved. Re-apply the Job instead.
kubectl -n $NS get secret spatiumddi-secrets -o jsonpath='{.data.secret-key}' \
  | base64 -d \
  | kubectl -n $NS create secret generic spatiumddi-old-secret-key \
      --from-file=secret-key=/dev/stdin \
  && kubectl -n $NS patch secret spatiumddi-secrets --type merge \
      -p "{\"stringData\":{\"secret-key\":\"$(openssl rand -hex 32)\"}}"

# Re-encrypt every stored credential from the old key to the new one.
kubectl apply -f k8s/ops/rotate-secret-key-job.yaml
kubectl -n $NS wait --for=condition=complete job/spatiumddi-rotate-secret-key --timeout=300s
kubectl -n $NS logs job/spatiumddi-rotate-secret-key
```

Only when the log ends with `Done.`, clean up and scale back up. Until then
`spatiumddi-old-secret-key` is the only copy of the old key, and every stored
credential is unreadable without it:

```bash
NS=spatiumddi
kubectl -n $NS delete job/spatiumddi-rotate-secret-key secret/spatiumddi-old-secret-key
kubectl -n $NS scale deploy/api deploy/worker --replicas=2
kubectl -n $NS scale deploy/beat --replicas=1
```

The log reports how many values were re-encrypted; the rotation also writes an
audit row. If the Job fails, its log says why: fix it, delete the Job (keep
`spatiumddi-old-secret-key`) and apply it again. That is safe, because values
already under the new key are skipped. After moving off a
placeholder, review API tokens, users and the audit log, as anyone who knew the
placeholder could have signed requests as any user. The Helm chart generates
its own key and needs none of this.

## High Availability (production)

### PostgreSQL HA — CloudNativePG (recommended for K8s)

```bash
# Install CloudNativePG operator
kubectl apply --server-side -f \
  https://raw.githubusercontent.com/cloudnative-pg/cloudnative-pg/release-1.24/releases/cnpg-1.24.0.yaml

# Deploy HA cluster (3 nodes: 1 primary + 2 replicas, auto-failover)
kubectl apply -f k8s/ha/postgres-cluster.yaml
```

The operator creates three Services automatically, named after the
Cluster (`postgres`):
- `postgres-rw` → always points to the current primary (read/write)
- `postgres-ro` → load-balances across read replicas
- `postgres-r` → any instance (primary or replica)

`DATABASE_URL` in `k8s/base/` uses `postgres-rw`.

The Cluster's `managed.roles` gives the `spatiumddi` role `CREATEDB` and
`CREATEROLE`, which restore drills need. Re-apply the file to an existing
cluster to add them.

The Cluster sets `primaryUpdateMethod: switchover` (#2831): a rolling update
promotes an already-updated replica before it touches the primary, so new
connections wait seconds. CNPG's default, `restart`, restarts the primary
under its pooled sessions and refuses new connections for over three minutes
(the 180 s `smartShutdownTimeout`, then the restart). Change `imageName` and
`postgresql.parameters` in separate applies: the operator's webhook refuses an
update that changes both.

### Postgres connection budget (#2955)

The manifests carry static numbers, so `max_connections` is sized for the
defaults in `k8s/base/` and has to be re-derived if you change them. The rule
is the one the appliance's supervisor applies
(`k8s_api.postgres_connection_budget`) and the umbrella chart derives with a
template helper (`spatiumddi.postgresMaxConnections`):

```
api pods x (DATABASE_POOL_SIZE + DATABASE_MAX_OVERFLOW + 2 hooks + 1 readiness probe)
+ worker replicas x (concurrency x 3 + 1)
+ celery-beat 3
+ CNPG replicas (WAL senders: instances - 1)
+ 10 reserve (superuser_reserved_connections 3, a migrate Job, psql)
```

The api count is the HPA's `maxReplicas` (10). Defaults: 10 x (30 + 3) = 330,
worker 2 x (4 x 3 + 1) = 26, beat 3, 2 WAL senders, 10 reserve = **371**,
which is what `k8s/ha/postgres-cluster.yaml` sets (it was 200, under the 330
the api alone can open at the HPA maximum). Changing `max_connections` on
CloudNativePG rolls the instances; on a standalone Postgres it restarts it. A
single Postgres with no WAL senders (the `kubectl run` above) needs 369.

Memory: a busy backend costs ~14 MiB of private memory (measured, #2156), so a
Postgres that can hold 371 connections needs shared_buffers + 256 MiB + 371 x
(14 + shared_buffers / 512) MiB, about 6 GiB at 256MB of shared_buffers, when
all of them are in use. `k8s/ha/postgres-cluster.yaml` sets no `resources`, so
the instances are bounded only by their node; if you add a memory limit, size
it from that formula (the umbrella chart raises its own limit this way while it
derives `max_connections`). The CI chart gate (`chart-postgres-connections.py`)
holds the Helm chart to both.

### PostgreSQL HA — Patroni (Docker Compose): not supported in 1.0

`ha/postgres-docker-compose.yaml` does **not** work. Patroni never starts,
the overlay renames the compose project onto empty volumes, its network does
not exist, and `docker-compose.yml` hardcodes `DATABASE_URL`, so pointing
`.env` at HAProxy changes nothing. Don't run it against an existing install.
The file's header lists the details, and
[#137](https://github.com/spatiumnorth/spatiumddi/issues/137) tracks making
Compose HA real. Use CloudNativePG (above) or the OS appliance for HA.

### Redis HA — Sentinel (K8s)

```bash
kubectl apply -f k8s/ha/redis-sentinel.yaml
```

Three Redis nodes with Sentinel provides automatic failover with quorum of 2.

**Which pod is the master (#6981).** Each pod asks the Sentinels before its
Redis starts, and follows the master that they name. When none answers for a
minute, `redis-0` is the master. That is so at the first start, and after a power
cut. The first start takes about two and a half minutes: `redis-0` waits for that
minute, and each of the others until the one before it has been up for 30
seconds. A pod that waits for an answer is in `Init:0/1`. Which master it took,
and what it waits for when it takes longer, is in its log:

```bash
kubectl -n spatiumddi logs redis-0 -c render-config
```

The manifest has the start script of the Helm chart, word for word. What it does
when a master is lost, and how long a pod waits, is in
[KUBERNETES.md](../docs/deployment/KUBERNETES.md#redis--sentinel). When a pod
stays in `Init` for more than three minutes, see
[Troubleshooting](../docs/TROUBLESHOOTING.md#redis-has-no-master-or-a-copy-stays-in-init).

**An older one of these files** (before 1.1.2) started `redis-0` as the master
every time, also when another pod had been made the master since. There were two
for ten seconds and more then, and what was written to `redis-0` was lost. Apply
this one over it. If you changed yours, the size of the volumes for instance,
change this one the same way first. The pods are replaced one after the other,
which takes about a minute and a half, and keep their data. The ConfigMap of the
older file is left over, and can go when that is done:

```bash
kubectl apply -f k8s/ha/redis-sentinel.yaml
kubectl -n spatiumddi rollout status statefulset/redis
kubectl -n spatiumddi delete configmap redis-config
```

The pods read their ConfigMap when they start. So after a change of your own in
it, do a rolling restart: `kubectl -n spatiumddi rollout restart statefulset/redis`.

The control plane finds the current master through Sentinel (#1547):
the api / worker / beat env in `k8s/base/` builds `sentinel://` URLs
that list every Sentinel by its per-pod headless DNS name, so another
one is asked when one does not answer. `REDIS_URL` has them in one URL,
with commas. Celery wants a whole URL for each, joined with `;` (#7103).
The password in the URLs is interpolated from the
`redis-password` key of the `spatiumddi-secrets` Secret — the same
key the manifest's init container renders into `redis.conf` as the
`requirepass`, so there is exactly one place to rotate. A plain
`redis://` URL against the headless Service would land on a replica
~2 times in 3 and fail with `READONLY` / `NOAUTH`.

**Surviving a hard node loss (#590).** Three properties of the manifest are
load-bearing, and all three were learned the hard way:

* **Required pod anti-affinity.** The replicas must land on distinct nodes.
  A node hosting two of three replicas takes the data majority *and* the
  Sentinel quorum with it when it dies — and because each replica holds a
  `ReadWriteOnce` PVC, a mis-placed replica is pinned to that node forever.
  A replica with nowhere to schedule stays `Pending`, which is loud; the
  alternative is a cluster that silently isn't HA.
* **`aof-load-corrupt-tail-max-size`.** Redis defaults this to `0` — *any*
  AOF corruption is fatal. A replica killed mid-write by a power cut then
  crashloops forever on `Bad file format reading the append only file`.
  Since Redis here is the cache + Celery broker and Postgres is the store
  of record, discarding a torn tail always beats never booting again. The
  value is a plain byte count; Redis rejects a `16mb`-style suffix.
* **`announce-ip` pinned to each pod's StatefulSet FQDN.** Unset, every pod
  announces its *pod IP*, so a rescheduled pod returns with a new IP + run
  id and its peers add a second entry while the old one lingers `s_down`
  forever (Sentinel never forgets a Sentinel). Failover needs a majority of
  **all known** sentinels, and ghosts sit in the denominator without ever
  voting — so with three live pods, the third accumulated ghost makes
  failover impossible (6 known, 4 needed, 3 usable) and the master is
  stranded for good. One ghost per node loss. Verify with:

  ```bash
  kubectl -n spatiumddi exec redis-0 -c redis -- \
    sh -c 'redis-cli -a "$REDIS_PASSWORD" -p 26379 sentinel ckquorum mymaster'
  ```

  Note this is **not** the same as `aof-load-truncated` (default `yes`),
  which only covers a tail that *ends* mid-record. A power cut usually
  leaves a tail that is present but zero-filled — ext4 records the new file
  size before the data reaches disk — and that reads as corrupt, not short.
  Don't drop this setting on the assumption `aof-load-truncated` covers it.

If you upgrade an existing install whose replicas were co-located, the
stranded replica will sit `Pending`. Delete its PVC so it re-provisions on
a free node (the data is expendable — it resyncs from the master):

```bash
kubectl -n spatiumddi get pods -l app=redis -o wide   # any Pending, and where?
kubectl -n spatiumddi delete pvc data-redis-<ordinal>
kubectl -n spatiumddi delete pod redis-<ordinal>
```

**With Helm, use the project's own chart instead** (`charts/spatiumddi` with `redis.kind: sentinel`). It has the same three pods, and an upgrade of the chart brings its changes.

### Redis HA — Docker Compose

There is none ready to use. `k8s/ha/redis-sentinel.yaml` is a pattern for one with Sentinel, see [DOCKER.md](../docs/deployment/DOCKER.md#7-redis-high-availability-docker-compose) for what to take over.

### Celery Workers — HA

Celery workers are stateless and support any replica count. In K8s, the `worker` Deployment runs 2+ replicas by default. The Beat scheduler runs as a `Recreate` Deployment (replicas: 1) to prevent double-scheduling.

### Control-plane pod spreading

`api`, `worker`, and `frontend` in `k8s/base/` carry **soft** (preferred)
pod anti-affinity so their replicas spread across nodes: without it a
multi-node cluster can stack every `api` pod on one node, and losing that
node leaves no ready `api` anywhere. Soft rather than required, because a
single-node cluster (or `replicas > nodes`) must still schedule.

Note that a pod on a *dead* node waits out the default 300 s
`node.kubernetes.io/not-ready` toleration before it is evicted and
rescheduled. If your cluster has a fixed node count and you want faster
failover, add `tolerations` with `tolerationSeconds: 20` for the
`not-ready` and `unreachable` taints. This is deliberately *not* the
default: pinning both taint keys suppresses the `DefaultTolerationSeconds`
admission plugin, so a transient 20 s `NotReady` blip that the pods would
have served straight through starts evicting them instead.

### Worker capability — `NET_RAW`

The worker pod ships with `securityContext.capabilities.add: ["NET_RAW"]` so `nmap` can run SYN scans + `-O` OS detection from the device-profiling auto-nmap path. The image already grants the cap to the `nmap` binary via `setcap` — this line keeps it in the pod's bounding set so restricted Pod Security Admission (`restricted` profile), OpenShift SCC, and GKE Autopilot don't drop it. These raw manifests are not OpenShift-ready (they pin uids and use `:80`); for OpenShift use the Helm chart, which detects the platform. See [`docs/deployment/KUBERNETES.md`](../docs/deployment/KUBERNETES.md), "OpenShift". The cap is in containerd's default cap set on permissive clusters, so it's a no-op there. If you've turned device profiling off cluster-wide and want a tighter security posture, drop the `securityContext` block from `k8s/base/worker.yaml` (or set `worker.netRawCapability: false` in the Helm chart).

### Pod posture — seccomp + Pod Security Admission (issue #983)

Every pod template in these manifests carries `securityContext.seccompProfile.type: RuntimeDefault`, and the CloudNativePG `Cluster` in `k8s/ha/postgres-cluster.yaml` sets the equivalent CR field. This is parity work, not extra hardening: Kubernetes runs a container `Unconfined` unless a profile is asked for, while Docker Compose applies the runtime's default profile to every service — so without it the *same images* run with fewer syscall restrictions here than on a Compose install. `RuntimeDefault` under containerd is the same profile family Docker applies, which is why the capabilities above (`NET_RAW` for nmap, raw sockets for Kea) still work under it.

The `spatiumddi` namespace carries `pod-security.kubernetes.io/warn: baseline` and `.../audit: baseline`. Both are report-only and neither can reject a pod. `enforce` is deliberately absent and is not usable here — the Kea StatefulSet needs `hostNetwork` to see DHCPDISCOVER broadcasts and the BIND9 StatefulSet binds `:53` on the host, both of which violate `baseline` by design. What warn/audit buy you is that a workload added *later* which quietly starts wanting `hostPath` or `privileged` shows up in `kubectl apply` output and the apiserver audit log rather than nowhere.

These manifests set no `priorityClassName`. That is the correct default for a bring-your-own cluster: a pod naming a PriorityClass the cluster does not define is refused by the apiserver. If you have a priority policy, the Helm chart exposes `global.priorityClassName` / `global.servicePriorityClassName` — see [`docs/deployment/KUBERNETES.md`](../docs/deployment/KUBERNETES.md).

## api shutdown and readiness (#2944)

The api image runs uvicorn with `--timeout-graceful-shutdown 20`, and the `api` Deployment's `terminationGracePeriodSeconds` is 30. After SIGTERM uvicorn waits at most 20 s for in-flight requests, then runs lifespan shutdown (which closes the after-commit hooks' database engine) with 10 s to spare before the SIGKILL. If you raise or lower either number keep the flag below the grace period; `backend/tests/test_api_graceful_shutdown.py` pins that for the manifests, the Helm chart and the compose files. `/health/ready` checks the database over its own one-connection engine, so a request pool saturated by load does not fail the probe. That connection is held open at idle, so each api pod counts 30 (its request pool, `DATABASE_POOL_SIZE` + `DATABASE_MAX_OVERFLOW`) + 2 (after-commit hooks, #2782) + 1 (the probe) against Postgres' `max_connections`: at the HPA's 10 replicas that is 330, more than `k8s/ha/postgres-cluster.yaml`'s 200. Lower the pool, cap the HPA, or raise `max_connections` to match.

## TLS / Ingress

The Ingress in `k8s/base/frontend.yaml` uses `ingressClassName: nginx`. For TLS:

1. Install [cert-manager](https://cert-manager.io/)
2. Create a `ClusterIssuer` for Let's Encrypt
3. Uncomment the `tls` and `cert-manager.io/cluster-issuer` annotations in `frontend.yaml`

## DNS server deployment

SpatiumDDI ships a managed BIND9 DNS container that auto-registers with
the control plane. One `StatefulSet` per `DNSServer` row — see
[`docs/deployment/DNS_AGENT.md`](../docs/deployment/DNS_AGENT.md).

### Secret

```bash
# Shared bootstrap PSK (must match DNS_AGENT_KEY on the control plane)
kubectl create secret generic spatium-dns-agent-key \
  --from-literal=DNS_AGENT_KEY=$(openssl rand -hex 32) -n spatiumddi
```

### Option A: static manifests

```bash
kubectl apply -f k8s/dns/bind9-statefulset.yaml
kubectl apply -f k8s/dns/service-dns.yaml
```

Duplicate the StatefulSet/Service pair per server (rename `ns1` → `ns2`, etc.).

### Option B: Helm chart (recommended)

The umbrella chart `charts/spatiumddi` deploys the entire stack (API,
frontend, worker, beat, migrate Job, Postgres, Redis) and can optionally
stand up DNS and DHCP agent StatefulSets alongside it. Published to
`oci://ghcr.io/spatiumnorth/charts/spatiumddi` — see
[charts/spatiumddi/README.md](../charts/spatiumddi/README.md) for the
full option surface.

```bash
# BIND9 (default flavor)
helm install ddi oci://ghcr.io/spatiumnorth/charts/spatiumddi \
  --version <CHART_VERSION> \
  --namespace spatiumddi --create-namespace \
  --set dnsAgents.enabled=true \
  --set dnsAgents.agentKey.existingSecret=spatium-dns-agent-key \
  --set-json 'dnsAgents.servers=[{"name":"ns1","role":"primary","group":"internal-resolvers"}]'

# PowerDNS (issue #127 — adds ALIAS, LUA, online DNSSEC, catalog zones)
helm install ddi oci://ghcr.io/spatiumnorth/charts/spatiumddi \
  --version <CHART_VERSION> \
  --namespace spatiumddi --create-namespace \
  --set dnsAgents.enabled=true \
  --set dnsAgents.agentKey.existingSecret=spatium-dns-agent-key \
  --set-json 'dnsAgents.servers=[{"name":"ns1","flavor":"powerdns","role":"primary","group":"powerdns-edge"}]'

# Technitium (issue #746 — adds native DoT/DoH/DoQ with no sidecar,
# encrypted upstream forwarding, online DNSSEC, catalog zones both ways)
helm install ddi oci://ghcr.io/spatiumnorth/charts/spatiumddi \
  --version <CHART_VERSION> \
  --namespace spatiumddi --create-namespace \
  --set dnsAgents.enabled=true \
  --set dnsAgents.agentKey.existingSecret=spatium-dns-agent-key \
  --set-json 'dnsAgents.servers=[{"name":"ns1","flavor":"technitium","role":"primary","group":"technitium-edge"}]'
```

Declare each DNS server under `.dnsAgents.servers[]` in `values.yaml`.
The chart renders a StatefulSet + Service per entry, named
`dns-<flavor>-<name>`; `dnsAgents.prefixWithFullname=true` prefixes them with
the release fullname (new installs only: it recreates a live StatefulSet with
new PVCs, #3209). The Service is `ClusterIP` unless you set `service.type`
(#3229). `servers[].affinity` / `storageClass` (or `dnsAgents.storageClass`)
set placement and the claims' StorageClass (#3206).
The stock manifests in `k8s/dns/` and `k8s/dhcp/` still use
`type: LoadBalancer`. On k3s with its bundled servicelb, a LoadBalancer on
UDP/53 or UDP/67 binds that host port on every node and captures the node's
own resolver, so image pulls fail. Use MetalLB (with `--disable servicelb`)
or another load balancer for those Services, not servicelb.
Ports, fixed addresses, client source addresses and the DHCP relay shape are
covered in [Exposing DNS to clients](../docs/deployment/KUBERNETES.md#exposing-dns-to-clients)
and [Exposing DHCP to clients](../docs/deployment/KUBERNETES.md#exposing-dhcp-to-clients).
Set `flavor: powerdns` or `flavor: technitium` on a server to pull the
`ghcr.io/spatiumnorth/dns-powerdns` / `ghcr.io/spatiumnorth/dns-technitium`
image instead of BIND9 — same `DNS_AGENT_KEY` bootstrap, image-baked
driver, mount path auto-switches to `/var/lib/powerdns` or `/etc/dns`
respectively. Mixed-driver groups are rejected by the control plane for
driver-specific features (PowerDNS: ALIAS, LUA · BIND9: views, RPZ ·
Technitium: DoQ and encrypted DoH/DoQ forwarding); spin up a separate
group per driver.

### Encrypted transports — DoT / DoH (issue #50)

Both listeners are **off by default** and configured per server group in
the UI (DNS → Server Groups → Options → Encrypted transports), not in
Kubernetes: the agent renders `named.conf` from the config bundle it
long-polls, so nothing here turns them on.

What the manifests *do* control is whether the listener is reachable —
the containerPort + Service port have to be declared to route through the
Service and to be visible to any NetworkPolicy. Set them to **match** the
ports configured in the UI:

```bash
--set-json 'dnsAgents.servers=[{"name":"ns1","role":"primary","group":"internal-resolvers","dotPort":853,"dohPort":8443}]'
```

On the static-manifest path, uncomment the `dns-dot` / `dns-doh` blocks in
both `k8s/dns/bind9-statefulset.yaml` and `k8s/dns/service-dns.yaml`.

Prefer 8443 over the RFC 8484 default of 443 for DoH unless you know 443
is free — an Ingress controller usually already holds it. BIND9 and
Technitium both serve DoT and DoH natively, and `dotPort` / `dohPort`
work the same on either flavor; on the PowerDNS flavor they run on the
dnsdist front, which has no Kubernetes deployment yet (docker-compose
only).

**DoQ** (`doqPort`, issue #799) is Technitium-only: BIND has no QUIC
transport, and the API refuses `doq_enabled` on any group with a
non-Technitium member. It renders `protocol: UDP`, which is why it may
carry the **same number** as `dotPort` — 853 is the RFC default for both
DoT (TCP) and DoQ (UDP), and Kubernetes permits the repeat because the
port *names* differ:

```bash
--set-json 'dnsAgents.servers=[{"name":"ns1","flavor":"technitium","group":"tech","dotPort":853,"doqPort":853,"dohPort":8443}]'
```

### How servers register

On first boot each agent:

1. Reads `CONTROL_PLANE_URL` and `DNS_AGENT_KEY` (from the secret).
2. `POST /api/v1/dns/agents/register` with a generated `agent_id` + SHA-256
   fingerprint.
3. Receives a per-server JWT (24h, rotated on heartbeat).
4. Long-polls `GET /api/v1/dns/agents/config` and applies the bundle.

If `dns_require_agent_approval=true` the server appears in the DNS Server
Group UI with `pending_approval=true` until an admin approves it.

## Service control from the GUI (opt-in, issue #890)

**Settings → Services** lets a superadmin rollout-restart SpatiumDDI's
own workloads. It is off by default and needs two things, which fail
differently — the UI names whichever one you skipped rather than
rendering a button that 403s:

```bash
kubectl apply -f k8s/service-control/rbac.yaml
kubectl -n spatiumddi patch deployment api \
  --type=strategic --patch-file k8s/service-control/api-patch.yaml
kubectl -n spatiumddi rollout status deployment/api
```

Helm equivalents: `api.serviceControl.enabled` (the env gate) and
`api.serviceControlRBAC.enabled` (the Role), both `false` by default and
both requiring `api.serviceAccount.enabled`. Appliance installs get the
RBAC from `spatiumddi-firstboot` and the gate from `appliance_mode`.

`restart` is the only verb on Kubernetes. `start` / `stop` would mean
scaling to zero and back, and restoring the previous replica count needs
somewhere durable to remember it. See
[`k8s/service-control/README.md`](service-control/README.md) for the
scoping rationale.

## Appliance registration (#4659)

Appliance registration is off on a fresh install, so an appliance paired with a
pairing code idles. To start a fresh install with it on, add
`INITIAL_SUPERVISOR_REGISTRATION: "true"` to the `env` of the api and worker
(the Helm chart sets it from `supervisorRegistration.initiallyEnabled`). It is
read only when the settings row is first created; it never overrides a later
choice in the UI.

## Image Tags

All manifests default to `:latest`. Pin to a specific version tag (e.g., `2026.04.13-1`) for production:

```bash
kubectl set image deployment/api api=ghcr.io/spatiumnorth/spatiumddi-api:2026.04.13-1 -n spatiumddi
kubectl set image deployment/worker worker=ghcr.io/spatiumnorth/spatiumddi-api:2026.04.13-1 -n spatiumddi
kubectl set image deployment/beat beat=ghcr.io/spatiumnorth/spatiumddi-api:2026.04.13-1 -n spatiumddi
kubectl set image deployment/frontend frontend=ghcr.io/spatiumnorth/spatiumddi-frontend:2026.04.13-1 -n spatiumddi
```

## Upgrading

> **Take a backup before upgrading.** Sign in as a superadmin → **System Admin → Backup → Manual → Build + download**, supply a passphrase you'll remember (or pick a configured destination's **Run now** button). The archive is the single rollback artifact if the upgrade goes sideways. See [`docs/features/SYSTEM_ADMIN.md`](../docs/features/SYSTEM_ADMIN.md#29-backup-and-restore) for the full operator reference.

```bash
NEW_TAG=<NEW_RELEASE>
API=ghcr.io/spatiumnorth/spatiumddi-api:$NEW_TAG

# Migrate with the new release's image, then switch the images. Safe to re-run.
# The && stop everything when the migration did not finish.
# api, worker and beat run the same image.
kubectl delete job/spatiumddi-migrate -n spatiumddi --ignore-not-found
sed "s#image: ghcr.io/spatiumnorth/spatiumddi-api:latest#image: $API#" k8s/base/migrate-job.yaml \
  | kubectl apply -n spatiumddi -f - &&
kubectl wait --for=condition=complete job/spatiumddi-migrate -n spatiumddi --timeout=10m &&
kubectl set image deployment/api api=$API -n spatiumddi &&
kubectl set image deployment/worker worker=$API -n spatiumddi &&
kubectl set image deployment/beat beat=$API -n spatiumddi &&
kubectl set image deployment/frontend frontend=ghcr.io/spatiumnorth/spatiumddi-frontend:$NEW_TAG -n spatiumddi
```

Run it from the root of a checkout of the new release.

**The block changes the images only.** What a release changed in the manifests themselves has to go into your copies of them. `git diff 1.1.0 1.1.1 -- k8s/base` (your old release, then the new one) lists it. Coming from 1.1.0 or older, two things matter:

- The console stays on "SpatiumDDI is initialising" until the frontend knows the full name of the API ([#6664](https://github.com/spatiumnorth/spatiumddi/issues/6664)):

  ```bash
  kubectl -n spatiumddi set env deployment/frontend API_UPSTREAM_HOST=api.spatiumddi.svc.cluster.local
  ```

- The health checks that no longer restart a busy API and worker (#6289, #6263) are in `api.yaml` and `worker.yaml`.

Applying a file of `k8s/base/` as it is sets its images back to `:latest` and can undo your own changes, such as the host in the Ingress.

**Helm chart users: the block above is not for you.** Upgrade with the published chart and the values of your release, as ["Upgrading" in KUBERNETES.md](../docs/deployment/KUBERNETES.md#8-upgrading) prints it. A `helm upgrade` that only sets `image.tag` drops all your other values: your DNS and DHCP servers and the Ingress are removed, and an install with an external PostgreSQL starts on a new, empty database.

The chart renders a new migrate Job per Helm revision (`<release>-migrate-r<revision>`, a regular Job, not a hook), and the api / worker / beat pods wait for it in their `wait-for-migrate` init containers.

**GitOps over these manifests.** `base/migrate-job.yaml` has a fixed name, and a Job's pod template is immutable. The `kubectl delete` above is what makes a re-apply work. A controller that only applies (Argo CD, Flux's `Kustomization`) cannot do that step, so the first image bump fails with `spec.template: field is immutable`. Patch the Job into a sync hook in your overlay instead of editing the base, e.g. for Argo CD:

```yaml
# kustomization.yaml
patches:
  - target: { kind: Job, name: spatiumddi-migrate }
    patch: |-
      - op: add
        path: /metadata/annotations
        value:
          argocd.argoproj.io/hook: Sync
          argocd.argoproj.io/hook-delete-policy: BeforeHookCreation
```

The Helm chart exposes the same thing as `migrate.annotations`.

`spatiumddi-secrets` may also carry `credential-key`, the Fernet key stored credentials are encrypted under (`CREDENTIAL_ENCRYPTION_KEY`; `secrets.yaml.example` shows the command). Optional: without it the key is derived from `SECRET_KEY`. Adding it to a running install is safe, since the derived key stays a read fallback. Add `credential-key-since` set to the running version with it, so pods that have not restarted yet never meet a value written under a key they do not have (that version reads the key and keeps writing under the old one); after the next upgrade, run `python -m app.core.rotate_credential_key` in the api pod to move existing values onto it. The Helm chart generates and keeps one for you.

The migrate job needs the api's `SECRET_KEY` (and `CREDENTIAL_ENCRYPTION_KEY`, if you set one on the api): since #1364 a migration can encrypt existing values under the install's credential key, and refuses to start without it. `base/migrate-job.yaml` reads `SECRET_KEY` from `spatiumddi-secrets`; if you keep the migrate job in your own manifests, add it there too.

The migrate Job also tries to write a pre-upgrade database snapshot (#5101) before it migrates, to `/var/lib/spatiumddi/backups/pre-upgrade/`. It does so only when that path is a persistent mount, so with the base manifests (no backup volume) it logs `skipped` and migrates as before; to get the snapshot, mount the same volume on the migrate Job as on the api and worker (see Backup below).

If you skipped the backup and need to roll back: every restore takes a `pre-restore-{ts}.zip` safety dump under the api pod's `/var/lib/spatiumddi/backups/` (passphrase is the literal string `pre-restore-safety`). For that path to survive pod recycle, mount it as a `PersistentVolumeClaim` on both the api and worker deployments — see Backup below.

## Backup

The full backup + restore surface (build-and-download, S3 / S3-compatible / SCP / Azure / SMB / FTP / GCS / local-volume destinations, scheduled cron, retention, selective restore, restore-from-destination, alembic upgrade-on-restore, cross-install secret rewrap) lives in **System Admin → Backup**. See [`docs/features/SYSTEM_ADMIN.md`](../docs/features/SYSTEM_ADMIN.md#29-backup-and-restore) for the full reference.

The shape that's specific to Kubernetes:

- **Operator-friendly default — no PVC.** Most installs pair SpatiumDDI with an off-cluster object store (S3 / Azure Blob / GCS) for backup. In that case neither the api nor the worker needs a PVC for backups; the in-app `Build + download` button streams archives straight to the operator's browser, and scheduled targets push to the configured remote destination. Pre-restore safety dumps land in the api pod's writable layer and disappear on recycle — that's an acceptable trade because the configured remote destination IS the rollback artifact.

- **PVC mode — local_volume target.** Operators who want a `local_volume` destination (writes to a path on the pod's filesystem) MUST mount a `ReadWriteMany` PVC at the same path on both the api and worker deployments — the worker runs the scheduled sweep, so it has to write the same files the api lists back. Add to your overlay:

  ```yaml
  # k8s/overlays/yourenv/spatium-backups.yaml
  apiVersion: v1
  kind: PersistentVolumeClaim
  metadata:
    name: spatium-backups
    namespace: spatiumddi
  spec:
    accessModes: [ReadWriteMany]
    resources:
      requests:
        storage: 50Gi
    storageClassName: <your-rwx-class>     # NFS / Ceph / Azure Files / EFS
  ---
  apiVersion: apps/v1
  kind: Deployment
  metadata: { name: api, namespace: spatiumddi }
  spec:
    template:
      spec:
        volumes:
          - name: backups
            persistentVolumeClaim:
              claimName: spatium-backups
        containers:
          - name: api
            volumeMounts:
              - { name: backups, mountPath: /var/lib/spatiumddi/backups }
  # ... same volume + volumeMount on the worker deployment
  ```

  RWX is required because the api pod (write side: `Build and download`, pre-restore safety dumps) and the worker pod (write side: scheduled sweep) both need write access concurrently. RWO will reject the second mount.

- **Helm chart support is roadmap.** The umbrella chart at `charts/spatiumddi/` doesn't ship a `backup.localVolume` value yet — operators wanting a local_volume target on K8s today either patch the chart-rendered manifests with a kustomize overlay, or skip local_volume entirely and use a remote destination (which is what we recommend on K8s anyway).
