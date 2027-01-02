#!/usr/bin/env bash
#
# Lint, render and schema-check the Helm charts (#966, #983).
#
# Until this existed nothing on a PR parsed the charts at all: the one
# PR-time helm job (agent-e2e) is path-filtered to charts/spatiumddi/** and
# installs only the umbrella chart, so charts/spatiumddi-appliance/ was first
# read by helm during ``release.yml``'s ``helm package`` — a template that
# failed to render broke the release, not the PR that introduced it. And no
# job ran ``helm lint`` for either chart.
#
# Three gates per render, each catching what the previous cannot:
#
#   helm lint        — template syntax, values schema, chart metadata.
#   helm template    — the render itself, with the role / feature toggles
#                      flipped ON, because a template that only renders at
#                      defaults has not been rendered (every appliance role
#                      is ``enabled: false`` by default).
#   kubeconform      — the rendered objects against the Kubernetes API
#                      schemas, -strict so an unknown field (a key indented
#                      under the wrong parent, the classic helm mistake) is
#                      an error rather than something the apiserver would
#                      silently drop. CRDs (the CNPG ``Cluster``) resolve
#                      through the datreeio CRDs-catalog.
#   no-besteffort    — every render: each serving container must carry a
#                      CPU + memory request or limit (#965). A ``with`` guard
#                      that tests the wrong values path renders no
#                      ``resources:`` block and passes the three gates above.
#   pod-posture      — every render: each pod template carries a seccomp
#                      profile, every init container declares resources
#                      (#3208), and (where the render opts in) a
#                      PriorityClass (#983). Same failure mode as the line
#                      above — a workload added without either one runs
#                      perfectly well, just unprotected and unranked.
#   toggle-coverage  — every ``.Values.x.enabled`` / ``.kind`` a template is
#                      gated on must be flipped by at least one render, so a
#                      new gate cannot silently fall out of the matrix.
#   no-external-kea-ha — every render, plus the raw ``k8s/dhcp`` manifests: no
#                      NodePort / LoadBalancer Service in front of a DHCP agent
#                      publishes TCP 8000, Kea's unauthenticated HA listener.
#   dhcp-readiness   — every render, plus a dedicated pass over the umbrella
#                      posture render and the raw manifests: no DHCP agent
#                      readiness probe gates on that same HA listener
#                      (#1589) — a standalone Kea server never binds it, so
#                      the pod would never become Ready.
#   dns-agent-service — every render: a DNS agent LoadBalancer Service keeps
#                      the client address (``externalTrafficPolicy: Local``,
#                      #1548), plus one dedicated render asserting the
#                      ``server.service`` fields (VIP, source ranges, IP
#                      family policy, annotations) reach the Service, and
#                      negative controls for encrypted-transport ports a
#                      flavor cannot serve (#1553).
#   slot-image-mirror — every render: the mirror runs the api's image and
#                      imports the whole application, so its memory and CPU
#                      limits must each be at least the api's (#1174). Below
#                      the api it is OOMKilled before it serves a byte, and
#                      helm, kubeconform and the posture gates all pass it.
#   api-startup-probe - every render, k8s/base/api.yaml and a values pass:
#                      an api or slot-image mirror with a liveness probe on
#                      /health/live carries a startup probe of at least
#                      10 min (#6289), or a start slowed by a busy node is
#                      killed every time.
#   rollout-strategy — every render: a Deployment with required pod
#                      anti-affinity must retire an old pod first, or its
#                      rollout wedges once replicas == nodes (#590); plus a
#                      dedicated pass asserting the appliance's api / worker /
#                      frontend retire first at one replica too, where the
#                      blocking term rides on the OUTGOING pods (#1541),
#                      and a scratch-chart pass over the helper itself: the
#                      render that demotes the api to one node surges first
#                      (#5582), so the api keeps serving, and a
#                      ROLLBACK at one replica surges first, so the newer
#                      release keeps serving (#3780; ``lookup`` decides it,
#                      which ``helm template`` cannot answer); and another
#                      for the copies that have no node, which may be missing
#                      on top (#6516).
#   frontend-drain   - every render, plus a --require pass over the
#                      appliance's three-node render: a frontend with more
#                      than one replica drains before it stops (a preStop
#                      mark that makes /nginx-health answer 503, then a
#                      sleep), so its node leaves the VIP while nginx still
#                      serves (#5722). The hook is in the pod template at
#                      every replica count and reads its length from the
#                      frontend-drain ConfigMap: 0 s with one replica, where
#                      it does nothing, so the template never changes with
#                      the replica count (#2450).
#   hpa-replicas     — every render, plus --require passes, a control and
#                      negative controls: a workload an autoscaler scales
#                      renders no ``spec.replicas`` (#3111), while the
#                      appliance's api (autoscaler off) keeps its count. Helm
#                      4 applies server-side, so a rendered count made helm an
#                      owner of the field the autoscaler writes, and every
#                      ``helm upgrade`` failed on it once the autoscaler had
#                      scaled.
#   footprint        — dedicated pass over the default render, an opt-in
#                      render and negative controls: the api autoscaler aims at
#                      least at one api pod's measured use and scales on CPU
#                      alone unless memory is asked for, and the api's request
#                      and the api and worker limits hold what they were
#                      measured to use (#3110). At 80 % of the old 256Mi
#                      request one idle api process sat above the memory
#                      target, and every default install ran 10 replicas.
#   template-stable  — dedicated pass over the appliance renders at one replica
#                      and at three: the frontend's pod template must be the
#                      same in both (#2450). The first promotion only raises
#                      its replicas, and on the appliance a template change
#                      rolls the seed's one frontend pod, which holds the
#                      node's ports 80 and 443, before its replacement can
#                      start: the seed refuses connections mid-promotion.
#   demote-placement — dedicated pass over the appliance renders at one replica
#                      and at three, with a negative control: the api pod a
#                      demote leaves behind must not keep its successor off the
#                      only node, while the several-node pods still keep to one
#                      per node (#5582).
#   shared-env       — dedicated umbrella render: api, worker and beat all carry
#                      every variable in ``sharedEnv``, and APPLIANCE_VERSION
#                      from ``applianceVersion`` (#2176); api and worker carry
#                      the slot-image mirror URL / secret, beat and the mirror
#                      itself do not (#1826).
#                      The appliance's APPLIANCE_MODE reached only the api, so
#                      the worker that runs alert evaluation saw it unset.
#   dns-startup-probe — every render, plus a --require pass over the umbrella
#                      and appliance DNS renders and a negative control: a DNS
#                      container whose liveness probe checks :53 carries a
#                      startup probe of at least 30 min (#2223), or a cold
#                      start at scale is killed before the daemon listens.
#   cnpg-recovery    — every render, plus --require passes and negative
#                      controls: each CNPG Cluster sets max_slot_wal_keep_size
#                      and bounds pg_wal at half its volume (#2317), one with
#                      replicas updates its primary by switchover while a
#                      single instance renders no method at all (#2831),
#                      every Cluster bounds its smart shutdown, one instance
#                      included (#2878), and the supervisor's namespace Role
#                      grants what its re-clone of a stuck instance needs,
#                      pods/log get + pods patch (#2132).
#   cnpg-node-local  — dedicated umbrella render with the appliance's CNPG
#                      values, a --require pass over it and over the HA render,
#                      and negative controls: the appliance's instance pods take
#                      the API server from their own node (``status.hostIP``,
#                      port 6443) and the umbrella default sets neither
#                      variable (#3021). A primary whose API connection landed
#                      on a lost node was restarted by its own liveness probe.
#   bind9 memory     — the appliance dns-bind9 container takes its memory from
#                      ``dnsBind9.memory`` (sized from node RAM by the
#                      supervisor, #2223) and an explicit memory in
#                      ``dnsBind9.resources`` wins over it.
#   api-drain        - every render, plus --require passes over the appliance
#                      renders at one replica and at three, and negative
#                      controls: the api Deployment's tls-proxy and api
#                      containers sleep in preStop until the pod's endpoint
#                      has left every node, the proxy first, and the grace
#                      counts the api's sleep (#5763). Each api pod stop
#                      failed page loads (the boot gate's 503) for 2 to 7 s.
#
# Runs anywhere helm + kubeconform + python3 (with PyYAML) are on PATH; the
# CI job and ``make charts-lint`` both call it. Rendered manifests are left
# in $OUT for inspection.

set -euo pipefail

# ``… | grep -q`` stops reading at the first match, so a producer that is still
# writing dies of SIGPIPE, and under pipefail a match reads as "no match". That
# fails a good render now and then, and lets a bad one through where the match
# is the error. This reads to the end.
grepq() { grep "$@" >/dev/null; }

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${OUT:-$(mktemp -d)}"
K8S_VERSION="${K8S_VERSION:-1.36.0}"
# Group/kind/version-templated so any CRD in the catalog resolves; the one
# we render today is postgresql.cnpg.io/Cluster.
CRD_SCHEMAS='https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'

python3 "$ROOT/scripts/artifacthub.py" check   # #3858

UMBRELLA="$ROOT/charts/spatiumddi"
APPLIANCE="$ROOT/charts/spatiumddi-appliance"
METALLB="$ROOT/charts/spatiumddi-metallb"

for tool in helm kubeconform python3; do
    command -v "$tool" >/dev/null || { echo "missing: $tool" >&2; exit 1; }
done

failures=0

lint() { # chart [helm --set args...]
    local chart="$1"; shift
    echo "── helm lint $(basename "$chart") $*"
    helm lint --strict "$chart" "$@" || failures=$((failures + 1))
}

# kubeconform caches fetched schemas only in memory, per invocation; six
# invocations would fetch every kind's schema six times from GitHub raw. A
# disk cache makes renders 2-6 free, and CI persists it across runs.
KUBECONFORM_CACHE="${KUBECONFORM_CACHE:-$OUT/.schema-cache}"
mkdir -p "$KUBECONFORM_CACHE"

# Extra flags handed to chart-pod-posture.py, set per render group below.
# Word-split on purpose (simple flags only).
POSTURE_ARGS=""

# kubeconform asks the schema locations in turn, and a "not found" is never
# cached: with both locations given, every custom resource asks GitHub raw again
# on every run, cache or not. So a render is split by API group and each half
# asks only the location that has it. The split copies the text, so -strict
# still sees a repeated key.
split_by_group() { # file builtin-out custom-out
    python3 - "$@" <<'PY'
import re
import sys

source, builtin, custom = sys.argv[1:]
halves = {builtin: [], custom: []}
for doc in re.split(r"(?m)^---.*\n", open(source, encoding="utf-8").read()):
    found = re.search(r"(?m)^apiVersion:\s*[\"']?([^\s\"']+)", doc)
    group = found.group(1).rpartition("/")[0] if found else ""
    # Kubernetes' own groups: "", apps, batch, ... and *.k8s.io. A document
    # without an apiVersion goes there too, and is refused.
    own = "." not in group or group.endswith(".k8s.io")
    halves[builtin if own else custom].append(doc)
for path, docs in halves.items():
    with open(path, "w", encoding="utf-8") as out:
        out.write("---\n".join(["", *docs]))
PY
}

# A download can still fail when a schema is not in the cache yet. Only such a
# failure is tried again; a finding is not.
schema_check_half() { # file schema-location
    local out rc try
    for try in 1 2 3; do
        rc=0
        out="$(kubeconform -strict -summary \
            -kubernetes-version "$K8S_VERSION" \
            -schema-location "$2" \
            -skip CustomResourceDefinition,Route,SecurityContextConstraints \
            -cache "$KUBECONFORM_CACHE" \
            "$1" 2>&1)" || rc=$?
        [ "$rc" -ne 0 ] && [ "$try" -lt 3 ] \
            && grep -q "failed downloading schema" <<<"$out" || break
        echo "   schema download failed, trying again ($try)"
        sleep $((try * 10))
    done
    printf '%s\n' "$out"
    return "$rc"
}

schema_check() { # file
    local name dir="$OUT/.by-group" rc=0
    name="$(basename "$1" .yaml)"
    mkdir -p "$dir"
    split_by_group "$1" "$dir/$name.builtin.yaml" "$dir/$name.custom.yaml" || return 1
    schema_check_half "$dir/$name.builtin.yaml" default || rc=1
    if grep -q '^kind:' "$dir/$name.custom.yaml"; then
        schema_check_half "$dir/$name.custom.yaml" "$CRD_SCHEMAS" || rc=1
    fi
    return "$rc"
}

render() { # name chart [helm --set args...]
    local name="$1" chart="$2"; shift 2
    local file="$OUT/$name.yaml"
    echo "── helm template $name ($(basename "$chart")) $*"
    if ! helm template "$name" "$chart" --kube-version "$K8S_VERSION" "$@" > "$file"; then
        failures=$((failures + 1)); return
    fi
    echo "   $(grep -c '^kind:' "$file") objects → $file"
    # CustomResourceDefinition is skipped: the only CRDs rendered are the
    # CNPG operator's, vendored from upstream via the subchart — not ours to
    # validate, and the upstream schema set carries no strict variant for
    # the kind. Every CR *instance* (the ``Cluster``) is still checked.
    # Route and SecurityContextConstraints (#3852, OpenShift only) have no schema
    # in either location above; chart-openshift.py asserts on them instead.
    schema_check "$file" || failures=$((failures + 1))
    python3 "$ROOT/.github/scripts/chart-no-besteffort.py" "$file" || failures=$((failures + 1))
    # #4648 — a repeated env name renders fine and is refused at apply time.
    python3 "$ROOT/.github/scripts/chart-env-unique.py" "$file" || failures=$((failures + 1))
    # An agent key is read from a Secret, never carried as a literal env value.
    python3 "$ROOT/.github/scripts/chart-no-literal-agent-keys.py" "$file" \
        || failures=$((failures + 1))
    # #1042 — a generated credential Secret must carry resource-policy: keep,
    # checked on the RENDER so a value typo or a false condition cannot hide it.
    python3 "$ROOT/.github/scripts/chart-credential-secrets-kept.py" "$file" \
        || failures=$((failures + 1))
    # #5111 — the api / worker agent-key refs must match the Secrets rendered:
    # required (and the Secret kept) where the chart makes it, optional where not.
    python3 "$ROOT/.github/scripts/chart-agent-keys.py" "$file" \
        || failures=$((failures + 1))
    # shellcheck disable=SC2086  # POSTURE_ARGS is a deliberate flag list
    python3 "$ROOT/.github/scripts/chart-pod-posture.py" $POSTURE_ARGS "$file" \
        || failures=$((failures + 1))
    python3 "$ROOT/.github/scripts/chart-no-external-kea-ha.py" "$file" \
        || failures=$((failures + 1))
    # #1589 — no DHCP agent readiness probe may gate on the Kea HA
    # listener (TCP 8000): a standalone server never binds it.
    python3 "$ROOT/.github/scripts/chart-dhcp-readiness.py" "$file" \
        || failures=$((failures + 1))
    # #1550 — MetalLB VIP Services must not allocate NodePorts.
    python3 "$ROOT/.github/scripts/chart-vip-nodeports.py" "$file" \
        || failures=$((failures + 1))
    # #1548 — a DNS agent LoadBalancer Service must keep the client
    # address (externalTrafficPolicy: Local); see the script's docstring.
    python3 "$ROOT/.github/scripts/chart-dns-agent-service.py" "$file" \
        || failures=$((failures + 1))
    # #1725 — a BIND9 agent container must carry a memory limit.
    python3 "$ROOT/.github/scripts/chart-dns-memory-limit.py" "$file" \
        || failures=$((failures + 1))
    # #2223 — a DNS container's liveness probe must wait for a startup probe.
    python3 "$ROOT/.github/scripts/chart-dns-startup-probe.py" "$file" \
        || failures=$((failures + 1))
    # #1510 — no two Services may ask MetalLB for the same address; only the
    # one created first would get it.
    python3 "$ROOT/.github/scripts/chart-lb-address-single-owner.py" "$file" \
        || failures=$((failures + 1))
    # A MetalLB VIP must keep the client's source address (the DNS VIP's
    # rate limits, query logs and RPZ hits are all per client). The DHCP
    # relay VIP is exempt: Kea answers the relay at giaddr, so the packet's
    # source address is never used.
    python3 "$ROOT/.github/scripts/chart-vip-client-ip.py" --allow dhcp-kea-relay "$file" \
        || failures=$((failures + 1))
    python3 "$ROOT/.github/scripts/chart-slot-image-mirror.py" "$file" \
        || failures=$((failures + 1))
    # #6289 — the api's liveness probe must wait for a startup probe.
    python3 "$ROOT/.github/scripts/chart-api-startup-probe.py" "$file" \
        || failures=$((failures + 1))
    # #2955 — the api / worker / beat pools must fit max_connections.
    python3 "$ROOT/.github/scripts/chart-postgres-connections.py" "$file" \
        || failures=$((failures + 1))
    # #2317 / #2132 — CNPG WAL bounded at half its volume; the supervisor may
    # re-clone a stuck instance.
    python3 "$ROOT/.github/scripts/chart-cnpg-recovery.py" "$file" \
        || failures=$((failures + 1))
    # #5763: an api pod keeps answering until its endpoint has left every node.
    python3 "$ROOT/.github/scripts/chart-api-drain.py" "$file" \
        || failures=$((failures + 1))
    # #590 / #1541 — required anti-affinity with a surge-first rollout
    # wedges once replicas == nodes.
    python3 "$ROOT/.github/scripts/chart-rollout-strategy.py" "$file" \
        || failures=$((failures + 1))
    # #5722: a frontend with more than one replica drains before it stops
    # (its node leaves the VIP while nginx still serves); one replica does not.
    python3 "$ROOT/.github/scripts/chart-frontend-drain.py" "$file" \
        || failures=$((failures + 1))
    # #3111 — an autoscaled workload must leave spec.replicas to the
    # autoscaler, or helm upgrade fails on it under server-side apply.
    python3 "$ROOT/.github/scripts/chart-hpa-replicas.py" "$file" \
        || failures=$((failures + 1))
}

coverage() { # chart [every --set arg from every render of that chart...]
    local chart="$1"; shift
    echo "── toggle coverage $(basename "$chart")"
    python3 "$ROOT/.github/scripts/chart-toggle-coverage.py" "$chart" "$@" || failures=$((failures + 1))
}

# Subcharts. The umbrella has none today; the appliance vendors CNPG (#272)
# and this is the first time the dependency resolves before release.
helm dependency update "$UMBRELLA"
helm dependency update "$APPLIANCE"
helm dependency update "$METALLB"

# ── Umbrella chart ──────────────────────────────────────────────────────────
# Every template gate on: the agents, ingress, the slot-image mirror, HPA, the
# three RBAC toggles + service control + appliance host mounts, frontend TLS,
# Redis auth, the Grafana dashboards (#4739). ``chart-toggle-coverage.py`` fails this script if a template
# grows a gate that no set below flips.
UMBRELLA_ALL_ON=(
    --set dnsAgents.enabled=true
    --set dhcpAgents.enabled=true
    --set ingress.enabled=true
    --set slotImageMirror.enabled=true
    --set grafanaDashboards.enabled=true
    --set api.autoscaling.enabled=true
    --set api.serviceAccount.enabled=true
    --set worker.serviceAccount.enabled=true
    --set api.serviceControl.enabled=true
    --set api.serviceControlRBAC.enabled=true
    --set api.upgradeOrchestratorRBAC.enabled=true
    --set api.applianceHostMounts.enabled=true
    --set api.tlsListener.enabled=true
    --set frontend.tls.enabled=true
    --set redis.auth.enabled=true
)
# The HA topology docs/deployment/KUBERNETES.md points operators at: a
# CloudNativePG ``Cluster`` CR (the one CRD instance either chart renders —
# the datreeio schema location exists for it) + Redis Sentinel, with CNPG
# backups on.
UMBRELLA_HA=(
    --set postgresql.kind=cnpg
    --set postgresql.cnpg.backup.enabled=true
    --set postgresql.cnpg.caPublisher.enabled=true
    --set redis.kind=sentinel
)
# #2873 — HA topology with Redis auth ON: the Sentinel config must require the
# password the clients send. Neither set above flips both together.
UMBRELLA_HA_AUTH=(
    "${UMBRELLA_HA[@]}"
    --set redis.auth.enabled=true
    --set redis.auth.supervisorRBAC.enabled=true
)
UMBRELLA_EXTERNAL=(
    --set postgresql.enabled=false --set externalDatabase.host=pg.example
    --set redis.enabled=false --set externalRedis.host=redis.example
)
# #983 — the appliance overlay's shape: both PriorityClass knobs set, and
# every optional workload on, so the posture gate sees each one wired. Agent
# StatefulSets only render when ``servers`` is non-empty, so the ``enabled``
# toggle alone leaves those two templates unrendered — name a server.
UMBRELLA_POSTURE=(
    "${UMBRELLA_ALL_ON[@]}"
    --set global.priorityClassName=spatium-control-plane
    --set global.servicePriorityClassName=spatium-service
    --set dnsAgents.servers[0].name=ns1
    --set dhcpAgents.servers[0].name=dhcp1
)

lint "$UMBRELLA"
lint "$UMBRELLA" "${UMBRELLA_ALL_ON[@]}"
lint "$UMBRELLA" "${UMBRELLA_HA[@]}"
lint "$UMBRELLA" "${UMBRELLA_HA_AUTH[@]}"
# #4278 — ``helm lint`` parses each template's raw output as ONE YAML stream,
# which ``helm template`` / ``helm install`` do not: a ``---`` glued to the next
# object's ``apiVersion`` by ``{{-`` trimming installs fine and fails lint. It
# only shows with a server listed (a loop body) and a generated agent-key Secret
# (the first ``---``), which none of the lints above set, and Red Hat's
# chart-verifier lints with whatever values it is given. So lint with DNS +
# DHCP servers and both keys, plainly and with the OpenShift set.
UMBRELLA_LINT_SERVERS=(
    --set dnsAgents.enabled=true
    --set dnsAgents.agentKey.value=lint-key
    --set dnsAgents.servers[0].name=ns1
    --set dnsAgents.servers[1].name=ns2
    --set dhcpAgents.enabled=true
    --set dhcpAgents.agentKey.value=lint-key
    --set dhcpAgents.servers[0].name=dhcp1
    --set dhcpAgents.servers[1].name=dhcp2
)
lint "$UMBRELLA" "${UMBRELLA_LINT_SERVERS[@]}"
lint "$UMBRELLA" "${UMBRELLA_LINT_SERVERS[@]}" --set global.platform=openshift
render umbrella-defaults "$UMBRELLA"
render umbrella-all-on "$UMBRELLA" "${UMBRELLA_ALL_ON[@]}"
render umbrella-ha "$UMBRELLA" "${UMBRELLA_HA[@]}"
render umbrella-ha-auth "$UMBRELLA" "${UMBRELLA_HA_AUTH[@]}"
# #2873 — the Sentinel set must carry requirepass + sentinel-pass in the same
# render whose clients are handed REDIS_SENTINEL_PASSWORD.
python3 - "$OUT/umbrella-ha-auth.yaml" <<'PYEOF' || failures=$((failures + 1))
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
tmpl = next(d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"].endswith("redis-sentinel-tmpl"))
conf = tmpl["data"]["sentinel.conf.tmpl"]
need = ["requirepass __PASSWORD__", "sentinel sentinel-pass __PASSWORD__", "sentinel auth-pass"]
missing = [n for n in need if n not in conf]
if missing:
    print("FAIL #2873: sentinel.conf.tmpl lacks", missing)
    sys.exit(1)
print("ok #2873: sentinel.conf.tmpl requires the password")
PYEOF
# #7103 — Celery's two settings name each Sentinel that REDIS_URL names, with and
# without a password, and the one of a single node.
render umbrella-ha-one-redis "$UMBRELLA" "${UMBRELLA_HA[@]}" --set redis.sentinel.replicas=1
echo "── Celery knows every Sentinel (#7103)"
for name in umbrella-ha umbrella-ha-auth umbrella-ha-one-redis; do
    python3 "$ROOT/.github/scripts/chart-celery-sentinels.py" "$OUT/$name.yaml" \
        || failures=$((failures + 1))
done
echo "── negative control: Celery behind the Sentinel Service must fail"
sed -E '/name: CELERY_BROKER_URL/{n;s#sentinel://.*/1"#sentinel://redis-sentinel:26379/1"#;}' \
    "$OUT/umbrella-ha.yaml" > "$OUT/neg-celery-sentinels.yaml"
neg_out="$(python3 "$ROOT/.github/scripts/chart-celery-sentinels.py" \
    "$OUT/neg-celery-sentinels.yaml" 2>&1)" && neg_rc=0 || neg_rc=$?
if [ "$neg_rc" -ne 0 ] && printf '%s' "$neg_out" | grepq "worker: CELERY_BROKER_URL is"; then
    echo "   ok: one address for all Sentinels refused by the #7103 guard"
else
    echo "   FAIL: expected the #7103 guard to refuse one address for all Sentinels (rc=$neg_rc)" >&2
    printf '%s\n' "$neg_out" | tail -5 >&2
    failures=$((failures + 1))
fi
# #6907 — with a password on Redis the appliance's supervisor reads it, to ask the
# Sentinels: ``get`` on the Secret that the copies themselves take it from, also when
# that is the operator's own. No role without a password, and none on other installs.
render umbrella-ha-auth-own "$UMBRELLA" "${UMBRELLA_HA_AUTH[@]}" \
    --set redis.auth.existingSecret=my-redis
render umbrella-ha-auth-elsewhere "$UMBRELLA" "${UMBRELLA_HA[@]}" \
    --set redis.auth.enabled=true
render umbrella-ha-no-password "$UMBRELLA" "${UMBRELLA_HA[@]}" \
    --set redis.auth.supervisorRBAC.enabled=true
python3 - "$OUT" <<'PYEOF' || failures=$((failures + 1))
import sys, yaml
def docs(name):
    return [d for d in yaml.safe_load_all(open(f"{sys.argv[1]}/{name}.yaml")) if d]
def may(docs):
    """Every rule of a role that is bound to the supervisor."""
    roles = {d["metadata"]["name"]: d["rules"] for d in docs if d["kind"] == "Role"}
    return [
        rule for d in docs if d["kind"] in ("RoleBinding", "ClusterRoleBinding")
        if any(s["name"] == "spatium-supervisor" for s in d["subjects"])
        for rule in roles[d["roleRef"]["name"]]
    ]
def secret(docs):
    """The Secret that the copies take their password from."""
    sts = next(d for d in docs if d["kind"] == "StatefulSet" and d["metadata"]["name"].endswith("-redis"))
    refs = {
        env["valueFrom"]["secretKeyRef"]["name"]
        for c in sts["spec"]["template"]["spec"]["initContainers"]
        for env in c.get("env") or [] if env["name"] == "REDIS_PASSWORD"
    }
    return refs.pop() if len(refs) == 1 else refs
bad = 0
for name, own in (("umbrella-ha-auth", None), ("umbrella-ha-auth-own", "my-redis")):
    found = docs(name)
    of_the_copies = secret(found)
    want = [{"apiGroups": [""], "resources": ["secrets"], "resourceNames": [of_the_copies], "verbs": ["get"]}]
    if may(found) != want or (own or of_the_copies) != of_the_copies:
        print(f"FAIL #6907: {name}: copies use {of_the_copies}, the supervisor may {may(found)}"); bad = 1
for name in ("umbrella-ha-auth-elsewhere", "umbrella-ha-no-password", "umbrella-defaults"):
    if may(docs(name)):
        print(f"FAIL #6907: {name}: the supervisor may {may(docs(name))}"); bad = 1
if not bad:
    print("ok #6907: the supervisor may read the one Secret with the password of Redis")
sys.exit(bad)
PYEOF
# #3852 — OpenShift. ``helm template`` has no cluster to detect the platform
# from, so the render is told with --api-versions (the same answer a real
# cluster gives ``.Capabilities.APIVersions.Has``). Everything the restricted
# SCC refuses — a pinned runAsUser / fsGroup, an added capability, :80 — must be
# gone from the render, and the Route + the agents' SCCs must be there.
# chart-openshift.py reads the RENDER; see its docstring.
UMBRELLA_OPENSHIFT_API=(
    --api-versions security.openshift.io/v1
    --api-versions route.openshift.io/v1
)
UMBRELLA_OPENSHIFT=(
    "${UMBRELLA_OPENSHIFT_API[@]}"
    --set dnsAgents.enabled=true
    --set dnsAgents.servers[0].name=ns1
    --set dhcpAgents.enabled=true
    --set dhcpAgents.servers[0].name=dhcp1
    --set dhcpAgents.servers[0].hostNetwork=true
    --set ingress.enabled=true
    --set worker.serviceAccount.enabled=true
    --set openshift.workerNetRaw=true
)
render umbrella-openshift "$UMBRELLA" "${UMBRELLA_OPENSHIFT[@]}"
render umbrella-openshift-ha "$UMBRELLA" "${UMBRELLA_OPENSHIFT_API[@]}" "${UMBRELLA_HA[@]}"
render umbrella-openshift-defaults "$UMBRELLA" "${UMBRELLA_OPENSHIFT_API[@]}"
render umbrella-openshift-forced "$UMBRELLA" --set global.platform=openshift
# SCCs managed by the cluster admins: the agents' ServiceAccounts must still be
# rendered, or the pods that name them are never created.
render umbrella-openshift-no-scc "$UMBRELLA" "${UMBRELLA_OPENSHIFT_API[@]}" \
    --set openshift.scc.create=false \
    --set dnsAgents.enabled=true --set dnsAgents.servers[0].name=ns1 \
    --set dhcpAgents.enabled=true --set dhcpAgents.servers[0].name=dhcp1
# #3913 — a render with DHCP off hostNetwork, to compare the shipped static SCC
# manifests (the option for clusters whose admins manage SCCs) with.
render umbrella-openshift-scc-plain "$UMBRELLA" "${UMBRELLA_OPENSHIFT_API[@]}" \
    --set dnsAgents.enabled=true --set dnsAgents.servers[0].name=ns1 \
    --set dhcpAgents.enabled=true --set dhcpAgents.servers[0].name=dhcp1
# #3907 — the pre-upgrade hook Job is only rendered with --is-upgrade; check it
# here too (no pinned uid, its ServiceAccount exists).
render umbrella-openshift-upgrade "$UMBRELLA" --is-upgrade "${UMBRELLA_OPENSHIFT[@]}"
# #3913 — the certified profile: the -ubi image variants and Red Hat's own
# PostgreSQL / Redis from registry.redhat.io. Rendered with the agents on (they
# carry the other two -ubi tags) and Redis auth on (the rhel flavor passes the
# password through REDIS_PASSWORD, not a command line).
render umbrella-openshift-certified "$UMBRELLA" "${UMBRELLA_OPENSHIFT_API[@]}" \
    --set dnsAgents.enabled=true --set dnsAgents.servers[0].name=ns1 \
    --set dhcpAgents.enabled=true --set dhcpAgents.servers[0].name=dhcp1 \
    --set dhcpAgents.servers[0].hostNetwork=true \
    --set ingress.enabled=true \
    -f "$UMBRELLA/values-openshift-certified.yaml" \
    --set redis.auth.enabled=true
echo "── OpenShift: static SCC manifests equal the chart's rendered SCCs (#3913)"
python3 "$ROOT/.github/scripts/chart-openshift-scc-files.py" \
    "$ROOT/charts/spatiumddi/files/openshift" \
    "$OUT/umbrella-openshift-scc-plain.yaml" "$OUT/umbrella-openshift.yaml" \
    || failures=$((failures + 1))
# The certified profile lets the chart create the agents' SCCs (Red Hat accepts
# SCCs in a certified chart): both agent kinds' SCCs must be in its render.
for kind in dns-agent dhcp-agent; do
    if ! grep -qE "^  name: [a-z0-9-]+-$kind$" "$OUT/umbrella-openshift-certified.yaml" \
            || ! grep -qE '^kind: SecurityContextConstraints$' "$OUT/umbrella-openshift-certified.yaml"; then
        echo "   FAIL #3913: the certified profile renders no $kind SCC" >&2
        failures=$((failures + 1))
    fi
done
echo "── OpenShift certified profile: -ubi tags, Red Hat PostgreSQL / Redis (#3913)"
CERT="$OUT/umbrella-openshift-certified.yaml"
for img in spatiumddi-api spatiumddi-frontend dns-bind9 dhcp-kea; do
    if ! grep -qE "image: \"?ghcr\.io/[a-z]+/$img:[^\" ]+-ubi\"?$" "$CERT"; then
        echo "   FAIL #3913: the certified profile renders no $img:<version>-ubi image" >&2
        failures=$((failures + 1))
    fi
done
if grep -E "image: \"?ghcr\.io/[a-z]+/(spatiumddi-api|spatiumddi-frontend|dns-bind9|dhcp-kea):" "$CERT" \
        | grepq -v -- '-ubi'; then
    echo "   FAIL #3913: the certified profile renders a non-UBI image of the four" >&2
    failures=$((failures + 1))
fi
for ref in registry.redhat.io/rhel9/postgresql-16 registry.redhat.io/rhel9/redis-7; do
    if ! grep -q "image: \"$ref:" "$CERT"; then
        echo "   FAIL #3913: the certified profile does not run $ref" >&2
        failures=$((failures + 1))
    fi
done
if ! grep -q 'name: POSTGRESQL_PASSWORD' "$CERT" || grepq 'name: PGDATA$' "$CERT"; then
    echo "   FAIL #3913: the rhel PostgreSQL flavor must set POSTGRESQL_* and not the official image's PGDATA" >&2
    failures=$((failures + 1))
fi
if grep -Eq '^ +- .*aof-load-corrupt-tail-max-size' "$CERT"; then
    echo "   FAIL #3913: Redis 7 (rhel flavor) does not know aof-load-corrupt-tail-max-size" >&2
    failures=$((failures + 1))
fi
# The rhel images start through their own command (run-postgresql / run-redis);
# args replace it, so it must come first or the entrypoint execs the first
# argument and the pod crash-loops (found on OpenShift Local, 15 Nov 2026).
for cmd in run-postgresql run-redis; do
    if ! grep -Eq "^ +- $cmd\$" "$CERT"; then
        echo "   FAIL #3913: the rhel flavor's args do not start with $cmd" >&2
        failures=$((failures + 1))
    fi
done
echo "── OpenShift: no pinned uid / fsGroup, Route + SCCs present (#3852)"
python3 "$ROOT/.github/scripts/chart-openshift.py" --require-scc "$OUT/umbrella-openshift.yaml" \
    || failures=$((failures + 1))
# The certified render creates the agents' SCCs through the chart.
python3 "$ROOT/.github/scripts/chart-openshift.py" --require-scc \
    "$OUT/umbrella-openshift-certified.yaml" \
    || failures=$((failures + 1))
# scc.create=false (admin-managed SCCs): no SCC in the render, the shipped static
# ones stand in for them.
python3 "$ROOT/.github/scripts/chart-openshift.py" \
    --external-sccs "$ROOT/charts/spatiumddi/files/openshift" \
    "$OUT/umbrella-openshift-no-scc.yaml" \
    || failures=$((failures + 1))
python3 "$ROOT/.github/scripts/chart-openshift.py" \
    "$OUT/umbrella-openshift-ha.yaml" "$OUT/umbrella-openshift-defaults.yaml" \
    "$OUT/umbrella-openshift-forced.yaml" "$OUT/umbrella-openshift-upgrade.yaml" \
    || failures=$((failures + 1))
if ! grep -q 'component: dhcp-unstick' "$OUT/umbrella-openshift-upgrade.yaml"; then
    echo "   FAIL #3907: the OpenShift upgrade render has no unstick hook" >&2
    failures=$((failures + 1))
fi
if grep -qE '^kind: SecurityContextConstraints$' "$OUT/umbrella-openshift-no-scc.yaml"; then
    echo "   FAIL #3852: openshift.scc.create=false still renders an SCC" >&2
    failures=$((failures + 1))
fi
for sa in dns-agent dhcp-agent; do
    if ! grep -qE "^  name: [a-z0-9-]+-spatiumddi-$sa$" "$OUT/umbrella-openshift-no-scc.yaml"; then
        echo "   FAIL #3852: openshift.scc.create=false drops the $sa ServiceAccount the pods name" >&2
        failures=$((failures + 1))
    fi
done
# Negative control: the same check on a Kubernetes render, where the pins are
# deliberately still present, must SEE them — or every pass above could be the
# check parsing nothing. And the Kubernetes render must carry no OpenShift object.
python3 "$ROOT/.github/scripts/chart-openshift.py" --expect-pins "$OUT/umbrella-defaults.yaml" \
    || failures=$((failures + 1))
if grep -qE '^kind: (Route|SecurityContextConstraints)$' "$OUT/umbrella-defaults.yaml" "$OUT/umbrella-all-on.yaml"; then
    echo "   FAIL #3852: a Kubernetes render carries an OpenShift object" >&2
    failures=$((failures + 1))
else
    echo "   ok: no Route / SCC on a Kubernetes render"
fi
# Refusals that exist so a render never produces a pod OpenShift cannot start.
echo "── OpenShift: refusals (#3852)"
neg3852() { # label expected-substring [helm --set args...]
    local label="$1" want="$2"; shift 2
    local out rc
    out="$(helm template neg "$UMBRELLA" --kube-version "$K8S_VERSION" "$@" 2>&1)" && rc=0 || rc=$?
    if [ "$rc" -ne 0 ] && printf '%s' "$out" | grepq "$want"; then
        echo "   ok: $label refused"
    else
        echo "   FAIL: expected $label to be refused with '$want' (rc=$rc)" >&2
        failures=$((failures + 1))
    fi
}
neg3852 "an unknown platform" "is not valid" --set global.platform=bogus
neg3852 "the appliance TLS frontend on OpenShift" "frontend.tls.enabled" \
    --set global.platform=openshift --set frontend.tls.enabled=true
neg3852 "the appliance hostNetwork frontend on OpenShift" "frontend.hostNetwork" \
    --set global.platform=openshift --set frontend.hostNetwork=true
neg3852 "a PowerDNS agent on OpenShift" "does not yet run under OpenShift" \
    --set global.platform=openshift --set dnsAgents.enabled=true \
    --set dnsAgents.servers[0].name=p --set dnsAgents.servers[0].flavor=powerdns
neg3852 "workerNetRaw without the worker ServiceAccount" "worker.serviceAccount.enabled" \
    --set global.platform=openshift --set openshift.workerNetRaw=true
neg3852 "an unsupported Route termination" "not supported" \
    --set global.platform=openshift --set openshift.route.termination=passthrough
# Bring-your-own database + Redis: the shape k8s/ha/ installs use.
render umbrella-external-db "$UMBRELLA" "${UMBRELLA_EXTERNAL[@]}"
# #1174 — the shape the slot-image mirror actually runs in: an appliance
# whose control plane has more than one node, where the supervisor turns the
# mirror on and sizes the api from the node's RAM (``control_plane_resources``
# writes ``api.resources.limits.memory``: 2949Mi on an 8 GiB node). The mirror
# runs the api's image, so that sizing has to reach it as well.
render umbrella-appliance-mirror "$UMBRELLA" \
    --set slotImageMirror.enabled=true \
    --set api.resources.limits.memory=2949Mi
# #1541 — the appliance control plane's own values (``hard`` anti-affinity,
# which the supervisor writes on every install) at one replica and at three.
# #1805 — and the api Service's PreferSameNode, which firstboot renders and
# the supervisor writes on every install too; the umbrella default is "".
# One replica renders no anti-affinity of its own, but the pods a 3 → 1
# demote replaces still carry the 3-node required term, which keeps a
# surged pod off the only node for good — so api and worker must retire
# first at one replica as well as at three.
# #3111 — and the api autoscaler off, as firstboot renders it: the appliance's
# api count is its control-plane size (``api.replicas``), which helm sets.
APPLIANCE_CP_HARD=(
    --set api.podAntiAffinity=hard
    --set worker.podAntiAffinity=hard
    --set frontend.podAntiAffinity=hard
    --set frontend.hostNetwork=true
    --set api.service.trafficDistribution=PreferSameNode
    --set api.service.nodeLocal=true
    --set api.tlsListener.enabled=true
    --set api.autoscaling.enabled=false
)
for n in 1 3; do
    render "umbrella-appliance-cp-$n" "$UMBRELLA" "${APPLIANCE_CP_HARD[@]}" \
        --set api.replicas=$n --set worker.replicas=$n --set frontend.replicas=$n
    echo "── rollout strategy at $n replica(s) (umbrella, #1541)"
    python3 "$ROOT/.github/scripts/chart-rollout-strategy.py" \
        --retire-first api --retire-first worker --retire-first frontend \
        "$OUT/umbrella-appliance-cp-$n.yaml" || failures=$((failures + 1))
done
# #5722: the appliance's three web pods each drain before they stop, so the
# VIP leaves a node before its nginx does (the per-render check above also
# holds the one-replica render to no drain at all).
echo "── frontend drains before it stops at 3 replicas (umbrella, #5722)"
python3 "$ROOT/.github/scripts/chart-frontend-drain.py" --require \
    "$OUT/umbrella-appliance-cp-3.yaml" || failures=$((failures + 1))

# #6516: a copy no node can take is missing before a rollout starts, and must
# not use up the one the rollout may do without: no old pod could stop, and the
# new one would wait for ever. The same goes for the supervisor's pod on a node
# that is gone. Each chart's helper counts the nodes through ``lookup``, which
# ``helm template`` cannot answer (the renders above say 1, as with a node per
# copy, and must), so both are rendered here in a scratch chart against given
# nodes. In a case, a node is ``up`` or the seconds since it was last Ready.
# #6607: a node without the supervisor's image is not the one it may do without
# either; ``OLD`` marks a node that has only the release before.
echo "── a rollout does without the copies that have no node (both charts' helpers, #6516)"
SN_CHART="$OUT/short-of-nodes-chart"
rm -rf "$SN_CHART"
mkdir -p "$SN_CHART/templates"
cp "$UMBRELLA/templates/_helpers.tpl" "$SN_CHART/templates/_umbrella.tpl"
cp "$APPLIANCE/templates/_helpers.tpl" "$SN_CHART/templates/_appliance.tpl"
printf 'apiVersion: v2\nname: spatiumddi\nversion: 0.0.0\n' > "$SN_CHART/Chart.yaml"
cat > "$SN_CHART/templates/cases.yaml" <<'EOF'
{{- range $c := .Values.cases }}
---
{{ include "spatiumddi.deploymentStrategy" (dict "mode" $c.mode "replicas" $c.copies "nodes" $c.nodes) }}
gone: {{ include "spatiumddi-appliance.nodesGone" (dict "nodes" $c.nodes) }}
without: {{ include "spatiumddi-appliance.nodesGone" (dict "nodes" $c.nodes "image" "supervisor:new") }}
case: {{ $c.name | quote }}
want: {{ $c.want }}
{{- end }}
EOF
cat > "$SN_CHART/cases.py" <<'EOF'
import datetime
import json
import sys

UP = "up"


class OLD:
    def __init__(self, state=UP):
        self.state = state


CASES = [
    # name, copies, nodes, how many copies may be missing, how many nodes are gone
    ("a node per copy", 3, [UP, UP, UP], 1, 0),
    ("a node reboots", 3, [UP, UP, 40], 1, 0),
    ("a node reboots slowly", 3, [UP, UP, 280], 1, 0),
    ("two nodes come up after a power cut", 3, [UP, 120, 120], 1, 0),
    ("a node lost for good", 3, [UP, UP, 320], 2, 1),
    ("a node lost for a month", 3, [UP, UP, 2592000], 2, 1),
    ("two of five nodes lost", 5, [UP, UP, UP, 900, 900], 3, 2),
    ("a node lost, one more reboots", 3, [UP, 60, 900], 2, 1),
    ("a backup of two copies on one node", 2, [UP], 2, 0),
    ("a backup of three copies on one node", 3, [UP], 3, 0),
    ("one copy, one node", 1, [UP], 1, 0),
    ("one copy, its node just back", 1, [900], 1, 1),
    ("a demote, the nodes not gone yet", 1, [UP, UP, UP], 1, 0),
    ("a clock that is ahead", 3, [UP, UP, -7200], 1, 0),
    ("no answer", 3, [], 1, 0),
    # Last: how many nodes are gone or do not have the supervisor's image.
    ("the seed upgraded first", 3, [UP, OLD(), OLD()], 1, 0, 2),
    ("a node lost before its upgrade", 3, [UP, UP, OLD(900)], 2, 1, 1),
    ("a node lost before its upgrade, just now", 3, [UP, UP, OLD(60)], 1, 0, 1),
    ("a node lost, another not upgraded", 3, [UP, OLD(), 900], 2, 1, 2),
]


def node(state):
    old, state = isinstance(state, OLD), getattr(state, "state", state)
    age = 86400 if state == UP else state
    since = datetime.datetime.now(datetime.UTC) - datetime.timedelta(seconds=age)
    ready = {
        "type": "Ready",
        "status": "True" if state == UP else "Unknown",
        "lastTransitionTime": since.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    # The kubelet's other conditions read True when something is wrong.
    pressure = {"type": "MemoryPressure", "status": "False", "lastTransitionTime": "2026-01-01T00:00:00Z"}
    images = [{"names": ["other@sha256:0", "other:new"]}, {"names": ["supervisor@sha256:0", "supervisor:old"]}]
    images += [] if old else [{"names": ["supervisor@sha256:1", "supervisor:new"]}]
    return {"kind": "Node", "status": {"conditions": [pressure, ready], "images": images}}


cases = [
    {
        "name": name,
        "mode": "hard",
        "copies": copies,
        "nodes": [node(n) for n in nodes],
        "want": f"0/{missing} gone {gone} without {without[0] if without else gone}",
    }
    for name, copies, nodes, missing, gone, *without in CASES
]
# Surge-first installs never wait for a node to come free: nothing changes there.
cases.append({"name": "soft", "mode": "soft", "copies": 3, "nodes": [node(UP)], "want": "1/0 gone 0 without 0"})
json.dump({"cases": cases}, sys.stdout)
EOF
if python3 "$SN_CHART/cases.py" > "$SN_CHART/values.yaml" \
    && helm template sn "$SN_CHART" > "$OUT/short-of-nodes.yaml"; then
    python3 - "$OUT/short-of-nodes.yaml" <<'EOF' || failures=$((failures + 1))
import sys

import yaml

cases = [doc for doc in yaml.safe_load_all(open(sys.argv[1], encoding="utf-8")) if doc]
bad = 0
for case in cases:
    rolling = case["strategy"]["rollingUpdate"]
    got = f"{rolling['maxSurge']}/{rolling['maxUnavailable']} gone {case['gone']} without {case['without']}"
    if got != case["want"]:
        print(f"   FAIL: {case['case']}: surge/unavailable {got}, expected {case['want']}", file=sys.stderr)
        bad += 1
if len(cases) != 20:
    print(f"   FAIL: {len(cases)} cases rendered, expected 20", file=sys.stderr)
    bad += 1
print(f"   {len(cases) - bad}/{len(cases)} cases hold")
sys.exit(1 if bad else 0)
EOF
else
    echo "   FAIL: the #6516 case chart did not render" >&2
    failures=$((failures + 1))
fi
# Whether the templates ask the helpers, which no render without a cluster shows.
# And the web UI at one copy on the host network retires first like the rest:
# under Recreate, a count that changes in the middle of a rollout stops it for good.
python3 - "$UMBRELLA/templates" "$APPLIANCE/templates/supervisor.yaml" "$OUT/umbrella-appliance-cp-1.yaml" <<'EOF' || failures=$((failures + 1))
import pathlib
import re
import sys

import yaml

umbrella, supervisor, render = map(pathlib.Path, sys.argv[1:])
bad = []
for name in ("api", "worker", "frontend"):
    calls = re.findall(r'include "spatiumddi.deploymentStrategy" .*', (umbrella / f"{name}.yaml").read_text())
    if len(calls) != 1 or '"cluster" $' not in calls[0]:
        bad.append(f"{name}.yaml does not let its rollout strategy see the nodes: {calls}")
if "maxUnavailable: {{ add1 (int (include \"spatiumddi-appliance.nodesGone\" (dict \"image\" $image))) }}" not in supervisor.read_text():
    bad.append("supervisor.yaml does not count the nodes that are gone or have no image")
want = {"type": "RollingUpdate", "rollingUpdate": {"maxSurge": 0, "maxUnavailable": 1}}
got = [
    doc["spec"]["strategy"]
    for doc in yaml.safe_load_all(render.read_text())
    if isinstance(doc, dict)
    and doc.get("kind") == "Deployment"
    and doc["metadata"]["labels"].get("app.kubernetes.io/component") == "frontend"
]
if got != [want]:
    bad.append(f"the web UI at one copy on the host network rolls out with {got}")
for line in bad:
    print(f"   FAIL: {line}", file=sys.stderr)
if not bad:
    print("   the api, the worker, the web UI and the supervisor ask, and the web UI has no Recreate")
sys.exit(1 if bad else 0)
EOF

# #3780 — at one replica under ``hard`` a ROLLBACK surges first, so the
# newer release's only api / worker pod keeps serving while the older
# release's pod waits on a schema it cannot run. The decision reads the live
# ReplicaSets through ``lookup``, which ``helm template`` cannot answer (the
# renders above therefore retire first, and must). So the helper is rendered
# here in a scratch chart against given ReplicaSets, one Deployment per case,
# and each case's strategy is checked against the expected one.
# #5582 — so does a demote from several nodes to one: the live pod's term names
# the one-per-node label, which the one-node pod does not carry.
echo "── a rollback and a demote keep the old pod serving at one replica (umbrella helpers, #3780, #5582)"
RB_CHART="$OUT/rollback-strategy-chart"
rm -rf "$RB_CHART"
mkdir -p "$RB_CHART/templates"
cp "$UMBRELLA/templates/_helpers.tpl" "$RB_CHART/templates/_helpers.tpl"
cat > "$RB_CHART/Chart.yaml" <<'EOF'
apiVersion: v2
name: spatiumddi
version: 0.0.0
appVersion: "0.0.0"
EOF
cat > "$RB_CHART/templates/cases.yaml" <<'EOF'
{{- range $c := .Values.cases }}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ $c.name }}
  labels:
    expect: {{ $c.expect }}
spec:
  {{- $root := dict "Values" (dict "image" (dict "tag" $c.ours "tagSuffix" (default "" $c.suffix))) "Chart" $.Chart "Release" $.Release }}
  {{- include "spatiumddi.deploymentStrategy" (dict "mode" (default "hard" $c.mode) "replicas" (default 1 $c.replicas) "root" $root "deployment" "x-api" "container" "api" "replicaSets" (default (list) $c.rs)) | nindent 2 }}
{{- end }}
EOF
cat > "$RB_CHART/values.yaml" <<'EOF'
cases:
  - name: rollback-newer-serving
    expect: surge
    ours: 1.0.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "ghcr.io/o/spatiumddi-api:1.0.1"}]}}}}
  - name: rollback-later-render-older-pod-not-ready
    expect: surge
    ours: 1.0.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "ghcr.io/o/spatiumddi-api:1.0.0"}]}}}}
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "reg:5000/o/spatiumddi-api:1.0.1"}]}}}}
  - name: rollback-to-release-candidate
    expect: surge
    ours: 1.0.0-rc.1
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.0.0-rc.2"}]}}}}
  - name: rollback-from-release-candidate
    expect: surge
    ours: 1.0.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.0.1-rc.1"}]}}}}
  - name: ordinary-upgrade
    expect: retire
    ours: 1.0.1
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.0.0"}]}}}}
  - name: rollback-complete-older-serving
    expect: retire
    ours: 1.0.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.0.0"}]}}}}
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 0},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.0.1"}]}}}}
  - name: demote-old-pod-carries-required-term-1541
    expect: retire
    ours: 1.0.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {affinity: {podAntiAffinity: {requiredDuringSchedulingIgnoredDuringExecution: [{topologyKey: kubernetes.io/hostname}]}},
                                  containers: [{name: api, image: "o/spatiumddi-api:1.0.1"}]}}}}
  - name: three-replicas-unchanged
    expect: retire
    ours: 1.0.0
    replicas: 3
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 3, readyReplicas: 3},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.0.1"}]}}}}
  - name: upgrade-from-calver-bridge
    expect: retire
    ours: 1.0.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:2026.11.03-1"}]}}}}
  - name: calver-render-is-unknown
    expect: retire
    ours: 2026.11.03-1
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.0.0"}]}}}}
  - name: nightly-render-is-unknown
    expect: retire
    ours: 0.0.0-nightly-20261108
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.0.0"}]}}}}
  - name: newer-pod-of-another-deployment
    expect: retire
    ours: 1.0.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-worker}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.0.1"}]}}}}
  - name: rollback-after-reboot-newer-pod-not-ready-yet
    expect: surge
    ours: 1.0.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.0.1"}]}}}}
  - name: rollback-rc10-to-rc9-numeric-order
    expect: surge
    ours: 1.0.0-rc.9
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.0.0-rc.10"}]}}}}
  - name: upgrade-rc9-to-rc10-numeric-order
    expect: retire
    ours: 1.0.0-rc.10
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.0.0-rc.9"}]}}}}
  - name: rollback-rc1-to-beta5
    expect: surge
    ours: 1.0.0-beta.5
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.0.0-rc.1"}]}}}}
  - name: upgrade-beta5-to-rc1
    expect: retire
    ours: 1.0.0-rc.1
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.0.0-beta.5"}]}}}}
  - name: rollback-final-to-rc
    expect: surge
    ours: 1.0.0-rc.2
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.0.0"}]}}}}
  - name: upgrade-rc-to-final
    expect: retire
    ours: 1.0.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.0.0-rc.2"}]}}}}
  - name: rollback-1.10-to-1.9-numeric-order
    expect: surge
    ours: 1.9.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.10.0"}]}}}}
  - name: same-release-rerender
    expect: retire
    ours: 1.0.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.0.0"}]}}}}
  - name: newer-pod-pinned-by-digest-is-unknown
    expect: retire
    ours: 1.0.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.0.1@sha256:0123456789abcdef"}]}}}}
  - name: newer-pod-dev-tag-is-unknown
    expect: retire
    ours: 1.0.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:dev"}]}}}}
  - name: newer-pod-nightly-is-unknown
    expect: retire
    ours: 1.0.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:0.0.0-nightly-20261108"}]}}}}
  - name: rollback-from-semver-onto-calver-render-is-unknown
    expect: retire
    ours: 2026.11.03-1
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.0.0-rc.1"}]}}}}
  # #5582 — the several-node render's pod, as a demote to one node finds it.
  - name: demote-keeps-the-old-pod
    expect: surge
    ours: 1.2.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 3, readyReplicas: 1},
         spec: {template: {spec: {affinity: &one_per_node {podAntiAffinity: {requiredDuringSchedulingIgnoredDuringExecution: [
                                    {topologyKey: kubernetes.io/hostname, labelSelector: {matchLabels: {app.kubernetes.io/component: api, spatiumddi.org/one-per-node: "true"}}}]}},
                                  containers: [{name: api, image: "o/spatiumddi-api:1.2.0"}]}}}}
  - name: demote-of-a-nightly-build
    expect: surge
    ours: 0.0.0-nightly-20261216
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {affinity: *one_per_node, containers: [{name: api, image: "reg:5000/o/spatiumddi-api:0.0.0-nightly-20261216"}]}}}}
  - name: demote-of-a-suffixed-image
    expect: surge
    ours: 1.2.0
    suffix: -ubi
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {affinity: *one_per_node, containers: [{name: api, image: "o/spatiumddi-api:1.2.0-ubi"}]}}}}
  - name: demote-later-render-new-pod-not-ready
    expect: surge
    ours: 1.2.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.2.0"}]}}}}
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {affinity: *one_per_node, containers: [{name: api, image: "o/spatiumddi-api:1.2.0"}]}}}}
  - name: demote-complete-one-node-pod-serving
    expect: retire
    ours: 1.2.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.2.0"}]}}}}
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 0},
         spec: {template: {spec: {affinity: *one_per_node, containers: [{name: api, image: "o/spatiumddi-api:1.2.0"}]}}}}
  # A second pod needs room on the node. An upgrade must not wait for it, so it
  # retires first over a demote that never got that room.
  - name: upgrade-over-a-demote-that-never-finished
    expect: retire
    ours: 1.2.1
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {affinity: *one_per_node, containers: [{name: api, image: "o/spatiumddi-api:1.2.0"}]}}}}
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1},
         spec: {template: {spec: {containers: [{name: api, image: "o/spatiumddi-api:1.2.0"}]}}}}
  - name: demote-while-an-older-charts-pod-is-left
    expect: retire
    ours: 1.2.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {affinity: *one_per_node, containers: [{name: api, image: "o/spatiumddi-api:1.2.0"}]}}}}
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {affinity: {podAntiAffinity: {requiredDuringSchedulingIgnoredDuringExecution: [
                                    {topologyKey: kubernetes.io/hostname, labelSelector: {matchLabels: {app.kubernetes.io/component: api}}}]}},
                                  containers: [{name: api, image: "o/spatiumddi-api:1.2.0"}]}}}}
  - name: several-nodes-still-retire-first
    expect: retire
    ours: 1.2.0
    replicas: 3
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 3, readyReplicas: 3},
         spec: {template: {spec: {affinity: *one_per_node, containers: [{name: api, image: "o/spatiumddi-api:1.2.0"}]}}}}
  - name: several-node-pod-of-another-deployment
    expect: retire
    ours: 1.2.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-worker}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {affinity: *one_per_node, containers: [{name: api, image: "o/spatiumddi-api:1.2.0"}]}}}}
  - name: rollback-over-a-newer-several-node-pod
    expect: surge
    ours: 1.2.0
    rs:
      - {metadata: {ownerReferences: [{kind: Deployment, name: x-api}]}, status: {replicas: 1, readyReplicas: 1},
         spec: {template: {spec: {affinity: *one_per_node, containers: [{name: api, image: "o/spatiumddi-api:1.2.1"}]}}}}
  - name: empty-lookup-hard-retires
    expect: retire
    ours: 1.0.0
  - name: soft-mode-always-surges
    expect: surge
    mode: soft
    ours: 1.0.0
EOF
if helm template rb "$RB_CHART" > "$OUT/rollback-strategy.yaml"; then
    python3 - "$OUT/rollback-strategy.yaml" <<'EOF' || failures=$((failures + 1))
import sys

import yaml

bad = 0
seen = 0
for doc in yaml.safe_load_all(open(sys.argv[1], encoding="utf-8")):
    if not isinstance(doc, dict) or doc.get("kind") != "Deployment":
        continue
    seen += 1
    name = doc["metadata"]["name"]
    want = doc["metadata"]["labels"]["expect"]
    rolling = doc["spec"]["strategy"]["rollingUpdate"]
    got = "retire" if (rolling["maxSurge"], rolling["maxUnavailable"]) == (0, 1) else "surge"
    if got != want:
        print(f"   FAIL: {name}: expected {want}-first, rendered {got}-first ({rolling})", file=sys.stderr)
        bad += 1
if seen == 0:
    print("   FAIL: the #3780 case render produced no Deployment", file=sys.stderr)
    bad += 1
print(f"   {seen - bad}/{seen} rollback and demote strategy cases hold")
sys.exit(1 if bad else 0)
EOF
else
    echo "   FAIL: the #3780 rollback-strategy case chart did not render" >&2
    failures=$((failures + 1))
fi

# #3645 — the node-local api Service (internalTrafficPolicy: Local) is the
# appliance's too: the default render must not carry it, the appliance's must,
# and the frontend's upstream must name whichever Service exists.
echo "── node-local api Service: appliance only (umbrella, #3645)"
python3 "$ROOT/.github/scripts/chart-api-local-service.py" \
    "$OUT/umbrella-defaults.yaml" || failures=$((failures + 1))
python3 "$ROOT/.github/scripts/chart-api-local-service.py" --present \
    "$OUT/umbrella-appliance-cp-1.yaml" "$OUT/umbrella-appliance-cp-3.yaml" \
    || failures=$((failures + 1))
if grep -l -- "-api-local" "$OUT"/appliance-*.yaml >/dev/null 2>&1; then
    echo "   FAIL: the role chart must not render the node-local api Service" >&2
    failures=$((failures + 1))
fi

# #1805 — the api Service's PreferSameNode is the appliance's, not the
# umbrella default's. The default render (a BYO-Kubernetes install) must omit
# the field, as before #1805. The appliance's values must carry it, at one
# replica and at three. A render below Kubernetes 1.34 must omit it even with
# the appliance's values, because the API server refuses the value there.
# --require on each, so none can pass by rendering no api Service at all.
echo "── api Service trafficDistribution: off by default, PreferSameNode on the appliance (umbrella, #1805)"
python3 "$ROOT/.github/scripts/chart-api-node-local.py" --require --absent \
    "$OUT/umbrella-defaults.yaml" || failures=$((failures + 1))
python3 "$ROOT/.github/scripts/chart-api-node-local.py" --require \
    "$OUT/umbrella-appliance-cp-1.yaml" "$OUT/umbrella-appliance-cp-3.yaml" \
    || failures=$((failures + 1))
if helm template umbrella-k8s-133 "$UMBRELLA" --kube-version 1.33.0 \
        "${APPLIANCE_CP_HARD[@]}" > "$OUT/umbrella-k8s-133.yaml"; then
    python3 "$ROOT/.github/scripts/chart-api-node-local.py" --require --absent \
        "$OUT/umbrella-k8s-133.yaml" || failures=$((failures + 1))
else
    echo "   FAIL: umbrella chart did not render at Kubernetes 1.33" >&2
    failures=$((failures + 1))
fi
# Negative controls: each guard must refuse the other's render, naming #1805,
# or the checks above could be passing on renders they cannot read.
echo "── negative controls: the #1805 guard must refuse each wrong render"
neg1805() { # label manifest [chart-api-node-local.py flags...]
    local label="$1" file="$2"; shift 2
    local out rc
    out="$(python3 "$ROOT/.github/scripts/chart-api-node-local.py" "$@" "$file" 2>&1)" \
        && rc=0 || rc=$?
    if [ "$rc" -ne 0 ] && printf '%s' "$out" | grepq "#1805"; then
        echo "   ok: $label refused by the #1805 guard"
    else
        echo "   FAIL: expected the #1805 guard to refuse $label (rc=$rc)" >&2
        printf '%s\n' "$out" | tail -5 >&2
        failures=$((failures + 1))
    fi
}
neg1805 "the default render read as the appliance's" "$OUT/umbrella-defaults.yaml" --require
neg1805 "an appliance render read as the default" "$OUT/umbrella-appliance-cp-3.yaml" \
    --require --absent

# #3111 — the autoscaler alone sets the api's replica count. The default render
# (a BYO-Kubernetes install, autoscaler on) and the all-on render must leave
# ``spec.replicas`` off the api Deployment; the appliance's values turn the
# autoscaler off, and there helm keeps rendering ``api.replicas``, at one
# replica and at three. --require so no pass can succeed by rendering no
# autoscaler at all.
echo "── api replicas: the autoscaler's while it is on, api.replicas while it is off (umbrella, #3111)"
python3 "$ROOT/.github/scripts/chart-hpa-replicas.py" --require \
    "$OUT/umbrella-defaults.yaml" "$OUT/umbrella-all-on.yaml" || failures=$((failures + 1))
for n in 1 3; do
    python3 "$ROOT/.github/scripts/chart-hpa-replicas.py" --replicas "api=$n" \
        "$OUT/umbrella-appliance-cp-$n.yaml" || failures=$((failures + 1))
done
# Negative controls: the default render as it was before #3111 (``replicas: 2``
# beside the autoscaler) and an appliance api that lost its count must each be
# refused, naming #3111, or the passes above could be reading renders they
# cannot parse.
echo "── negative controls: the #3111 guard must refuse each wrong render"
api_replicas() { # source-render out-file set|drop
    python3 - "$@" <<'PYEOF'
import sys, yaml
src, dst, how = sys.argv[1:4]
docs = [d for d in yaml.safe_load_all(open(src)) if d]
for d in docs:
    if d.get("kind") == "Deployment" and d["metadata"]["labels"].get("app.kubernetes.io/component") == "api":
        if how == "set":
            d["spec"]["replicas"] = 2
        else:
            d["spec"].pop("replicas", None)
with open(dst, "w") as fh:
    yaml.safe_dump_all(docs, fh)
PYEOF
}
neg3111() { # label manifest [chart-hpa-replicas.py flags...]
    local label="$1" file="$2"; shift 2
    local out rc
    out="$(python3 "$ROOT/.github/scripts/chart-hpa-replicas.py" "$@" "$file" 2>&1)" \
        && rc=0 || rc=$?
    if [ "$rc" -ne 0 ] && printf '%s' "$out" | grepq "#3111"; then
        echo "   ok: $label refused by the #3111 guard"
    else
        echo "   FAIL: expected the #3111 guard to refuse $label (rc=$rc)" >&2
        printf '%s\n' "$out" | tail -5 >&2
        failures=$((failures + 1))
    fi
}
api_replicas "$OUT/umbrella-defaults.yaml" "$OUT/neg-hpa-replicas-set.yaml" set
api_replicas "$OUT/umbrella-appliance-cp-3.yaml" "$OUT/neg-hpa-replicas-dropped.yaml" drop
neg3111 "an autoscaled api rendering replicas: 2" "$OUT/neg-hpa-replicas-set.yaml" --require
neg3111 "an appliance api without its count" "$OUT/neg-hpa-replicas-dropped.yaml" --replicas api=3

# #3110 — the chart's default sizing holds what the api and the worker were
# measured to use (docs/deployment/SIZING.md, Kubernetes): the api autoscaler
# aims at least at one api pod's use at rest and under light load, and by
# default scales on CPU alone (memory is opt-in); the api's memory request
# holds its working set; the api and worker limits leave the sizing guide's
# headroom. On the default render only: the appliance sizes the limits from
# the node's RAM. --require so the pass cannot succeed on a render with no api.
# #5807: the same pass refuses a CPU limit on the frontend, whose nginx a CFS
# quota held for seconds at a time under a steady stream of new connections.
echo "── api and worker sizing hold their measured use, the frontend has no CPU limit (umbrella, #3110, #5807)"
python3 "$ROOT/.github/scripts/chart-control-plane-footprint.py" --require \
    --expect-metrics cpu "$OUT/umbrella-defaults.yaml" || failures=$((failures + 1))
# The opt-in memory metric renders, and at the 512Mi request 80 % aims above
# that use.
helm template hpa-memory "$UMBRELLA" --kube-version "$K8S_VERSION" \
    --set api.autoscaling.targetMemoryUtilizationPercentage=80 \
    | python3 "$ROOT/.github/scripts/chart-control-plane-footprint.py" --require \
        --expect-metrics cpu,memory - || failures=$((failures + 1))
# Negative controls: each value as the chart shipped it before #3110 must be
# refused by its own rule, or the passes above could be reading renders they
# cannot parse. Decided on the guard's message, not its exit status alone.
echo "── negative controls: the #3110 guard must refuse the pre-#3110 sizing"
neg3110() { # label expected-message [helm --set args...]
    local label="$1" expect="$2"; shift 2
    local out rc
    out="$(helm template neg "$UMBRELLA" --kube-version "$K8S_VERSION" "$@" \
        | python3 "$ROOT/.github/scripts/chart-control-plane-footprint.py" --require - 2>&1)" \
        && rc=0 || rc=$?
    if [ "$rc" -ne 0 ] && printf '%s' "$out" | grepq -F "$expect"; then
        echo "   ok: $label refused by the #3110 guard"
    else
        echo "   FAIL: expected the #3110 guard to refuse $label (rc=$rc)" >&2
        printf '%s\n' "$out" | tail -5 >&2
        failures=$((failures + 1))
    fi
}
neg3110 "a memory target at 80 % of a 256Mi request" \
    "aims memory at 80 % of 256Mi = 205 MiB" \
    --set api.resources.requests.memory=256Mi \
    --set api.autoscaling.targetMemoryUtilizationPercentage=80
neg3110 "a 256Mi api memory request" "the api's memory request is 256Mi" \
    --set api.resources.requests.memory=256Mi
neg3110 "a CPU target at 70 % of 100m" "aims CPU at 70 % of 100m = 70m" \
    --set api.resources.requests.cpu=100m
neg3110 "a 512Mi api memory limit" "the api's memory limit is 512Mi" \
    --set api.resources.limits.memory=512Mi
neg3110 "a 1Gi worker memory limit" "the worker's memory limit is 1Gi" \
    --set worker.resources.limits.memory=1Gi
# #5807: the frontend's CPU limit as the chart shipped it before #5807.
neg3110 "a 200m frontend CPU limit (#5807)" "the frontend carries a CPU limit of 200m" \
    --set frontend.resources.limits.cpu=200m

# #3021 — the CNPG instance pods reach the API server on their own node, which
# the appliance sets (firstboot's HelmChart and the supervisor's
# HelmChartConfig, ``postgresql.cnpg.nodeLocalApiServer.enabled``). The
# umbrella default (a BYO-Kubernetes install, whose nodes need not serve the
# API on their own address) keeps the kubernetes Service, as before #3021: the
# HA render above must set neither variable, the appliance's values both.
# --require on each, so neither can pass by rendering no Cluster at all.
UMBRELLA_APPLIANCE_CNPG=(
    "${UMBRELLA_HA[@]}"
    --set postgresql.cnpg.nodeLocalApiServer.enabled=true
)
render umbrella-appliance-cnpg "$UMBRELLA" "${UMBRELLA_APPLIANCE_CNPG[@]}"
echo "── CNPG instances: the kubernetes Service by default, the node's own API server on the appliance (umbrella, #3021)"
python3 "$ROOT/.github/scripts/chart-cnpg-node-local-api.py" --require --absent \
    "$OUT/umbrella-ha.yaml" || failures=$((failures + 1))
python3 "$ROOT/.github/scripts/chart-cnpg-node-local-api.py" --require \
    "$OUT/umbrella-appliance-cnpg.yaml" || failures=$((failures + 1))
echo "── negative controls: the #3021 guard must refuse each wrong render"
neg3021() { # label manifest [chart-cnpg-node-local-api.py flags...]
    local label="$1" file="$2"; shift 2
    local out rc
    out="$(python3 "$ROOT/.github/scripts/chart-cnpg-node-local-api.py" "$@" "$file" 2>&1)" \
        && rc=0 || rc=$?
    if [ "$rc" -ne 0 ] && printf '%s' "$out" | grepq "#3021"; then
        echo "   ok: $label refused by the #3021 guard"
    else
        echo "   FAIL: expected the #3021 guard to refuse $label (rc=$rc)" >&2
        printf '%s\n' "$out" | tail -5 >&2
        failures=$((failures + 1))
    fi
}
neg3021 "the default render read as the appliance's" "$OUT/umbrella-ha.yaml" --require
neg3021 "an appliance render read as the default" "$OUT/umbrella-appliance-cnpg.yaml" \
    --require --absent
# #2450 — the first promotion takes the appliance's frontend from one replica
# to the node count, and the supervisor's overrides change nothing else in its
# values. Its pods bind hostPorts 80 and 443 and the old pod retires first, so
# a pod template that differs between one replica and three rolls the seed's
# only frontend pod mid-promotion, and the seed refuses connections on both
# ports until the replacement binds them. Rendered under the appliance's own
# release name (the renders above are named apart, which their labels carry);
# the values are the cp renders' and already validated there.
for n in 1 3; do
    helm template spatium-control "$UMBRELLA" --kube-version "$K8S_VERSION" \
        "${APPLIANCE_CP_HARD[@]}" \
        --set api.replicas=$n --set worker.replicas=$n --set frontend.replicas=$n \
        > "$OUT/umbrella-appliance-promote-$n.yaml" || failures=$((failures + 1))
done
echo "── frontend pod template at 1 and 3 replicas (umbrella, #2450)"
python3 "$ROOT/.github/scripts/chart-template-stable.py" --component frontend \
    "$OUT/umbrella-appliance-promote-1.yaml" "$OUT/umbrella-appliance-promote-3.yaml" \
    || failures=$((failures + 1))
# Negative control: a three-replica frontend whose template gained a field must
# be refused, or the guard above could be passing on renders it cannot read.
echo "── negative control: a frontend template that differs must fail"
if python3 "$ROOT/.github/scripts/chart-template-stable.py" --component frontend \
    "$OUT/umbrella-appliance-promote-1.yaml" \
    <(python3 - "$OUT/umbrella-appliance-promote-3.yaml" <<'PYEOF'
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
for d in docs:
    if d.get("kind") == "Deployment" and d["metadata"]["labels"].get("app.kubernetes.io/component") == "frontend":
        meta = d["spec"]["template"]["metadata"]
        meta.setdefault("annotations", {})["example.com/changed"] = "1"
print(yaml.safe_dump_all(docs))
PYEOF
) >/dev/null 2>&1; then
    echo "   FAIL: chart-template-stable.py passed a frontend template that differs" >&2
    failures=$((failures + 1))
else
    echo "   ok: a frontend template that differs refused"
fi
# #5582 — a demote to one node replaces the several-node api pod that is left
# with the one-node render's, on the one node there is. The old pod can serve
# until the new one is ready only if its required term does not select it.
echo "── the api pod a demote leaves lets its successor in (umbrella, #5582)"
python3 "$ROOT/.github/scripts/chart-demote-placement.py" --component api \
    "$OUT/umbrella-appliance-promote-1.yaml" "$OUT/umbrella-appliance-promote-3.yaml" \
    || failures=$((failures + 1))
# Negative control: the worker keeps the component-wide term (its rollout
# retires first), which does select the one-node pod, so the guard must refuse
# it, or it could be passing on renders it cannot read.
echo "── negative control: a term that selects the one-node pod must fail"
if python3 "$ROOT/.github/scripts/chart-demote-placement.py" --component worker \
    "$OUT/umbrella-appliance-promote-1.yaml" "$OUT/umbrella-appliance-promote-3.yaml" \
    >/dev/null 2>&1; then
    echo "   FAIL: chart-demote-placement.py passed a term that selects the one-node pod" >&2
    failures=$((failures + 1))
else
    echo "   ok: a term that selects the one-node pod refused"
fi
# #1826 — the appliance's shared env, as firstboot writes it. Rendered with
# the mirror on so its URL / secret are in the set too.
render umbrella-shared-env "$UMBRELLA" \
    --set slotImageMirror.enabled=true \
    --set sharedEnv[0].name=APPLIANCE_MODE --set-string sharedEnv[0].value=true \
    --set sharedEnv[1].name=APPLIANCE_HOSTNAME --set sharedEnv[1].value=node1 \
    --set sharedEnv[2].name=APPLIANCE_HOST_IPS --set sharedEnv[2].value=10.0.0.1 \
    --set sharedEnv[3].name=INITIAL_NTP_SERVERS --set sharedEnv[3].value=ntp.example \
    --set-string applianceVersion=0.0.0-nightly-20261019+abcdef1 \
    --set-string dnsAgents.agentKey.value=appliance-dns-key \
    --set-string dhcpAgents.agentKey.value=appliance-dhcp-key \
    --set-string lookingGlass.agentKey.value=appliance-lg-key
echo "── shared env (umbrella, #1826, #2176)"
python3 "$ROOT/.github/scripts/chart-shared-env.py" \
    --expect VERSION --expect SECRET_KEY --expect DATABASE_URL --expect REDIS_URL \
    --expect CELERY_BROKER_URL \
    --expect APPLIANCE_MODE --expect APPLIANCE_HOSTNAME --expect APPLIANCE_HOST_IPS \
    --expect INITIAL_NTP_SERVERS --expect APPLIANCE_VERSION \
    --expect-on api:SLOT_IMAGE_MIRROR_URL --expect-on api:SLOT_IMAGE_MIRROR_SECRET \
    --expect-on worker:SLOT_IMAGE_MIRROR_URL --expect-on worker:SLOT_IMAGE_MIRROR_SECRET \
    --absent beat:SLOT_IMAGE_MIRROR_SECRET \
    --expect-on api:DNS_AGENT_KEY --expect-on api:DHCP_AGENT_KEY \
    --expect-on worker:DNS_AGENT_KEY --expect-on worker:DHCP_AGENT_KEY \
    --expect-on api:LG_AGENT_KEY --absent worker:LG_AGENT_KEY \
    --absent slot-image-mirror:APPLIANCE_MODE \
    --absent slot-image-mirror:SLOT_IMAGE_MIRROR_URL \
    "$OUT/umbrella-shared-env.yaml" || failures=$((failures + 1))
# #4648 — that render has dnsAgents / dhcpAgents off, yet the api and worker
# carry both agent keys (an appliance agent node joins with them).
# The appliance hands the chart its own keys as agentKey.value (#4648): api
# and worker read them from the one Secret the value renders, not from an
# inline api.env copy, and no container lists a name twice.
echo "── appliance agent keys: one source (#4648)"
python3 - "$OUT/umbrella-shared-env.yaml" <<'PYEOF' || failures=$((failures + 1))
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
secrets = {d["metadata"]["name"]: d.get("stringData", {}) for d in docs if d["kind"] == "Secret"}
bad = 0
for comp in ("api", "worker"):
    for d in docs:
        if d["kind"] != "Deployment" or d["metadata"]["labels"].get("app.kubernetes.io/component") != comp:
            continue
        c = next(c for c in d["spec"]["template"]["spec"]["containers"] if c["name"] == comp)
        for name, key, want in (("DNS_AGENT_KEY", "DNS_AGENT_KEY", "appliance-dns-key"),
                                ("DHCP_AGENT_KEY", "SPATIUM_AGENT_KEY", "appliance-dhcp-key")):
            ref = [e["valueFrom"]["secretKeyRef"] for e in c["env"] if e["name"] == name]
            if len(ref) != 1 or secrets.get(ref[0]["name"], {}).get(key) != want:
                print(f"FAIL: {comp} {name} does not read the appliance's value: {ref}", file=sys.stderr)
                bad = 1
# The looking-glass key: api only, a secretKeyRef to the Secret the value renders.
for d in docs:
    if d["kind"] != "Deployment" or d["metadata"]["labels"].get("app.kubernetes.io/component") != "api":
        continue
    c = next(c for c in d["spec"]["template"]["spec"]["containers"] if c["name"] == "api")
    envs = [e for e in c["env"] if e["name"] == "LG_AGENT_KEY"]
    ref = [e["valueFrom"]["secretKeyRef"] for e in envs if "valueFrom" in e]
    if len(envs) != 1 or len(ref) != 1 or secrets.get(ref[0]["name"], {}).get("LG_AGENT_KEY") != "appliance-lg-key":
        print(f"FAIL: api LG_AGENT_KEY is not a secretKeyRef to the rendered value: {envs}", file=sys.stderr)
        bad = 1
sys.exit(bad)
PYEOF
python3 "$ROOT/.github/scripts/chart-env-unique.py" "$OUT/umbrella-shared-env.yaml" \
    || failures=$((failures + 1))
# Negative control: the appliance's old inline api.env copy must be refused.
echo "── negative control: a repeated env name must fail"
# (helm directly, not render(): render() would count the refusal as a failure.)
helm template dup-env "$UMBRELLA" --kube-version "$K8S_VERSION" \
    --set api.env[0].name=DNS_AGENT_KEY --set-string api.env[0].value=x \
    > "$OUT/umbrella-dup-env.yaml"
dup_out=$(python3 "$ROOT/.github/scripts/chart-env-unique.py" "$OUT/umbrella-dup-env.yaml" 2>&1 || true)
if ! grep -q "env DNS_AGENT_KEY listed 2 times" <<<"$dup_out"; then
    echo "   FAIL: chart-env-unique.py did not refuse a duplicated DNS_AGENT_KEY" >&2
    failures=$((failures + 1))
else
    echo "   ok: duplicated env name refused"
fi
# Negative control: an agent key as a literal env value must be refused (the
# appliance chart's pod templates used to carry them that way).
echo "── negative control: a literal agent key env value must fail"
helm template lit-key "$UMBRELLA" --kube-version "$K8S_VERSION" \
    --set api.env[0].name=DNS_AGENT_KEY --set-string api.env[0].value=x \
    > "$OUT/umbrella-literal-key.yaml"
if python3 "$ROOT/.github/scripts/chart-no-literal-agent-keys.py" "$OUT/umbrella-literal-key.yaml" \
    2>/dev/null; then
    echo "   FAIL: chart-no-literal-agent-keys.py did not refuse a literal DNS_AGENT_KEY" >&2
    failures=$((failures + 1))
else
    echo "   ok: literal agent key refused"
fi
# Negative control: a worker without the variable must be refused, or the
# guard above could be passing on a render it cannot read.
echo "── negative control: a worker missing a shared variable must fail"
if python3 "$ROOT/.github/scripts/chart-shared-env.py" --expect APPLIANCE_MODE \
    <(python3 - "$OUT/umbrella-shared-env.yaml" <<'PYEOF'
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
for d in docs:
    if d.get("kind") == "Deployment" and d["metadata"]["labels"].get("app.kubernetes.io/component") == "worker":
        for c in d["spec"]["template"]["spec"]["containers"]:
            c["env"] = [e for e in c["env"] if e["name"] != "APPLIANCE_MODE"]
print(yaml.safe_dump_all(docs))
PYEOF
) >/dev/null 2>&1; then
    echo "   FAIL: chart-shared-env.py passed a worker without APPLIANCE_MODE" >&2
    failures=$((failures + 1))
else
    echo "   ok: worker without APPLIANCE_MODE refused"
fi
# #2955 — the derived max_connections holds the pools at several HPA shapes,
# on both Postgres kinds, and the derived memory limit holds those connections;
# a pinned too-small value must be refused.
echo "── Postgres connection budget (umbrella, #2955)"
for shape in "std::" "hpa30::--set api.autoscaling.maxReplicas=30" \
    "nohpa::--set api.autoscaling.enabled=false --set api.replicas=4" \
    "pool::--set api.databasePool.size=5 --set api.databasePool.maxOverflow=5 --set worker.concurrency=8"; do
    for kind in standalone cnpg; do
        # shellcheck disable=SC2086
        helm template pgc "$UMBRELLA" --kube-version "$K8S_VERSION" \
            --set postgresql.kind=$kind ${shape#*::} \
            | python3 "$ROOT/.github/scripts/chart-postgres-connections.py" --require --check-memory - \
            || { echo "   FAIL: ${shape%%::*}/$kind" >&2; failures=$((failures + 1)); }
    done
done
echo "── negative control: a pinned max_connections below the pools must fail"
# Decided on the guard's own message, not its exit status alone: a guard that
# crashed would exit non-zero too, and read as a refusal.
pgc_out=$(helm template pgc "$UMBRELLA" --kube-version "$K8S_VERSION" --set postgresql.maxConnections=100 \
    | python3 "$ROOT/.github/scripts/chart-postgres-connections.py" --require - 2>&1 || true)
if printf '%s' "$pgc_out" | grepq "but max_connections is 100 (#2955)"; then
    echo "   ok: max_connections=100 refused"
else
    echo "   FAIL: chart-postgres-connections.py did not refuse max_connections=100: $pgc_out" >&2
    failures=$((failures + 1))
fi
echo "── negative control: a max_connections the memory limit cannot hold must fail"
# A pinned max_connections leaves the limit at the chart's 1Gi.
pgc_out=$(helm template pgc "$UMBRELLA" --kube-version "$K8S_VERSION" --set postgresql.maxConnections=369 \
    | python3 "$ROOT/.github/scripts/chart-postgres-connections.py" --require --check-memory - 2>&1 || true)
if printf '%s' "$pgc_out" | grepq "the Postgres memory limit is 1024Mi"; then
    echo "   ok: 369 connections in 1Gi refused"
else
    echo "   FAIL: chart-postgres-connections.py did not refuse 369 connections in 1Gi: $pgc_out" >&2
    failures=$((failures + 1))
fi
POSTURE_ARGS="--require-priority"
render umbrella-posture "$UMBRELLA" "${UMBRELLA_POSTURE[@]}"
# ...and again on the HA topology. The CNPG ``Cluster`` and the Sentinel
# StatefulSet only exist in this shape, and the Cluster carries the posture on
# its OWN fields rather than on a pod template — so without this render a
# wrong values path in cnpg-cluster.yaml ships green with Postgres at
# priority 0, which is precisely what the gate exists to prevent.
render umbrella-posture-ha "$UMBRELLA" "${UMBRELLA_POSTURE[@]}" "${UMBRELLA_HA[@]}"
echo "── CNPG WAL budget (umbrella, #2317)"
python3 "$ROOT/.github/scripts/chart-cnpg-recovery.py" --require-cluster \
    "$OUT/umbrella-ha.yaml" "$OUT/umbrella-posture-ha.yaml" || failures=$((failures + 1))
# #4610: the app role is in pg_monitor by default, so the rolling-upgrade
# preflight can read each standby's streaming state and lag.
echo "── CNPG app role is granted pg_monitor by default (#4610)"
if ! grep -A3 'inRoles:' "$OUT/umbrella-ha.yaml" | grepq -- '- pg_monitor'; then
    echo "   FAIL: the default HA render's CNPG managed role carries no pg_monitor" >&2
    failures=$((failures + 1))
fi
# #3932: a session whose client has gone must not outlive it, or its open
# transaction holds a migration's ALTER for hours. Both Postgres shapes carry
# the idle-in-transaction timeout and the TCP keepalives, and a CNPG change of
# these is a reload (they are not restart-only parameters).
echo "── Postgres drops dead-client sessions: idle_in_transaction_session_timeout + keepalives (#3932)"
for want in 'idle_in_transaction_session_timeout: 1h' 'tcp_keepalives_idle: "60"' \
        'tcp_keepalives_interval: "10"' 'tcp_keepalives_count: "6"'; do
    if ! grep -qF "      $want" "$OUT/umbrella-ha.yaml"; then
        echo "   FAIL: the CNPG Cluster render lacks: $want" >&2
        failures=$((failures + 1))
    fi
done
for want in 'idle_in_transaction_session_timeout=1h' 'tcp_keepalives_idle=60' \
        'tcp_keepalives_interval=10' 'tcp_keepalives_count=6' \
        'max_locks_per_transaction=256'; do  # the last one: #7648, room for a full restore
    if ! grep -qF -- "- $want" "$OUT/umbrella-defaults.yaml"; then
        echo "   FAIL: the standalone Postgres render lacks: $want" >&2
        failures=$((failures + 1))
    fi
done
# Negative controls: PostgreSQL's unbounded default, and a cap the volume
# cannot hold, must each be refused naming #2317, or the pass above could be
# reading a render it cannot parse.
echo "── negative controls: an unbounded or oversized slot WAL cap must fail"
neg2317() { # label [helm --set args...]
    local label="$1"; shift
    local out rc
    out="$(helm template neg "$UMBRELLA" --kube-version "$K8S_VERSION" \
        "${UMBRELLA_HA[@]}" "$@" \
        | python3 "$ROOT/.github/scripts/chart-cnpg-recovery.py" --require-cluster - 2>&1)" \
        && rc=0 || rc=$?
    if [ "$rc" -ne 0 ] && printf '%s' "$out" | grepq "#2317"; then
        echo "   ok: $label refused by the #2317 guard"
    else
        echo "   FAIL: expected the #2317 guard to refuse $label (rc=$rc)" >&2
        printf '%s\n' "$out" | tail -5 >&2
        failures=$((failures + 1))
    fi
}
neg2317 "max_slot_wal_keep_size -1" \
    --set-string postgresql.cnpg.parameters.max_slot_wal_keep_size=-1
neg2317 "a 3GB cap on a 4Gi volume" --set postgresql.persistence.size=4Gi
# #2831: the same guard holds a replicated Cluster to primaryUpdateMethod
# switchover: CNPG's default restart deletes the primary's pod under its
# clients, and its smart shutdown refuses new connections for 180 s.
echo "── negative control: a replicated Cluster restarting its primary in place must fail"
out="$(helm template neg "$UMBRELLA" --kube-version "$K8S_VERSION" "${UMBRELLA_HA[@]}" \
    --set postgresql.cnpg.primaryUpdateMethod=restart \
    | python3 "$ROOT/.github/scripts/chart-cnpg-recovery.py" --require-cluster - 2>&1)" \
    && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && printf '%s' "$out" | grepq "#2831"; then
    echo "   ok: primaryUpdateMethod restart on three instances refused by the #2831 guard"
else
    echo "   FAIL: expected the #2831 guard to refuse primaryUpdateMethod restart (rc=$rc)" >&2
    printf '%s\n' "$out" | tail -5 >&2
    failures=$((failures + 1))
fi
# One instance has no replica to switch over to: the chart leaves the field
# out there, so a single node keeps CNPG's in-place restart exactly as before.
echo "── one CNPG instance renders no primaryUpdateMethod (#2831)"
if helm template one "$UMBRELLA" --kube-version "$K8S_VERSION" "${UMBRELLA_HA[@]}" \
    --set postgresql.cnpg.instances=1 | grepq 'primaryUpdateMethod'; then
    echo "   FAIL: a one-instance Cluster rendered primaryUpdateMethod" >&2
    failures=$((failures + 1))
else
    echo "   ok: a one-instance Cluster leaves CNPG's default"
fi
# #2878: one instance is restarted in place by any rolling update (a demote to
# one node moves the Postgres limit, #2156), and its smart shutdown refuses
# every new connection until smartShutdownTimeout runs out: CNPG's default is
# 180 s. The guard must refuse that, and a one-instance render must carry the
# chart's bound.
echo "── negative control: a smart shutdown left at CNPG's 180 s must fail (#2878)"
out="$(helm template neg "$UMBRELLA" --kube-version "$K8S_VERSION" "${UMBRELLA_HA[@]}" \
    --set postgresql.cnpg.instances=1 --set postgresql.cnpg.smartShutdownTimeout=180 \
    | python3 "$ROOT/.github/scripts/chart-cnpg-recovery.py" --require-cluster - 2>&1)" \
    && rc=0 || rc=$?
if [ "$rc" -ne 0 ] && printf '%s' "$out" | grepq "#2878"; then
    echo "   ok: smartShutdownTimeout 180 on one instance refused by the #2878 guard"
else
    echo "   FAIL: expected the #2878 guard to refuse smartShutdownTimeout 180 (rc=$rc)" >&2
    printf '%s\n' "$out" | tail -5 >&2
    failures=$((failures + 1))
fi
echo "── one CNPG instance renders the chart's smart shutdown bound (#2878)"
if helm template one "$UMBRELLA" --kube-version "$K8S_VERSION" "${UMBRELLA_HA[@]}" \
    --set postgresql.cnpg.instances=1 | grepq '^  smartShutdownTimeout: 15$'; then
    echo "   ok: a one-instance Cluster renders smartShutdownTimeout: 15"
else
    echo "   FAIL: a one-instance Cluster did not render smartShutdownTimeout: 15" >&2
    failures=$((failures + 1))
fi
# #1261: opt-in synchronous replication. Off renders no ``synchronous`` block
# (asynchronous, unchanged); on renders it; with one instance, or a number the
# instances cannot satisfy, the render is refused.
echo "── CNPG synchronous replication is off by default (#1261)"
if helm template sync "$UMBRELLA" --kube-version "$K8S_VERSION" "${UMBRELLA_HA[@]}" \
    | grepq '^    synchronous:'; then
    echo "   FAIL: the default render carries a synchronous block" >&2
    failures=$((failures + 1))
else
    echo "   ok: default render is asynchronous"
fi
echo "── CNPG synchronous replication renders when enabled (#1261)"
if helm template sync "$UMBRELLA" --kube-version "$K8S_VERSION" "${UMBRELLA_HA[@]}" \
    --set postgresql.cnpg.synchronous.enabled=true --set postgresql.cnpg.synchronous.dataDurability=preferred \
    | grep -A4 '^    synchronous:' | grepq 'dataDurability: preferred'; then
    echo "   ok: synchronous block rendered"
else
    echo "   FAIL: enabled synchronous replication did not render" >&2
    failures=$((failures + 1))
fi
for bad in "postgresql.cnpg.instances=1" "postgresql.cnpg.synchronous.number=3" "postgresql.cnpg.synchronous.method=bogus"; do
    echo "── negative control: synchronous with $bad must fail to render (#1261)"
    if helm template neg "$UMBRELLA" --kube-version "$K8S_VERSION" "${UMBRELLA_HA[@]}" \
        --set postgresql.cnpg.synchronous.enabled=true --set "$bad" >/dev/null 2>&1; then
        echo "   FAIL: $bad rendered with synchronous replication on" >&2
        failures=$((failures + 1))
    else
        echo "   ok: refused"
    fi
done
POSTURE_ARGS=""
coverage "$UMBRELLA" "${UMBRELLA_ALL_ON[@]}" "${UMBRELLA_HA[@]}" "${UMBRELLA_EXTERNAL[@]}" \
    "${UMBRELLA_APPLIANCE_CNPG[@]}"

# #1553 — the dns-agent template must REFUSE encrypted-transport ports a
# flavor cannot serve (DoQ on anything but Technitium; DoT/DoH on
# PowerDNS, which needs a dnsdist front that has no Kubernetes
# deployment), instead of rendering a Service port that forwards to
# nothing. Same grep-the-message discipline as the priorityClasses
# negative control below: an exit code alone would also pass if the
# render broke for a different reason.
echo "── negative controls: dns-agent encrypted ports on the wrong flavor must fail"
neg1553() { # label expected-message [helm --set args...]
    local label="$1" expect="$2"; shift 2
    local out rc
    out="$(helm template neg "$UMBRELLA" --kube-version "$K8S_VERSION" \
        --set dnsAgents.enabled=true "$@" 2>&1)" && rc=0 || rc=$?
    if [ "$rc" -ne 0 ] && printf '%s' "$out" | grepq "$expect"; then
        echo "   ok: $label refused by the dns-agent flavor guard"
    else
        echo "   FAIL: $label — expected the dns-agent flavor guard to refuse this render (rc=$rc)" >&2
        printf '%s\n' "$out" | tail -5 >&2
        failures=$((failures + 1))
    fi
}
neg1553 "doqPort on bind9" "doqPort is only supported with flavor: technitium" \
    --set dnsAgents.servers[0].name=ns1 \
    --set dnsAgents.servers[0].flavor=bind9 \
    --set dnsAgents.servers[0].doqPort=853
neg1553 "dotPort on powerdns" "not supported with flavor: powerdns" \
    --set dnsAgents.servers[0].name=ns1 \
    --set dnsAgents.servers[0].flavor=powerdns \
    --set dnsAgents.servers[0].dotPort=853
neg1553 "dohPort on powerdns" "not supported with flavor: powerdns" \
    --set dnsAgents.servers[0].name=ns1 \
    --set dnsAgents.servers[0].flavor=powerdns \
    --set dnsAgents.servers[0].dohPort=8443

# #1548 — the DNS agent Service render that exercises every field
# ``server.service`` now carries beyond ``type``: a pinned MetalLB VIP,
# source ranges, the IP family policy and a provider annotation, on a
# Technitium server (the one flavor that may declare all three encrypted
# transports at once). chart-dns-agent-service.py --require asserts the
# fields actually reach the Service and the policy stayed Local.
render umbrella-dns-agent-lb "$UMBRELLA" \
    --set dnsAgents.enabled=true \
    --set dnsAgents.servers[0].name=ns1 \
    --set dnsAgents.servers[0].flavor=technitium \
    --set dnsAgents.servers[0].dotPort=853 \
    --set dnsAgents.servers[0].dohPort=8443 \
    --set dnsAgents.servers[0].doqPort=853 \
    --set dnsAgents.servers[0].service.type=LoadBalancer \
    --set dnsAgents.servers[0].service.loadBalancerIP=10.0.0.53 \
    --set dnsAgents.servers[0].service.loadBalancerSourceRanges[0]=192.0.2.0/24 \
    --set dnsAgents.servers[0].service.ipFamilyPolicy=PreferDualStack \
    --set 'dnsAgents.servers[0].service.annotations.metallb\.universe\.tf/loadBalancerIPs=10.0.0.53' \
    --set 'dnsAgents.servers[0].service.annotations.metallb\.universe\.tf/address-pool=default'
echo "── dns-agent Service fields (umbrella, #1548)"
python3 "$ROOT/.github/scripts/chart-dns-agent-service.py" --require \
    --expect externalTrafficPolicy=Local \
    --expect loadBalancerIP=10.0.0.53 \
    --expect loadBalancerSourceRanges=192.0.2.0/24 \
    --expect ipFamilyPolicy=PreferDualStack \
    --expect-annotation metallb.universe.tf/loadBalancerIPs=10.0.0.53 \
    --expect-annotation metallb.universe.tf/address-pool=default \
    "$OUT/umbrella-dns-agent-lb.yaml" || failures=$((failures + 1))
# #4175 — a DNS entry with replicas > 1 plus every per-entry placement knob.
# One render so kubeconform checks the shapes; the grep below asserts them,
# and that an entry left at the default still renders replicas: 1 with no
# required anti-affinity, spread or PDB.
render umbrella-agent-replicas "$UMBRELLA" \
    --set dnsAgents.enabled=true --set dnsAgents.agentKey.value=x \
    --set dhcpAgents.enabled=true --set dhcpAgents.agentKey.value=x \
    --set-json 'dnsAgents.servers=[{"name":"ns","group":"Edge Group","replicas":3,"requiredAntiAffinity":true,"groupLabel":true,"podDisruptionBudget":{"enabled":true},"topologySpreadConstraints":[{"maxSkew":1,"topologyKey":"topology.kubernetes.io/zone","whenUnsatisfiable":"ScheduleAnyway"}],"service":{"type":"LoadBalancer"}},{"name":"solo","podDisruptionBudget":{"enabled":true}}]' \
    --set-json 'dhcpAgents.servers=[{"name":"d1","requiredAntiAffinity":true,"groupLabel":true}]'
echo "── agent replicas (umbrella, #4175)"
python3 - "$OUT/umbrella-agent-replicas.yaml" <<'PY' || failures=$((failures + 1))
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
bad = []
sts = {d["metadata"]["labels"]["app.kubernetes.io/instance-name"]: d for d in docs
       if d["kind"] == "StatefulSet" and d["metadata"]["labels"].get("app.kubernetes.io/component") in ("dns-agent", "dhcp-agent")}
ns, solo, d1 = sts["ns"], sts["solo"], sts["d1"]
if ns["spec"]["replicas"] != 3:
    bad.append(f"ns replicas {ns['spec']['replicas']} != 3")
if solo["spec"]["replicas"] != 1:
    bad.append("an entry with no replicas must render replicas: 1")
pa = ns["spec"]["template"]["spec"]["affinity"]["podAntiAffinity"]
req = pa.get("requiredDuringSchedulingIgnoredDuringExecution") or []
if len(req) != 1 or req[0]["labelSelector"]["matchLabels"].get("app.kubernetes.io/instance-name") != "ns":
    bad.append(f"ns required anti-affinity not scoped to the entry: {req}")
if "preferredDuringSchedulingIgnoredDuringExecution" not in pa:
    bad.append("ns lost the chart's preferred anti-affinity")
if "requiredDuringSchedulingIgnoredDuringExecution" in solo["spec"]["template"]["spec"]["affinity"]["podAntiAffinity"]:
    bad.append("solo got a required anti-affinity it did not ask for")
tsc = ns["spec"]["template"]["spec"].get("topologySpreadConstraints") or []
if len(tsc) != 1 or tsc[0]["labelSelector"]["matchLabels"].get("app.kubernetes.io/instance-name") != "ns":
    bad.append(f"ns topologySpreadConstraints not scoped to the entry: {tsc}")
if "topologySpreadConstraints" in solo["spec"]["template"]["spec"]:
    bad.append("solo rendered topologySpreadConstraints")
if ns["spec"]["template"]["metadata"]["labels"].get("spatiumddi.org/agent-group") != "Edge-Group":
    bad.append("ns pods lack the sanitised group label")
if "spatiumddi.org/agent-group" in solo["spec"]["template"]["metadata"]["labels"]:
    bad.append("solo got a group label it did not ask for")
if "spatiumddi.org/agent-group" not in d1["spec"]["template"]["metadata"]["labels"]:
    bad.append("dhcp d1 lacks the group label")
envs = {e["name"]: e for e in ns["spec"]["template"]["spec"]["containers"][0]["env"]}
if envs["SERVER_NAME"]["valueFrom"]["fieldRef"]["fieldPath"] != "metadata.name":
    bad.append("SERVER_NAME is no longer the pod name, so replicas would collide")
if len(ns["spec"]["volumeClaimTemplates"]) != 2:
    bad.append("ns replicas must each get their own claims via volumeClaimTemplates")
# Agent PDBs only: #1250 gives the multi-replica control-plane workloads
# (api / worker / frontend) their own budgets in the same render.
pdbs = [d for d in docs if d["kind"] == "PodDisruptionBudget"
        and d["metadata"].get("labels", {}).get("app.kubernetes.io/component") in ("dns-agent", "dhcp-agent")]
if len(pdbs) != 1:
    bad.append(f"expected exactly 1 agent PDB (ns only; solo is single-replica), got {[p['metadata']['name'] for p in pdbs]}")
else:
    p = pdbs[0]
    if p["spec"].get("maxUnavailable") != 1:
        bad.append("PDB maxUnavailable != 1")
    if p["spec"]["selector"]["matchLabels"].get("app.kubernetes.io/instance-name") != "ns":
        bad.append("PDB selector is not scoped to the entry")
for b in bad:
    print("   FAIL:", b, file=sys.stderr)
if not bad:
    print("   ok: #4175 replicas / placement / PDB / group label shapes")
sys.exit(1 if bad else 0)
PY
echo "── negative controls: agent replicas (#4175)"
neg4175() { # label expected-message [helm args...]
    local label="$1" msg="$2"; shift 2
    local out
    if out="$(helm template neg "$UMBRELLA" --kube-version "$K8S_VERSION" "$@" 2>&1)"; then
        echo "   FAIL: #4175 $label rendered" >&2; failures=$((failures + 1))
    elif printf '%s' "$out" | grepq "$msg"; then
        echo "   ok: #4175 $label refused"
    else
        echo "   FAIL: #4175 $label failed for another reason:" >&2
        printf '%s\n' "$out" | tail -3 >&2; failures=$((failures + 1))
    fi
}
neg4175 "dhcp replicas 2" "Kea HA needs exactly two peers" \
    --set dhcpAgents.enabled=true --set-json 'dhcpAgents.servers=[{"name":"d1","replicas":2}]'
neg4175 "dns replicas 0" "replicas must be an integer >= 1" \
    --set dnsAgents.enabled=true --set-json 'dnsAgents.servers=[{"name":"ns","replicas":0}]'
neg4175 "dns replicas 1.5" "replicas must be an integer >= 1" \
    --set dnsAgents.enabled=true --set-json 'dnsAgents.servers=[{"name":"ns","replicas":1.5}]'
neg4175 "dns replicas string" "replicas must be an integer >= 1" \
    --set dnsAgents.enabled=true --set-json 'dnsAgents.servers=[{"name":"ns","replicas":"3"}]'

# #3229 — a DNS agent server with no service.type must render ClusterIP, and
# a DHCP agent likewise: a LoadBalancer default is a hostPort-53 svclb pod on
# k3s that captures the node's own 127.0.0.53 resolver. Explicit
# LoadBalancer (above) must still work.
render umbrella-agent-default-svc "$UMBRELLA" \
    --set dnsAgents.enabled=true \
    --set dnsAgents.servers[0].name=ns1 \
    --set dhcpAgents.enabled=true \
    --set dhcpAgents.servers[0].name=dhcp1
echo "── agent Services default to ClusterIP (umbrella, #3229)"
python3 "$ROOT/.github/scripts/chart-dns-agent-service.py" --require \
    --expect-type ClusterIP "$OUT/umbrella-agent-default-svc.yaml" \
    || failures=$((failures + 1))
python3 - "$OUT/umbrella-agent-default-svc.yaml" <<'PYEOF' || failures=$((failures + 1))
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
rc = 0
for comp in ("dns-agent", "dhcp-agent"):
    # The client-facing Service only: the headless peer Service is excluded,
    # and one must exist so the assertion cannot pass on its absence.
    svcs = [
        d for d in docs
        if d.get("kind") == "Service"
        and (d["metadata"].get("labels") or {}).get("app.kubernetes.io/component") == comp
        and d["spec"].get("clusterIP") != "None"
    ]
    if not svcs:
        print(f"FAIL no client-facing {comp} Service rendered (#3229)", file=sys.stderr)
        rc = 1
        continue
    bad = [d["metadata"]["name"] for d in svcs if d["spec"].get("type") != "ClusterIP"]
    if bad:
        print(f"FAIL {comp} Service default is not ClusterIP: {bad} (#3229)", file=sys.stderr)
        rc = 1
    else:
        print(f"   {comp} Service defaults to ClusterIP")
sys.exit(rc)
PYEOF
# #3229 under #3209 naming: the same ClusterIP default must hold when agent
# objects are prefixed with the release fullname.
render umbrella-agent-default-svc-prefixed "$UMBRELLA" \
    --set dnsAgents.enabled=true \
    --set dnsAgents.prefixWithFullname=true \
    --set dnsAgents.servers[0].name=ns1 \
    --set dhcpAgents.enabled=true \
    --set dhcpAgents.prefixWithFullname=true \
    --set dhcpAgents.servers[0].name=dhcp1
echo "── agent Services default to ClusterIP (prefixWithFullname, #3229 + #3209)"
python3 "$ROOT/.github/scripts/chart-dns-agent-service.py" --require \
    --expect-type ClusterIP "$OUT/umbrella-agent-default-svc-prefixed.yaml" \
    || failures=$((failures + 1))
# #3229 — a DHCP service.nodePort with no service.type implies NodePort.
render umbrella-dhcp-nodeport-implied "$UMBRELLA" \
    --set dhcpAgents.enabled=true \
    --set dhcpAgents.servers[0].name=dhcp1 \
    --set dhcpAgents.servers[0].service.nodePort=30067
echo "── DHCP service.nodePort without type implies NodePort (umbrella, #3229)"
python3 - "$OUT/umbrella-dhcp-nodeport-implied.yaml" <<'PYEOF' || failures=$((failures + 1))
import sys, yaml
svcs = [
    d for d in yaml.safe_load_all(open(sys.argv[1]))
    if d and d.get("kind") == "Service"
    and (d["metadata"].get("labels") or {}).get("app.kubernetes.io/component") == "dhcp-agent"
    and d["spec"].get("clusterIP") != "None"
]
if not svcs or any(
    d["spec"].get("type") != "NodePort" or d["spec"]["ports"][0].get("nodePort") != 30067
    for d in svcs
):
    print(f"FAIL DHCP nodePort without type is not NodePort: {[d['spec'].get('type') for d in svcs]} (#3229)", file=sys.stderr)
    sys.exit(1)
print("   DHCP nodePort implies NodePort")
PYEOF
# #3907 — the DHCP unstick pre-upgrade hook: a hook-annotated, namespaced Role
# and Job only when DHCP agents are on and the opt-out is not set.
# ``helm template`` renders a pre-upgrade hook only with --is-upgrade.
render umbrella-dhcp-unstick-on "$UMBRELLA" --is-upgrade \
    --set dhcpAgents.enabled=true \
    --set dhcpAgents.servers[0].name=dhcp1
render umbrella-dhcp-unstick-off "$UMBRELLA" --is-upgrade \
    --set dhcpAgents.enabled=true \
    --set dhcpAgents.servers[0].name=dhcp1 \
    --set dhcpAgents.upgradeUnstickPods=false
render umbrella-dhcp-unstick-noagents "$UMBRELLA" --is-upgrade
echo "── DHCP unstick pre-upgrade hook (umbrella, #3907)"
python3 - "$OUT/umbrella-dhcp-unstick-on.yaml" "$OUT/umbrella-dhcp-unstick-off.yaml" \
    "$OUT/umbrella-dhcp-unstick-noagents.yaml" <<'PYEOF' || failures=$((failures + 1))
import sys, yaml
def hook_objs(path):
    docs = [d for d in yaml.safe_load_all(open(path)) if d]
    return docs, [d for d in docs if (d["metadata"].get("labels") or {}).get("app.kubernetes.io/component") == "dhcp-unstick"]
rc = 0
docs, objs = hook_objs(sys.argv[1])
kinds = sorted(d["kind"] for d in objs)
if kinds != ["Job", "Role", "RoleBinding", "ServiceAccount"]:
    print(f"FAIL unstick hook objects: {kinds} (#3907)", file=sys.stderr); rc = 1
for d in objs:
    a = d["metadata"].get("annotations") or {}
    if a.get("helm.sh/hook") != "pre-upgrade" or "hook-succeeded" not in a.get("helm.sh/hook-delete-policy", ""):
        print(f"FAIL {d['kind']} is not a pre-upgrade hook with a delete policy (#3907)", file=sys.stderr); rc = 1
    if d["kind"] in ("Role", "RoleBinding") and not d["metadata"].get("namespace"):
        print(f"FAIL {d['kind']} is not namespaced (#3907)", file=sys.stderr); rc = 1
grants = sorted(
    (r["resources"][0], tuple(sorted(r["verbs"])))
    for ro in objs if ro["kind"] == "Role" for r in ro["rules"]
)
if grants != [("pods", ("delete", "get", "list")), ("statefulsets", ("delete", "get", "list"))]:
    print(f"FAIL unstick Role grants {grants} (#3907)", file=sys.stderr); rc = 1
for d in docs:
    if d["kind"] in ("ClusterRole", "ClusterRoleBinding") and (d["metadata"].get("labels") or {}).get("app.kubernetes.io/component") == "dhcp-unstick":
        print("FAIL cluster-scoped unstick object (#3907)", file=sys.stderr); rc = 1
for p in sys.argv[2:]:
    if hook_objs(p)[1]:
        print(f"FAIL unstick hook rendered in {p} (#3907)", file=sys.stderr); rc = 1
if rc == 0:
    print("   hook renders with DHCP agents, not with the opt-out or without agents")
sys.exit(rc)
PYEOF
# #4232 — Cluster -> Pods Restart deletes a pod, so the api Role grants
# ``delete`` on pods: namespaced, and only under api.serviceControlRBAC.
render umbrella-api-podrestart-on "$UMBRELLA" \
    --set api.serviceAccount.enabled=true \
    --set api.serviceControlRBAC.enabled=true
render umbrella-api-podrestart-off "$UMBRELLA" \
    --set api.serviceAccount.enabled=true
echo "── api Role pod delete (umbrella, #4232)"
python3 - "$OUT/umbrella-api-podrestart-on.yaml" "$OUT/umbrella-api-podrestart-off.yaml" <<'PYEOF' || failures=$((failures + 1))
import sys, yaml
def pod_verbs(path):
    docs = [d for d in yaml.safe_load_all(open(path)) if d]
    roles = [d for d in docs if d["kind"] == "Role" and d["metadata"]["name"].endswith("-api")]
    assert len(roles) == 1 and roles[0]["metadata"].get("namespace"), "api Role missing or not namespaced"
    verbs = {v for r in roles[0]["rules"] if r["resources"] == ["pods"] for v in r["verbs"]}
    cluster = [
        r for d in docs if d["kind"] == "ClusterRole" for r in d["rules"]
        if "pods" in r["resources"] and "delete" in r["verbs"]
    ]
    return verbs, cluster
rc = 0
on, cluster_on = pod_verbs(sys.argv[1])
off, _ = pod_verbs(sys.argv[2])
if "delete" not in on:
    print(f"FAIL api Role lacks pods delete with serviceControlRBAC: {sorted(on)} (#4232)", file=sys.stderr); rc = 1
if "delete" in off:
    print("FAIL api Role grants pods delete without serviceControlRBAC (#4232)", file=sys.stderr); rc = 1
if cluster_on:
    print("FAIL a ClusterRole grants pods delete (#4232)", file=sys.stderr); rc = 1
if rc == 0:
    print("   pods delete is namespaced and gated on serviceControlRBAC")
sys.exit(rc)
PYEOF
echo "── BIND9 memory limit (umbrella, #1725)"
python3 "$ROOT/.github/scripts/chart-dns-memory-limit.py" --require \
    "$OUT/umbrella-dns-agent-lb.yaml" || failures=$((failures + 1))
echo "── DNS startup probe (umbrella, #2223)"
python3 "$ROOT/.github/scripts/chart-dns-startup-probe.py" --require \
    "$OUT/umbrella-dns-agent-lb.yaml" || failures=$((failures + 1))
echo "── negative control: a DNS container with liveness and no startup probe must fail"
if python3 "$ROOT/.github/scripts/chart-dns-startup-probe.py" \
    <(python3 - "$OUT/umbrella-dns-agent-lb.yaml" <<'PYEOF'
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
for d in docs:
    if d.get("kind") == "StatefulSet":
        for c in d["spec"]["template"]["spec"]["containers"]:
            c.pop("startupProbe", None)
print(yaml.safe_dump_all(docs))
PYEOF
) >/dev/null 2>&1; then
    echo "   FAIL: chart-dns-startup-probe.py passed a DNS container with no startup probe" >&2
    failures=$((failures + 1))
else
    echo "   ok: DNS container with no startup probe refused"
fi

# ── Appliance chart ─────────────────────────────────────────────────────────
# Every role + every feature on at once. This is not a valid appliance (one
# node never runs all three DNS drivers) — it is the render that exercises
# every template, which is what matters here.
APPLIANCE_ALL_ON=(
    --set dnsBind9.enabled=true
    --set dnsPowerdns.enabled=true
    --set dnsTechnitium.enabled=true
    --set dhcpKea.enabled=true
    --set dhcpKea.relayVIP=10.0.0.5
    --set lookingGlass.enabled=true
    --set supervisor.enabled=true
    --set observability.kubeStateMetrics.enabled=true
    --set observability.nodeExporter.enabled=true
    --set dns.useMetalLBVIP=true
    --set dns.vip=10.0.0.53
    --set cnpg.enabled=true
    # #1281 — the off-cluster shape: an external control-plane URL renders
    # the pinned-certificate env, mount and hostPath volume in every role
    # pod. appliance-full-stack below keeps the in-cluster (no URL) branch.
    --set dnsBind9.controlPlaneUrl=https://cp.example
    --set dnsPowerdns.controlPlaneUrl=https://cp.example
    --set dnsTechnitium.controlPlaneUrl=https://cp.example
    --set dhcpKea.controlPlaneUrl=https://cp.example
    --set lookingGlass.controlPlaneUrl=https://cp.example
)
lint "$APPLIANCE"
lint "$APPLIANCE" "${APPLIANCE_ALL_ON[@]}"
# #983 — this chart renders the PriorityClasses it names, so every appliance
# pod must carry one. ``agent-landing`` is the recorded exception: a courtesy
# redirect page that must not outrank anything, and at priority 0 it is also
# the natural first eviction candidate.
POSTURE_ARGS="--require-priority --allow-no-priority agent-landing"
render appliance-defaults "$APPLIANCE"
render appliance-all-on "$APPLIANCE" "${APPLIANCE_ALL_ON[@]}"
# #1510 — all three DNS engines on with a DNS VIP: exactly one Service may ask
# for it, and its selector must reach every engine's pods, so an engine switch
# never leaves the VIP on a Service without endpoints.
python3 "$ROOT/.github/scripts/chart-lb-address-single-owner.py" --require \
    --dns-vip 10.0.0.53 "$OUT/appliance-all-on.yaml" || failures=$((failures + 1))
echo "── BIND9 memory limit (appliance, #1725)"
python3 "$ROOT/.github/scripts/chart-dns-memory-limit.py" --require \
    "$OUT/appliance-all-on.yaml" || failures=$((failures + 1))
echo "── DNS startup probe (appliance, #2223)"
python3 "$ROOT/.github/scripts/chart-dns-startup-probe.py" --require \
    "$OUT/appliance-all-on.yaml" || failures=$((failures + 1))
echo "── supervisor may re-clone a stuck Postgres instance (appliance, #2132)"
python3 "$ROOT/.github/scripts/chart-cnpg-recovery.py" --require-supervisor-role \
    "$OUT/appliance-all-on.yaml" || failures=$((failures + 1))
echo "── negative control: a supervisor Role without pods/log must fail"
if python3 "$ROOT/.github/scripts/chart-cnpg-recovery.py" --require-supervisor-role \
    <(python3 - "$OUT/appliance-all-on.yaml" <<'PYEOF'
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
for d in docs:
    if d.get("kind") == "Role" and d["metadata"]["name"] == "spatium-supervisor-namespace":
        for rule in d["rules"]:
            rule["resources"] = [r for r in rule["resources"] if r != "pods/log"]
print(yaml.safe_dump_all(docs))
PYEOF
) >/dev/null 2>&1; then
    echo "   FAIL: chart-cnpg-recovery.py passed a supervisor Role without pods/log" >&2
    failures=$((failures + 1))
else
    echo "   ok: supervisor Role without pods/log refused"
fi
# The single-node default install shape: one DNS driver + DHCP + supervisor.
render appliance-full-stack "$APPLIANCE" \
    --set dnsBind9.enabled=true --set dhcpKea.enabled=true --set supervisor.enabled=true
# #1281 — the other branch of the off-cluster TLS choice: a supervisor started
# with the skip pins nothing, so its agents skip too and mount no pin.
render appliance-offcluster-skip "$APPLIANCE" \
    --set dnsBind9.enabled=true --set dnsBind9.controlPlaneUrl=https://cp.example \
    --set controlPlaneTls.insecureSkipVerify=true

# #2223 — the dns-bind9 memory limit is sized from node RAM: the supervisor
# writes ``dnsBind9.memory``, and an explicit memory in ``dnsBind9.resources``
# (an operator's HelmChartConfig) must still win over it.
bind9_mem() { # file want-limit want-request
    python3 - "$@" <<'PYEOF'
import sys, yaml
path, want_limit, want_request = sys.argv[1:4]
for d in yaml.safe_load_all(open(path)):
    if d and d.get("kind") == "DaemonSet":
        for c in d["spec"]["template"]["spec"]["containers"]:
            if c["name"] == "dns-bind9":
                r = c.get("resources") or {}
                got = ((r.get("limits") or {}).get("memory"), (r.get("requests") or {}).get("memory"))
                if got != (want_limit, want_request):
                    sys.exit(f"   FAIL: {path}: dns-bind9 memory {got}, want {(want_limit, want_request)}")
                if (r.get("requests") or {}).get("cpu") != "250m":
                    sys.exit(f"   FAIL: {path}: dns-bind9 lost its CPU request")
                print(f"   ok: dns-bind9 memory {got}")
                sys.exit(0)
sys.exit(f"   FAIL: {path}: no dns-bind9 container")
PYEOF
}
echo "── dns-bind9 memory sizing (appliance, #2223)"
bind9_mem "$OUT/appliance-full-stack.yaml" 2Gi 256Mi || failures=$((failures + 1))
render appliance-bind9-sized "$APPLIANCE" \
    --set dnsBind9.enabled=true \
    --set dnsBind9.memory.limit=8Gi --set dnsBind9.memory.request=1024Mi
bind9_mem "$OUT/appliance-bind9-sized.yaml" 8Gi 1024Mi || failures=$((failures + 1))
render appliance-bind9-override "$APPLIANCE" \
    --set dnsBind9.enabled=true \
    --set dnsBind9.memory.limit=8Gi --set dnsBind9.memory.request=1024Mi \
    --set dnsBind9.resources.limits.memory=6Gi
bind9_mem "$OUT/appliance-bind9-override.yaml" 6Gi 1024Mi || failures=$((failures + 1))

# #5968 — a probe value of 0 is rendered as 0, not replaced by the chart's
# default (``| default`` treats 0 as unset), so the delay can be turned off.
# Not through render(): a period of 0 is no budget to the startup-probe check.
echo "── DNS probe values of 0 are kept (appliance, #5968)"
probe_zero_args=(--set dnsBind9.enabled=true)
for probe in startupProbe readinessProbe; do
    for field in initialDelaySeconds periodSeconds failureThreshold timeoutSeconds; do
        probe_zero_args+=(--set "dns.$probe.$field=0")
    done
done
helm template appliance-probe-zero "$APPLIANCE" --kube-version "$K8S_VERSION" \
    "${probe_zero_args[@]}" > "$OUT/appliance-probe-zero.yaml" || failures=$((failures + 1))
python3 - "$OUT/appliance-probe-zero.yaml" <<'PYEOF' || failures=$((failures + 1))
import sys, yaml
fields = ("initialDelaySeconds", "periodSeconds", "failureThreshold", "timeoutSeconds")
seen = 0
for d in yaml.safe_load_all(open(sys.argv[1])):
    if d and d.get("kind") == "DaemonSet":
        for c in d["spec"]["template"]["spec"]["containers"]:
            if c["name"] != "dns-bind9":
                continue
            for probe in ("startupProbe", "readinessProbe"):
                got = {f: c[probe].get(f) for f in fields}
                if got != dict.fromkeys(fields, 0):
                    sys.exit(f"   FAIL: dns-bind9 {probe} set to 0 rendered as {got}")
            seen += 1
if not seen:
    sys.exit("   FAIL: no dns-bind9 container rendered")
print("   ok: startup and readiness probe values of 0 rendered as 0")
PYEOF

# #6101 — a 0 is rendered as 0 by the umbrella chart too, not replaced by the
# default. Not through render(): a zero budget or grace period is nobody's
# recommended posture.
echo "── values of 0 are kept (umbrella, #6101)"
cat > "$OUT/zero-values.yaml" <<'YAMLEOF'
beat: {fastRescheduleSeconds: 0}
worker: {terminationGracePeriodSeconds: 0}
migrate: {ttlSecondsAfterFinished: 0}
dnsAgents:
  enabled: true
  servers:
    - {name: none-down, replicas: 2, podDisruptionBudget: {enabled: true, maxUnavailable: 0}}
    - {name: all-down, replicas: 2, podDisruptionBudget: {enabled: true, minAvailable: 0}}
YAMLEOF
helm template zero "$UMBRELLA" --kube-version "$K8S_VERSION" -f "$OUT/zero-values.yaml" \
    > "$OUT/umbrella-zero.yaml" || failures=$((failures + 1))
python3 - "$OUT/umbrella-zero.yaml" <<'PYEOF' || failures=$((failures + 1))
import sys, yaml
got = {}
for d in yaml.safe_load_all(open(sys.argv[1])):
    if not d:
        continue
    kind, name, spec = d["kind"], d["metadata"]["name"], d.get("spec") or {}
    if kind == "Job" and "-migrate-" in name:
        got["migrate ttl"] = spec.get("ttlSecondsAfterFinished")
    if kind == "Deployment" and name.endswith("-worker"):
        got["worker grace"] = spec["template"]["spec"].get("terminationGracePeriodSeconds")
    if kind == "Deployment" and name.endswith("-beat"):
        got["beat tolerations"] = sorted(
            t["tolerationSeconds"]
            for t in spec["template"]["spec"]["tolerations"]
            if "tolerationSeconds" in t
        )
    if kind == "PodDisruptionBudget" and name.endswith(("none-down", "all-down")):
        key = "dns " + name.rsplit("-", 2)[-2] + "-down"
        got[key] = {k: v for k, v in spec.items() if k != "selector"}
want = {
    "migrate ttl": 0,
    "worker grace": 0,
    "beat tolerations": [0, 0],
    "dns none-down": {"maxUnavailable": 0},
    "dns all-down": {"minAvailable": 0},
}
if got != want:
    sys.exit(f"   FAIL: values set to 0 rendered as {got}, wanted {want}")
print("   ok: umbrella values of 0 rendered as 0")
PYEOF

# ... and a null or "" is the default. An empty ``maxUnavailable:`` is a budget
# that allows no eviction, so a node drain never ends.
echo "── empty values take the default (umbrella, #6101)"
cat > "$OUT/empty-values.yaml" <<'YAMLEOF'
beat: {fastRescheduleSeconds: ""}
worker: {terminationGracePeriodSeconds: ""}
migrate: {ttlSecondsAfterFinished: ""}
dnsAgents:
  enabled: true
  servers:
    - name: ns
      replicas: 2
      podDisruptionBudget: {enabled: true, maxUnavailable: null}
      startupProbe: {failureThreshold: null}
YAMLEOF
helm template empty "$UMBRELLA" --kube-version "$K8S_VERSION" -f "$OUT/empty-values.yaml" \
    > "$OUT/umbrella-empty.yaml" || failures=$((failures + 1))
python3 - "$OUT/umbrella-empty.yaml" <<'PYEOF' || failures=$((failures + 1))
import sys, yaml
got = {}
for d in yaml.safe_load_all(open(sys.argv[1])):
    if not d:
        continue
    kind, name, spec = d["kind"], d["metadata"]["name"], d.get("spec") or {}
    if kind == "Job" and "-migrate-" in name:
        got["migrate ttl"] = spec.get("ttlSecondsAfterFinished")
    if kind == "Deployment" and name.endswith("-worker"):
        got["worker grace"] = spec["template"]["spec"].get("terminationGracePeriodSeconds")
    if kind == "Deployment" and name.endswith("-beat"):
        got["beat tolerations"] = sorted(
            str(t["tolerationSeconds"])
            for t in spec["template"]["spec"]["tolerations"]
            if "tolerationSeconds" in t
        )
    if kind == "PodDisruptionBudget" and name.endswith("-ns"):
        got["pdb ns"] = spec.get("maxUnavailable")
    if kind == "StatefulSet" and name.endswith("-ns"):
        for c in spec["template"]["spec"]["containers"]:
            if "startupProbe" in c:
                got["startup"] = c["startupProbe"].get("failureThreshold")
want = {
    "migrate ttl": 600,
    "worker grace": 90,
    "beat tolerations": ["30", "30"],
    "pdb ns": 1,
    "startup": 360,
}
if got != want:
    sys.exit(f"   FAIL: empty values rendered as {got}, wanted {want}")
print("   ok: umbrella null and empty values rendered as the defaults")
PYEOF

# #992 — the two release shapes this chart is ACTUALLY installed as, on every
# appliance. Rendering the chart once (as everything above does) can never see
# the bug that shipped in #988: a cluster-scoped object rendered by both
# releases makes whichever install runs second fail whole with ``invalid
# ownership metadata``, and under k3s's helm-controller that is a job retrying
# forever rather than an error anyone sees.
#
#   bootstrap   firstboot writes it; supervisor + CNPG operator, roles off.
#               Owns the PriorityClasses (it installs first, and firstboot
#               re-renders it from the slot's baked chart on every boot).
#   supervisor  the supervisor writes it; every role on, supervisor off.
#
# The supervisor's flags are mirrored from ``_build_values`` in
# agent/supervisor/spatium_supervisor/service_lifecycle.py. That mirror is
# pinned from the other side by
# agent/supervisor/tests/test_role_chart_values.py, which asserts the Python
# emits exactly the priorityClasses block set here — so the two cannot drift
# without one of them failing.
render appliance-release-bootstrap "$APPLIANCE" \
    --set supervisor.enabled=true \
    --set cnpg.enabled=true \
    --set dnsBind9.enabled=false \
    --set dhcpKea.enabled=false \
    --set priorityClasses.create=true
render appliance-release-supervisor "$APPLIANCE" \
    --set supervisor.enabled=false \
    --set dnsBind9.enabled=true \
    --set dnsPowerdns.enabled=true \
    --set dnsTechnitium.enabled=true \
    --set dhcpKea.enabled=true \
    --set lookingGlass.enabled=true \
    --set agentLanding.enabled=false \
    --set priorityClasses.create=false \
    --set priorityClasses.external=true
echo "── cluster-scoped collision (appliance, two release shapes)"
python3 "$ROOT/.github/scripts/chart-cluster-scoped-collision.py" \
    bootstrap="$OUT/appliance-release-bootstrap.yaml" \
    supervisor="$OUT/appliance-release-supervisor.yaml" || failures=$((failures + 1))

# The guard in templates/priorityclasses.yaml must still FIRE for the
# combination it exists to catch: ``create: false`` with no ``external``
# assertion and workloads still naming a class. Offline there is no cluster
# to ask, so every named class reads as missing — which is exactly the
# render a fresh appliance must never be given. A guard nothing tests is a
# guard that stops working silently, and this one now has two ways to pass.
echo "── negative control: priorityClasses.create=false without external must fail"
neg_out="$(helm template neg "$APPLIANCE" --kube-version "$K8S_VERSION" \
    --set dnsBind9.enabled=true \
    --set priorityClasses.create=false 2>&1)" && neg_rc=0 || neg_rc=$?
# Grep the message, not just the exit code. ``helm template`` exits non-zero
# for a syntax error, a bad --set path or a missing dependency too, so an
# exit-code-only check would keep passing after the guard was deleted — the
# control would then be asserting that the chart is broken, which it would
# be, for a different reason.
if [ "$neg_rc" -ne 0 ] && printf '%s' "$neg_out" | grepq "priorityClasses.create is false"; then
    echo "   ok: render refused by the priorityClasses guard"
else
    echo "   FAIL: expected the priorityClasses guard to refuse this render (rc=$neg_rc)" >&2
    printf '%s\n' "$neg_out" | tail -5 >&2
    failures=$((failures + 1))
fi

POSTURE_ARGS=""
coverage "$APPLIANCE" "${APPLIANCE_ALL_ON[@]}"

# ── MetalLB wrapper chart ───────────────────────────────────────────────────
# #983 — this chart was rendered by NOTHING on a PR (the two blocks above name
# the other two charts explicitly), which is how its speaker and controller
# stayed BestEffort at priority 0 while every workload around them was ranked:
# no gate could see them. It ships ``metallb.enabled: false``, so the
# render that matters is the one with it on — the shape the supervisor
# applies the moment an operator sets a control-plane VIP.
METALLB_ALL_ON=(
    --set metallb.enabled=true
    --set metallb.ipPool.addresses[0]=10.0.0.20-10.0.0.30
    --set metallb.bgp.enabled=true
)
lint "$METALLB"
lint "$METALLB" "${METALLB_ALL_ON[@]}"
render metallb-defaults "$METALLB"
POSTURE_ARGS="--require-priority"
render metallb-all-on "$METALLB" "${METALLB_ALL_ON[@]}"
# #1103 — the webhooks must fail open, or the CRs in the same install are
# refused while the controller that serves the webhook is still starting.
# Only a live apiserver shows it; lint and template pass either way. MetalLB's
# one webhook configuration covers the BGP kinds too, so this render is the
# whole check; the BGP render's extra frr-k8s webhook is left at Fail on
# purpose (see the script's docstring).
python3 "$ROOT/.github/scripts/chart-webhooks-fail-open.py" "$OUT/metallb-all-on.yaml" --require \
    || failures=$((failures + 1))
# BGP mode (#566 D1) — the supervisor flips ``frrk8s.external`` on together
# with ``bgp.enabled`` the moment a peer is configured, so this shape reaches
# real appliances and has to be rendered. The two frr-k8s workloads are
# exempted from the seccomp check ONLY: the frr-k8s chart (its own dependency
# since #2245) exposes no pod-securityContext knob, so no values override can
# supply a profile.
# Exempting them by name is strictly better than not rendering the chart,
# which is how their missing priority class and BestEffort QoS survived #965.
# frr-k8s >= 0.0.23 does carry a resources knob for its four ``cp-*`` init
# containers (#3208 exempted the 0.0.21 chart, which had none), so no
# init-resources exemption is needed here any more.
POSTURE_ARGS="--require-priority --allow-no-seccomp frr-k8s,frr-k8s-statuscleaner"
# One peer, because the API refuses BGP mode without one: without it this
# render held no BGPPeer at all, so the CR every BGP appliance carries was
# never schema-checked.
METALLB_BGP=(
    --set metallb.frrk8s.external=true
    --set metallb.bgp.peers[0].myASN=64512
    --set metallb.bgp.peers[0].peerASN=64513
    --set metallb.bgp.peers[0].peerAddress=10.0.0.1
)
render metallb-bgp "$METALLB" "${METALLB_ALL_ON[@]}" "${METALLB_BGP[@]}"
# #2245 — the frr-k8s status cleaner is a hostNetwork single-replica Deployment
# that binds the webhook port, so a surge rollout never schedules on one node
# and ``helm upgrade --wait`` times out. --retire-first fails closed if the
# render has no status cleaner. The negative control turns exactly the
# status cleaner's ``maxSurge: 0`` into a surge (a ``/a/,/b/d`` range would
# re-open at the next Deployment's ``strategy:`` and eat the rest of the
# render), and runs WITHOUT --retire-first, so the refusal has to come from
# the hostNetwork rule itself rather than from the component allowlist.
echo "── frr-k8s status cleaner retires first (metallb, #2245)"
python3 "$ROOT/.github/scripts/chart-rollout-strategy.py" --retire-first statuscleaner \
    "$OUT/metallb-bgp.yaml" || failures=$((failures + 1))
sed 's/^      maxSurge: 0$/      maxSurge: 1/' "$OUT/metallb-bgp.yaml" \
    > "$OUT/neg-statuscleaner-strategy.yaml"
if [ "$(grep -c '^kind: ' "$OUT/neg-statuscleaner-strategy.yaml")" != \
    "$(grep -c '^kind: ' "$OUT/metallb-bgp.yaml")" ] \
    || cmp -s "$OUT/metallb-bgp.yaml" "$OUT/neg-statuscleaner-strategy.yaml"; then
    echo "   FAIL: the negative control did not change only the status cleaner's strategy" >&2
    failures=$((failures + 1))
elif neg_out="$(python3 "$ROOT/.github/scripts/chart-rollout-strategy.py" \
    "$OUT/neg-statuscleaner-strategy.yaml" 2>&1)"; then
    echo "   FAIL: chart-rollout-strategy.py accepted a hostNetwork status cleaner that surges" >&2
    failures=$((failures + 1))
elif grep -q 'statuscleaner: a hostNetwork Deployment' <<<"$neg_out"; then
    echo "   ok: refused a hostNetwork status cleaner that surges"
else
    echo "   FAIL: the status cleaner was refused, but not by the hostNetwork rule:" >&2
    echo "$neg_out" >&2
    failures=$((failures + 1))
fi
POSTURE_ARGS=""
coverage "$METALLB" "${METALLB_ALL_ON[@]}" "${METALLB_BGP[@]}"

# ── Raw manifests ───────────────────────────────────────────────────────────
# Not rendered by helm, so the per-render guard above never sees them.
echo "── no external Kea HA port (raw k8s/dhcp manifests)"
python3 "$ROOT/.github/scripts/chart-no-external-kea-ha.py" "$ROOT"/k8s/dhcp/*.yaml \
    || failures=$((failures + 1))
echo "── BIND9 memory limit (raw k8s/dns manifest, #1725)"
python3 "$ROOT/.github/scripts/chart-dns-memory-limit.py" --require \
    "$ROOT/k8s/dns/bind9-statefulset.yaml" || failures=$((failures + 1))

# #1589 — the DHCP agent's readiness probe must test the Kea control
# socket, not the HA listener, in the umbrella chart's render (the
# posture render is the one that names a DHCP server) and in the raw
# manifests alike. --require so a render that stops exercising the
# template fails instead of passing vacuously.
echo "── DHCP agent readiness probes the Kea control socket (#1589)"
python3 "$ROOT/.github/scripts/chart-dhcp-readiness.py" \
    --require --require-kea-socket \
    "$OUT/umbrella-posture.yaml" "$ROOT/k8s/dhcp/kea-statefulset.yaml" \
    || failures=$((failures + 1))

# #5596 — a DNS agent image older than the chart has no spatium-dns-ready, and
# an exec probe on a missing file never passes. Every probe that execs it must
# test for it first and fall back to the previous .ready + dig check; the
# appliance render must carry the same, for startup and readiness alike.
echo "── DNS probes fall back when spatium-dns-ready is missing (#5596)"
for f in "$OUT/umbrella-posture.yaml" "$OUT/appliance-all-on.yaml"; do
    total="$(grep -c 'command:.*spatium-dns-ready' "$f" || true)"
    guarded="$(grep -c 'if \[ -x /usr/local/bin/spatium-dns-ready \]; then exec /usr/local/bin/spatium-dns-ready' "$f" || true)"
    if [ "$total" -eq 0 ] || [ "$total" -ne "$guarded" ]; then
        echo "   FAIL: $f: $total spatium-dns-ready probe commands, $guarded guarded by an -x fallback" >&2
        failures=$((failures + 1))
    fi
done

# The guard must still FIRE on the probe shape it exists to catch.
# Grep the message, not just the exit code (same reasoning as the
# priorityClasses negative control above).
echo "── negative control: tcpSocket readiness on the Kea HA port must fail"
cat > "$OUT/neg-dhcp-readiness.yaml" <<'EOF'
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: dhcp-kea-dhcp1
  labels:
    app.kubernetes.io/name: spatium-dhcp
spec:
  template:
    metadata:
      labels:
        app.kubernetes.io/name: spatium-dhcp
    spec:
      containers:
        - name: dhcp
          readinessProbe:
            tcpSocket: { port: 8000 }
EOF
neg_out="$(python3 "$ROOT/.github/scripts/chart-dhcp-readiness.py" \
    --require-kea-socket "$OUT/neg-dhcp-readiness.yaml" 2>&1)" && neg_rc=0 || neg_rc=$?
if [ "$neg_rc" -ne 0 ] && printf '%s' "$neg_out" | grepq "HA peer listener"; then
    echo "   ok: tcpSocket readiness on port 8000 refused by the #1589 guard"
else
    echo "   FAIL: expected the #1589 readiness guard to refuse a tcpSocket probe on port 8000 (rc=$neg_rc)" >&2
    printf '%s\n' "$neg_out" | tail -5 >&2
    failures=$((failures + 1))
fi

# #3208 — an init container without resources must fail the pod-posture gate.
# Grep the message, not just the exit code: a bare non-zero could come from
# anything.
echo "── negative control: an init container without resources must fail (#3208)"
cat > "$OUT/neg-init-resources.yaml" <<'YAML'
apiVersion: apps/v1
kind: Deployment
metadata:
  name: neg-init
spec:
  template:
    spec:
      securityContext:
        seccompProfile: { type: RuntimeDefault }
      initContainers:
        - name: wait-for-thing
          image: busybox
      containers:
        - name: main
          image: busybox
YAML
neg_out="$(python3 "$ROOT/.github/scripts/chart-pod-posture.py" "$OUT/neg-init-resources.yaml" 2>&1)" && neg_rc=0 || neg_rc=$?
if [ "$neg_rc" -ne 0 ] && printf '%s' "$neg_out" | grepq "init container wait-for-thing has no resources"; then
    echo "   ok: resource-less init container refused by the #3208 guard"
else
    echo "   FAIL: expected the pod-posture gate to refuse an init container without resources (rc=$neg_rc)" >&2
    printf '%s\n' "$neg_out" | tail -5 >&2
    failures=$((failures + 1))
fi

# #3204-#3209 — the single-instance k8s placement + naming fixes. One render
# carries every new value so kubeconform checks it (the CNPG Cluster's
# spec.affinity.nodeAffinity included), then grep assertions on the shapes.
UMBRELLA_PLACEMENT=(
    --set postgresql.kind=cnpg --set postgresql.cnpg.instances=1
    --set-json 'postgresql.affinity={"nodeAffinity":{"preferredDuringSchedulingIgnoredDuringExecution":[{"weight":100,"preference":{"matchExpressions":[{"key":"kubernetes.io/hostname","operator":"In","values":["node-a"]}]}}]}}'
    --set-json 'api.affinity={"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"pool","operator":"In","values":["cp"]}]}]}},"podAntiAffinity":{"preferredDuringSchedulingIgnoredDuringExecution":[{"weight":100,"podAffinityTerm":{"labelSelector":{"matchLabels":{"app.kubernetes.io/component":"api"}},"topologyKey":"kubernetes.io/hostname"}}]}}'
    --set dnsAgents.enabled=true --set dnsAgents.agentKey.value=x
    --set dnsAgents.prefixWithFullname=true --set dnsAgents.storageClass=slow
    --set-json 'dnsAgents.servers=[{"name":"ns1","storageClass":"fast","affinity":{"nodeAffinity":{"preferredDuringSchedulingIgnoredDuringExecution":[{"weight":50,"preference":{"matchExpressions":[{"key":"zone","operator":"In","values":["a"]}]}}]}}},{"name":"a-very-long-server-name-number-one-xx1"},{"name":"a-very-long-server-name-number-one-xx2"}]'
    --set dhcpAgents.enabled=true --set dhcpAgents.agentKey.value=x --set dhcpAgents.prefixWithFullname=true
    --set-json 'dhcpAgents.servers=[{"name":"d1","nodeSelector":{"pool":"edge"},"tolerations":[{"key":"edge","operator":"Exists"}]}]'
)
render umbrella-placement "$UMBRELLA" "${UMBRELLA_PLACEMENT[@]}"
python3 - "$OUT/umbrella-placement.yaml" <<'PY' || failures=$((failures + 1))
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
bad = []
cl = next(d for d in docs if d["kind"] == "Cluster")
if cl["spec"].get("enablePDB") is not False:
    bad.append("#3204: one CNPG instance with enablePDB unset must render enablePDB: false")
if "preferredDuringSchedulingIgnoredDuringExecution" not in (cl["spec"]["affinity"].get("nodeAffinity") or {}):
    bad.append("#3205: postgresql.affinity.nodeAffinity missing from the Cluster's spec.affinity")
job = next(d for d in docs if d["kind"] == "Job" and "-migrate-" in d["metadata"]["name"])
aff = job["spec"]["template"]["spec"].get("affinity") or {}
if "nodeAffinity" not in aff:
    bad.append("#3207: the migrate Job did not follow api.affinity.nodeAffinity")
if "podAntiAffinity" in aff or "podAffinity" in aff:
    bad.append("#3207: the migrate Job copied the api's pod (anti-)affinity, which keeps it off the api's nodes")
sts = {d["metadata"]["name"]: d for d in docs if d["kind"] == "StatefulSet"
       and d["spec"]["template"]["metadata"]["labels"].get("app.kubernetes.io/component") in ("dns-agent", "dhcp-agent")}
names = sorted(sts)
if len(names) != 4:
    bad.append(f"#3209: expected 4 distinct agent StatefulSets, got {names}")
for n, d in sts.items():
    if len(n) > 52:
        bad.append(f"#3209: agent name {n} is {len(n)} > 52 characters")
    if not n.startswith("umbrella-placement-spatiumddi-"):
        bad.append(f"#3209: agent name {n} is not prefixed with the release fullname")
    spec = d["spec"]["template"]["spec"]
    if d["spec"]["serviceName"] != n + "-headless":
        bad.append(f"#3209: {n} serviceName {d['spec']['serviceName']}")
    if "podAntiAffinity" not in spec.get("affinity", {}):
        bad.append(f"#3206: {n} lost the chart's one-per-node anti-affinity")
    want = "fast" if n.endswith("-ns1") else ("slow" if "dns" in n else None)
    for c in d["spec"]["volumeClaimTemplates"]:
        if c["spec"].get("storageClassName") != want:
            bad.append(f"#3206: {n} claim {c['metadata']['name']} storageClassName {c['spec'].get('storageClassName')} != {want}")
    if n.endswith("-ns1") and "nodeAffinity" not in spec["affinity"]:
        bad.append(f"#3206: {n} lost its own nodeAffinity")
    if "dhcp" in n and (spec.get("nodeSelector") != {"pool": "edge"} or not spec.get("tolerations")):
        bad.append(f"#3206: {n} did not carry its nodeSelector / tolerations")
svcs = [d["metadata"]["name"] for d in docs if d["kind"] == "Service"]
if len(svcs) != len(set(svcs)):
    bad.append(f"#3209: duplicate Service names {svcs}")
for b in bad:
    print("   FAIL:", b, file=sys.stderr)
if not bad:
    print("   ok: #3204-#3209 placement / naming shapes")
sys.exit(1 if bad else 0)
PY
for case in "1:false:unset" "1:true:true" "1:false:false" "3:true:unset" "3:true:true" "3:false:false"; do
    IFS=: read -r inst want set <<<"$case"
    args=(--set postgresql.kind=cnpg --set "postgresql.cnpg.instances=$inst")
    [ "$set" = unset ] || args+=(--set "postgresql.cnpg.enablePDB=$set")
    got="$(helm template pdb "$UMBRELLA" --kube-version "$K8S_VERSION" "${args[@]}" | sed -n 's/^  enablePDB: //p')"
    if [ "$got" = "$want" ]; then
        echo "   ok: #3204 instances=$inst enablePDB=$set renders $got"
    else
        echo "   FAIL: #3204 instances=$inst enablePDB=$set rendered '$got', want $want" >&2
        failures=$((failures + 1))
    fi
done
# #1250 — PodDisruptionBudgets + backend container securityContexts.
# PDBs must be maxUnavailable (a minAvailable one blocks drains on a one-pod
# workload, #3204) and absent while a workload cannot have two pods.
echo "── PDBs and container securityContexts (#1250)"
pdb_check() { # label expected-"kind:name,..." [helm args...]
    local label="$1" want="$2"; shift 2
    local out got
    out="$(helm template pdb "$UMBRELLA" --kube-version "$K8S_VERSION" "$@")" || {
        echo "   FAIL: #1250 $label did not render" >&2; failures=$((failures + 1)); return; }
    got="$(printf '%s' "$out" | python3 -c '
import sys, yaml
names = []
for d in yaml.safe_load_all(sys.stdin):
    if d and d.get("kind") == "PodDisruptionBudget":
        sp = d["spec"]
        if "minAvailable" in sp or "maxUnavailable" not in sp:
            print("BAD:" + d["metadata"]["name"]); sys.exit(0)
        names.append(d["metadata"]["name"].rsplit("-", 1)[-1])
print(",".join(sorted(names)))')"
    if [ "$got" = "$want" ]; then
        echo "   ok: #1250 $label PDBs [$got]"
    else
        echo "   FAIL: #1250 $label rendered PDBs '$got', want '$want'" >&2; failures=$((failures + 1))
    fi
}
pdb_check "defaults (2 replicas each)" "api,frontend,worker"
pdb_check "one replica everywhere" "" --set api.autoscaling.enabled=false --set api.replicas=1 \
    --set worker.replicas=1 --set frontend.replicas=1
pdb_check "worker opted out" "api,frontend" --set worker.podDisruptionBudget.enabled=false
pdb_check "api scales from 1 under the HPA" "frontend,worker" --set api.autoscaling.minReplicas=1
for plat in kubernetes openshift; do
    helm template sc "$UMBRELLA" --kube-version "$K8S_VERSION" --set global.platform=$plat \
        --set worker.netRawCapability=true > "$OUT/umbrella-sc-$plat.yaml" || failures=$((failures + 1))
    python3 - "$OUT/umbrella-sc-$plat.yaml" $plat <<'PY' || failures=$((failures + 1))
import sys, yaml
plat = sys.argv[2]
bad = []
for d in yaml.safe_load_all(open(sys.argv[1])):
    if not d or d.get("kind") not in ("Deployment", "Job"):
        continue
    name = d["metadata"]["name"]
    for c in d["spec"]["template"]["spec"]["containers"]:
        sc = c.get("securityContext") or {}
        caps = sc.get("capabilities") or {}
        if name.endswith(("-beat", "-migrate")) or "migrate" in name:
            if not (sc.get("runAsNonRoot") and sc.get("allowPrivilegeEscalation") is False
                    and caps.get("drop") == ["ALL"]):
                bad.append(f"{plat}: {name} is not fully hardened: {sc}")
        elif name.endswith(("-api", "-worker")):
            if plat == "kubernetes":
                if not sc.get("runAsNonRoot") or sc.get("runAsUser") != 1000:
                    bad.append(f"{plat}: {name} lacks runAsNonRoot/runAsUser 1000: {sc}")
                # no_new_privs would disable the nmap/tcpdump file capabilities
                if sc.get("allowPrivilegeEscalation") is False or "ALL" in (caps.get("drop") or []):
                    bad.append(f"{plat}: {name} breaks the file capabilities: {sc}")
                if "NET_RAW" in (caps.get("drop") or []) or "NET_BIND_SERVICE" in (caps.get("drop") or []):
                    bad.append(f"{plat}: {name} drops a capability nmap/tcpdump need")
                if name.endswith("-api") and caps.get("add"):
                    bad.append(f"{plat}: api adds capabilities {caps}")
                if name.endswith("-worker") and caps.get("add") != ["NET_RAW"]:
                    bad.append(f"{plat}: worker lost its opt-in NET_RAW (#3952): {caps}")
            else:
                if "runAsUser" in sc or "runAsGroup" in sc:
                    bad.append(f"{plat}: {name} pins a uid the restricted SCC refuses")
        if plat == "openshift" and ("runAsUser" in sc or "runAsGroup" in sc):
            bad.append(f"{plat}: {name} pins a uid the restricted SCC refuses")
for b in bad:
    print("   FAIL: #1250", b, file=sys.stderr)
if not bad:
    print(f"   ok: #1250 container securityContexts ({plat})")
sys.exit(1 if bad else 0)
PY
done
neg3209() { # label expected-message [helm args...]
    local label="$1" msg="$2"; shift 2
    local rel="${REL:-neg}"
    if out="$(helm template "$rel" "$UMBRELLA" --kube-version "$K8S_VERSION" \
            --set dnsAgents.enabled=true --set dnsAgents.agentKey.value=x "$@" 2>&1)"; then
        echo "   FAIL: #3209 $label rendered" >&2; failures=$((failures + 1))
    elif printf '%s' "$out" | grepq "$msg"; then
        echo "   ok: #3209 $label refused"
    else
        echo "   FAIL: #3209 $label failed for another reason:" >&2
        printf '%s\n' "$out" | tail -3 >&2; failures=$((failures + 1))
    fi
}
echo "── negative controls: agent object names (#3209)"
neg3209 "two servers with one name" "server names must be unique" \
    --set-json 'dnsAgents.servers=[{"name":"ns1"},{"name":"ns1"}]'
neg3209 "servers ns1 and ns1-headless (unprefixed)" "server names must be unique" \
    --set-json 'dnsAgents.servers=[{"name":"ns1"},{"name":"ns1-headless"}]'
neg3209 "servers ns1 and ns1-headless (prefixed)" "server names must be unique" \
    --set dnsAgents.prefixWithFullname=true \
    --set-json 'dnsAgents.servers=[{"name":"ns1"},{"name":"ns1-headless"}]'
neg3209 "DHCP servers a and a-headless" "server names must be unique" \
    --set dhcpAgents.enabled=true --set dhcpAgents.agentKey.value=x \
    --set-json 'dhcpAgents.servers=[{"name":"a"},{"name":"a-headless"}]'
REL=1dev neg3209 "a prefixed name starting with a digit" "must start with a lowercase letter" \
    --set dnsAgents.prefixWithFullname=true --set-json 'dnsAgents.servers=[{"name":"ns1"}]'

# #3206 follow-up — adopting storageClass on a live StatefulSet is refused by
# helm via `lookup`, which is empty without a cluster. So here we can only pin
# the half that must never regress: with no cluster (helm template, Argo CD)
# setting a class renders, and NOTES carries the static pointer only then.
echo "── storageClass adoption: renders without a cluster, NOTES pointer (#3206)"
# NOTES.txt is not a manifest, so `helm template --show-only` cannot select it;
# a client-side dry-run install needs no cluster and prints it.
sc_notes() { helm install sc "$UMBRELLA" --dry-run=client "$@" 2>&1 | sed -n '/^NOTES:/,$p'; }
if ! helm template sc "$UMBRELLA" --kube-version "$K8S_VERSION" --set dnsAgents.enabled=true \
        --set dnsAgents.agentKey.value=x --set dnsAgents.storageClass=slow --set dhcpAgents.enabled=true \
        --set dhcpAgents.storageClass=slow >/dev/null 2>/tmp/sc-render.err; then
    echo "   FAIL: #3206 storageClass set did not render without a cluster:" >&2
    tail -3 /tmp/sc-render.err >&2; failures=$((failures + 1))
elif ! sc_out="$(sc_notes --set dnsAgents.enabled=true --set dnsAgents.agentKey.value=x --set dnsAgents.storageClass=slow)" \
        || ! printf '%s' "$sc_out" | grepq "Adopting storageClass on an existing install"; then
    echo "   FAIL: #3206 NOTES lacks the storageClass pointer when one is set" >&2; failures=$((failures + 1))
elif sc_out="$(sc_notes --set dnsAgents.enabled=true --set dnsAgents.agentKey.value=x)" \
        && printf '%s' "$sc_out" | grepq "Adopting storageClass"; then
    echo "   FAIL: #3206 NOTES shows the storageClass pointer with none set" >&2; failures=$((failures + 1))
else
    echo "   ok: #3206 storageClass renders offline; NOTES pointer only when set"
fi

# #4663 — NOTES.txt described Bitnami-managed Postgres on every release. It
# must name the Postgres the release uses, and the Secret holding its password.
echo "── NOTES names the configured Postgres kind (#4663)"
pn_ok=1
pn_out="$(sc_notes --set postgresql.kind=cnpg)"
printf '%s' "$pn_out" | grepq "CloudNativePG" || pn_ok=0
printf '%s' "$pn_out" | grepq -i "bitnami" && pn_ok=0
pn_out="$(sc_notes)"
printf '%s' "$pn_out" | grepq "in-chart StatefulSet" || pn_ok=0
printf '%s' "$pn_out" | grepq -i "bitnami" && pn_ok=0
pn_out="$(sc_notes --set postgresql.enabled=false --set externalDatabase.host=db.example \
    --set externalDatabase.existingSecret=extdb)"
printf '%s' "$pn_out" | grepq "external database db.example" || pn_ok=0
printf '%s' "$pn_out" | grepq "secret extdb " || pn_ok=0
if [ "$pn_ok" = 1 ]; then
    echo "   ok: #4663 NOTES matches cnpg / standalone / external"
else
    echo "   FAIL: #4663 NOTES does not describe the configured Postgres kind" >&2
    failures=$((failures + 1))
fi

# #1550 — no render above sets frontend.controlPlaneVIP, so the
# frontend's LoadBalancer shape is exercised here, together with the
# appliance all-on render (DNS VIPs + DHCP relay VIP). --require so
# either side silently dropping its VIP Service fails the gate.
echo "── MetalLB VIP Services allocate no NodePorts (#1550)"
if helm template umbrella-vip "$UMBRELLA" --kube-version "$K8S_VERSION" \
        --set frontend.controlPlaneVIP=10.0.0.10 > "$OUT/umbrella-vip.yaml"; then
    python3 "$ROOT/.github/scripts/chart-vip-nodeports.py" --require \
        "$OUT/umbrella-vip.yaml" "$OUT/appliance-all-on.yaml" \
        || failures=$((failures + 1))
else
    echo "   FAIL: umbrella chart did not render with frontend.controlPlaneVIP set" >&2
    failures=$((failures + 1))
fi

echo "── negative control: a VIP LoadBalancer allocating NodePorts must fail"
cat > "$OUT/neg-vip-nodeports.yaml" <<'EOF'
apiVersion: v1
kind: Service
metadata:
  name: dns-bind9
spec:
  type: LoadBalancer
  ports:
    - name: dns-udp
      port: 53
      protocol: UDP
EOF
neg_out="$(python3 "$ROOT/.github/scripts/chart-vip-nodeports.py" \
    "$OUT/neg-vip-nodeports.yaml" 2>&1)" && neg_rc=0 || neg_rc=$?
if [ "$neg_rc" -ne 0 ] && printf '%s' "$neg_out" | grepq "allocateLoadBalancerNodePorts"; then
    echo "   ok: VIP LoadBalancer without allocateLoadBalancerNodePorts: false refused by the #1550 guard"
else
    echo "   FAIL: expected the #1550 guard to refuse a VIP LoadBalancer allocating NodePorts (rc=$neg_rc)" >&2
    printf '%s\n' "$neg_out" | tail -5 >&2
    failures=$((failures + 1))
fi

# #1547 — the raw manifests must point at Services that exist (or
# that CNPG creates): postgres-rw, the `api` Service, sentinel://
# Redis URLs and a redis-sentinel Service.
echo "── raw k8s/ manifests point at Services that exist (#1547)"
python3 "$ROOT/.github/scripts/chart-raw-k8s-refs.py" "$ROOT/k8s" \
    || failures=$((failures + 1))
python3 "$ROOT/.github/scripts/chart-celery-sentinels.py" \
    "$ROOT/k8s/base/api.yaml" "$ROOT/k8s/base/worker.yaml" || failures=$((failures + 1))

echo "── negative control: a DATABASE_URL host CNPG never creates must fail"
cp -r "$ROOT/k8s" "$OUT/neg-k8s"
sed -i 's/@postgres-rw:/@postgres-primary:/' "$OUT/neg-k8s/base/configmap.yaml"
neg_out="$(python3 "$ROOT/.github/scripts/chart-raw-k8s-refs.py" \
    "$OUT/neg-k8s" 2>&1)" && neg_rc=0 || neg_rc=$?
if [ "$neg_rc" -ne 0 ] && printf '%s' "$neg_out" | grepq "postgres-primary"; then
    echo "   ok: DATABASE_URL at postgres-primary refused by the #1547 guard"
else
    echo "   FAIL: expected the #1547 guard to refuse a postgres-primary DATABASE_URL (rc=$neg_rc)" >&2
    printf '%s\n' "$neg_out" | tail -5 >&2
    failures=$((failures + 1))
fi

# #5111 — dedicated passes: the appliance's value-supplied keys render required
# refs + kept Secrets; a render with no cluster and no key renders optional refs;
# negative controls flip each half and must be refused.
echo "── agent keys (#5111)"
python3 "$ROOT/.github/scripts/chart-agent-keys.py" --require "$OUT/umbrella-shared-env.yaml" \
    || failures=$((failures + 1))
helm template ak-none "$UMBRELLA" --kube-version "$K8S_VERSION" > "$OUT/umbrella-agent-keys-none.yaml"
python3 "$ROOT/.github/scripts/chart-agent-keys.py" --require "$OUT/umbrella-agent-keys-none.yaml" \
    || failures=$((failures + 1))
grep -c 'optional: true' "$OUT/umbrella-agent-keys-none.yaml" >/dev/null || failures=$((failures + 1))
for neg in "s/^\( *\)key: SPATIUM_AGENT_KEY$/&\n\1optional: true/" \
           "/helm.sh\/resource-policy/d"; do
    sed "$neg" "$OUT/umbrella-shared-env.yaml" > "$OUT/neg-agent-keys.yaml"
    if python3 "$ROOT/.github/scripts/chart-agent-keys.py" "$OUT/neg-agent-keys.yaml" >/dev/null 2>&1; then
        echo "   FAIL: chart-agent-keys.py accepted a render altered by: $neg" >&2
        failures=$((failures + 1))
    else
        echo "   ok: refused a render altered by: $neg"
    fi
done

# #5763: dedicated passes. The appliance's api renders at one replica and at
# three must both drain (the pod template does not change with the node count),
# and a render whose api has no preStop, whose tls-proxy sleeps as long as the
# api, or whose grace does not count the api's sleep must be refused.
echo "── api drain at 1 and 3 replicas (umbrella, #5763)"
python3 "$ROOT/.github/scripts/chart-api-drain.py" --require \
    "$OUT/umbrella-appliance-cp-1.yaml" "$OUT/umbrella-appliance-cp-3.yaml" \
    || failures=$((failures + 1))
for neg in 's/command: \["sleep", "7"\]/command: ["true"]/' \
           's/command: \["sleep", "5"\]/command: ["sleep", "7"]/' \
           's/terminationGracePeriodSeconds: 35$/terminationGracePeriodSeconds: 30/'; do
    sed "$neg" "$OUT/umbrella-appliance-cp-3.yaml" > "$OUT/neg-api-drain.yaml"
    if python3 "$ROOT/.github/scripts/chart-api-drain.py" "$OUT/neg-api-drain.yaml" >/dev/null 2>&1; then
        echo "   FAIL: chart-api-drain.py accepted a render altered by: $neg" >&2
        failures=$((failures + 1))
    else
        echo "   ok: refused a render altered by: $neg"
    fi
done

# #7181: ``helm upgrade --reuse-values`` renders this chart with the defaults of
# the chart the release was installed from, so every table a newer chart added is
# missing. Rendered with the values.yaml of older releases in the place of the
# chart's own: at their defaults, with agents and an Ingress, and as a cluster.
echo "── helm upgrade --reuse-values from an older chart (#7181)"
for old in "$ROOT"/.github/scripts/chart-old-values/*.yaml; do
    rm -rf "$OUT/old-values-chart"
    cp -r "$UMBRELLA" "$OUT/old-values-chart"
    cp "$old" "$OUT/old-values-chart/values.yaml"
    for shape in defaults agents ha; do
        case "$shape" in
            defaults) args=() ;;
            agents) args=(--set ingress.enabled=true
                --set dnsAgents.enabled=true --set "dnsAgents.servers[0].name=ns1"
                --set dhcpAgents.enabled=true --set "dhcpAgents.servers[0].name=dhcp1") ;;
            ha) args=("${UMBRELLA_HA[@]}") ;;
        esac
        if helm template old "$OUT/old-values-chart" --is-upgrade --kube-version "$K8S_VERSION" \
            ${args[@]+"${args[@]}"} > /dev/null 2> "$OUT/old-values.err"; then
            echo "   ok: the values of $(basename "$old" .yaml), $shape"
        else
            echo "   FAIL: the values of $(basename "$old" .yaml), $shape:" >&2
            cat "$OUT/old-values.err" >&2
            failures=$((failures + 1))
        fi
    done
done
rm -rf "$OUT/old-values-chart"

# #6289: the raw manifests carry the startup probe too, and the value behaves:
# an override reaches the api and the mirror, a values set without the key
# (``--reuse-values`` from an older release) still gets it, and
# ``enabled: false`` leaves it out.
echo "── api startup probe (#6289)"
python3 "$ROOT/.github/scripts/chart-api-startup-probe.py" --require \
    "$ROOT/k8s/base/api.yaml" "$OUT/umbrella-all-on.yaml" || failures=$((failures + 1))
for case in "api.probes.startup=null|2|120" \
            "api.probes.startup.failureThreshold=240|2|240" \
            "api.probes.startup.enabled=false|0|-" \
            "slotImageMirror.probes.startup.enabled=false|1|120"; do
    IFS='|' read -r setting want threshold <<<"$case"
    helm template probe "$UMBRELLA" --set slotImageMirror.enabled=true --set "$setting" \
        > "$OUT/api-startup-probe.yaml"
    if python3 - "$OUT/api-startup-probe.yaml" "$want" "$threshold" <<'PYEOF'
import sys, yaml
want, threshold = int(sys.argv[2]), sys.argv[3]
found = [
    c["startupProbe"]["failureThreshold"]
    for d in yaml.safe_load_all(open(sys.argv[1]))
    if d and d.get("kind") == "Deployment"
    for c in d["spec"]["template"]["spec"]["containers"]
    if c["name"] in ("api", "slot-image-mirror") and "startupProbe" in c
]
sys.exit(0 if len(found) == want and all(str(f) == threshold for f in found) else 1)
PYEOF
    then
        echo "   ok: $setting"
    else
        echo "   FAIL: $setting did not render $want startup probe(s) at $threshold" >&2
        failures=$((failures + 1))
    fi
done

if [ "$failures" -ne 0 ]; then
    echo "charts: $failures gate(s) failed" >&2
    exit 1
fi
echo "charts: all gates passed (renders in $OUT)"
