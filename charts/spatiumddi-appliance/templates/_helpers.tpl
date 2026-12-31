{{/*
  Shared helpers for the spatiumddi-appliance chart (issue #183 Phase 2).
*/}}

{{/* Chart-level name + fullname helpers. The Helm convention is to
     prefix all rendered resources with the release name + chart name
     so two installs can coexist; on a single-node appliance both are
     fixed by the supervisor, but we keep the helper for symmetry
     with the existing charts/spatiumddi/ chart. */}}
{{- define "spatiumddi-appliance.name" -}}
{{- default "spatiumddi-appliance" .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "spatiumddi-appliance.fullname" -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "spatiumddi-appliance.labels" -}}
app.kubernetes.io/name: {{ include "spatiumddi-appliance.name" . }}
{{ include "spatiumddi-appliance.podLabels" . }}
{{- end -}}

{{/* Pod-template labels: everything in .labels EXCEPT app.kubernetes.io/name,
     which every pod template sets to its own workload name (dns-bind9,
     dhcp-kea, ...) so the selector matches. Including .labels there too
     emitted the key twice in one map — YAML that yaml.v2 resolves last-wins
     (which is why the live pods were always labelled correctly) but that a
     strict decoder rejects outright: kubeconform, and kubectl's
     --validate=strict. Found by the #966 render gate on the first run. */}}
{{- define "spatiumddi-appliance.podLabels" -}}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: spatiumddi
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}

{{/* Image-resolution helper. Air-gap forces pullPolicy: Never; the
     bytes live in containerd's content store already (preloaded at
     by k3s from /var/lib/rancher/k3s/agent/images/*.tar.zst). */}}
{{- define "spatiumddi-appliance.imageRef" -}}
{{- $repo := required "image.repository required" .repository -}}
{{- $tag := default $.global.imageTag .tag -}}
{{- printf "%s:%s" $repo $tag -}}
{{- end -}}

{{/*
#983 — pod-level seccomp profile, shared by every workload this chart
renders. Mirrors ``spatiumddi.seccompProfileType`` in the umbrella chart;
duplicated rather than shared because Helm named templates are per-chart
and the appliance chart is not a subchart of the umbrella.

Kubernetes runs a container ``Unconfined`` unless a profile is asked for,
while docker-compose applies the runtime's default profile to every
service — so without this the appliance runs the SAME images with fewer
syscall restrictions than a Compose install. ``RuntimeDefault`` under
containerd is the same profile family Compose gets from Docker.

Returns the bare type string, or nothing when disabled.
*/}}
{{- define "spatiumddi-appliance.seccompProfileType" -}}
{{- $t := default "" (.Values.global).seccompProfile -}}
{{- if and $t (not (has $t (list "RuntimeDefault" "Unconfined"))) -}}
{{- fail (printf "global.seccompProfile must be \"RuntimeDefault\", \"Unconfined\" or \"\" — got %q. Localhost profiles need a localhostProfile path this chart cannot place on the node." $t) -}}
{{- end -}}
{{- $t -}}
{{- end -}}


{{/*
#6516: how many nodes are gone, that is not Ready for 5 minutes. A reboot is over
before that. The DaemonSet controller counts the pod of such a node as the one a
rolling update may do without, so the pods of the nodes that are left would never
be replaced.

#6607: with ``image``, a node that does not have it counts as well. Its new pod
cannot start, and would be that one in the same way.

``spatiumddi.copiesWithoutNode`` in the umbrella chart reads a node the same way.
``nodes`` stands in for the lookup in .github/scripts/charts-render-check.sh.
*/}}
{{- define "spatiumddi-appliance.nodesGone" -}}
{{- $nodes := default (get (default (dict) (lookup "v1" "Node" "" "")) "items") .nodes -}}
{{- $image := default "" .image -}}
{{- $gone := 0 -}}
{{- range $node := default (list) $nodes -}}
  {{- $without := false -}}
  {{- range $cond := default (list) (dig "status" "conditions" (list) $node) -}}
    {{- if and (eq (toString $cond.type) "Ready") (ne (toString $cond.status) "True") $cond.lastTransitionTime -}}
      {{- $since := toDate "2006-01-02T15:04:05Z07:00" (toString $cond.lastTransitionTime) -}}
      {{- if ge (sub (now | unixEpoch) ($since | unixEpoch)) 300 -}}{{- $without = true -}}{{- end -}}
    {{- end -}}
  {{- end -}}
  {{- if $image -}}
    {{- $names := list -}}
    {{- range $entry := default (list) (dig "status" "images" (list) $node) -}}
      {{- $names = concat $names (default (list) $entry.names) -}}
    {{- end -}}
    {{- if not (has $image $names) -}}{{- $without = true -}}{{- end -}}
  {{- end -}}
  {{- if $without -}}{{- $gone = add1 $gone -}}{{- end -}}
{{- end -}}
{{- $gone -}}
{{- end -}}


{{/*
#1281 — an agent given the EXTERNAL control-plane URL (an off-cluster
appliance) verifies it against the certificate its supervisor pinned, in
place of the SPATIUM_INSECURE_SKIP_TLS_VERIFY=1 these pods used to set. That
connection carries the platform-wide agent key out and the DNS / DHCP
configuration back, so an unverified one handed both to anyone on the path.

The supervisor pins the certificate on first contact and re-pins a rotated
one only when the appliance CA vouches for it (``cp_tls``, #1219). Its tls/
directory holds only public material: the pin, its own client certificate
and the CA chain; the private key lives in identity/, which is not mounted.
The DIRECTORY is mounted, not the file: the supervisor replaces the pin
atomically (a new inode), which a single-file bind mount would never see.
``type: Directory`` rather than DirectoryOrCreate, so kubelet never creates
it root-owned ahead of the supervisor; the pod waits until it exists. The
agent reads the file on every client build and fails closed while it is
absent. The one exception is ``controlPlaneTls.insecureSkipVerify``, which the
supervisor sets only when it was itself started with the skip (see
values.yaml): a supervisor that does not verify pins nothing. Paths match ``cp_tls.PIN_FILENAME`` + the supervisor's STATE_DIR
(pinned by agent/supervisor/tests/test_role_pod_pinned_tls.py).
*/}}
{{- define "spatiumddi-appliance.cpPin.env" -}}
{{- if (.Values.controlPlaneTls).insecureSkipVerify }}
- name: SPATIUM_INSECURE_SKIP_TLS_VERIFY
  value: "1"
{{- else }}
- name: TLS_PINNED_CERTS_PATH
  value: /var/lib/spatium-cp-tls/control-plane.pem
{{- end }}
{{- end -}}

{{- define "spatiumddi-appliance.cpPin.mount" -}}
{{- if not (.Values.controlPlaneTls).insecureSkipVerify }}
- name: cp-tls-pin
  mountPath: /var/lib/spatium-cp-tls
  readOnly: true
{{- end }}
{{- end -}}

{{- define "spatiumddi-appliance.cpPin.volume" -}}
{{- if not (.Values.controlPlaneTls).insecureSkipVerify }}
- name: cp-tls-pin
  hostPath:
    path: {{ printf "%s/tls" .Values.supervisor.hostMounts.stateDir }}
    type: Directory
{{- end }}
{{- end -}}

{{/*
#2223 — the DNS serving container's startup probe. The liveness probe below
it checks that the daemon listens on :53, and Kubernetes holds liveness (and
readiness) back until this succeeds once. Without it, liveness ran from 30 s
after the container started: a cold start at scale (20,000 zones, a million
records — render, named-checkzone every zone, named loading them) takes far
longer than the ~2 minutes that left, so a restarted container was killed
before named was up, every time, and never came back. Same check as
liveness, so a daemon that never listens is still restarted, once the budget
(periodSeconds x failureThreshold, 60 min by default) is spent.
#5968 — the defaults are merged under ``dns.startupProbe`` (and the readiness
probe's under ``dns.readinessProbe``), so a value that is set is rendered as
written, as the umbrella chart does: ``default`` would replace a 0.
*/}}
{{- define "spatiumddi-appliance.dnsStartupProbe" -}}
{{- $p := mergeOverwrite (dict "initialDelaySeconds" 5 "periodSeconds" 10 "failureThreshold" 360 "timeoutSeconds" 5) (deepCopy ((.Values.dns | default dict).startupProbe | default dict)) -}}
startupProbe:
  exec:
    command: ["sh", "-c", "if [ -x /usr/local/bin/spatium-dns-ready ]; then exec /usr/local/bin/spatium-dns-ready startup; fi; test -f /var/lib/spatium-dns-agent/.ready && dig +time=2 +tries=1 @127.0.0.1 -p 53 . NS >/dev/null"]
  initialDelaySeconds: {{ $p.initialDelaySeconds }}
  periodSeconds: {{ $p.periodSeconds }}
  failureThreshold: {{ $p.failureThreshold }}
  timeoutSeconds: {{ $p.timeoutSeconds }}
{{- end -}}

{{/*
#5596 — the DNS serving container's readiness probe: ``spatium-dns-ready``
(shipped in every DNS agent image) needs the agent's ``.ready`` marker, which
is cleared at agent start and stamped only after this boot's first successful
apply (BIND9: once named also serves its RPZ policy zones), AND a correct
reply from the daemon, read from dig's status line (dig exits 0 on SERVFAIL).
*/}}
{{- define "spatiumddi-appliance.dnsReadinessProbe" -}}
{{- $p := mergeOverwrite (dict "initialDelaySeconds" 5 "periodSeconds" 10 "failureThreshold" 3 "timeoutSeconds" 5) (deepCopy ((.Values.dns | default dict).readinessProbe | default dict)) -}}
readinessProbe:
  exec:
    command: ["sh", "-c", "if [ -x /usr/local/bin/spatium-dns-ready ]; then exec /usr/local/bin/spatium-dns-ready ready; fi; test -f /var/lib/spatium-dns-agent/.ready && dig +time=2 +tries=1 @127.0.0.1 -p 53 . NS >/dev/null"]
  initialDelaySeconds: {{ $p.initialDelaySeconds }}
  periodSeconds: {{ $p.periodSeconds }}
  failureThreshold: {{ $p.failureThreshold }}
  timeoutSeconds: {{ $p.timeoutSeconds }}
{{- end -}}

{{/*
#5596 — preStop sleep (``dns.preStopSleepSeconds``, default 25, 0 disables) so
the pod keeps answering while endpoint removal propagates; SIGTERM then makes
the agent stop the daemon cleanly inside the rest of the grace period.
*/}}
{{- define "spatiumddi-appliance.dnsLifecycle" -}}
{{- $d := .Values.dns | default dict -}}
{{- $n := 25 -}}
{{- if hasKey $d "preStopSleepSeconds" -}}{{- $n = int $d.preStopSleepSeconds -}}{{- end -}}
{{- if gt $n 0 -}}
lifecycle:
  preStop:
    exec:
      command: ["sleep", {{ $n | quote }}]
{{- end -}}
{{- end -}}

{{- define "spatiumddi-appliance.dnsGraceSeconds" -}}
{{- $d := .Values.dns | default dict -}}
{{- if hasKey $d "terminationGracePeriodSeconds" -}}{{ int $d.terminationGracePeriodSeconds }}{{- else -}}60{{- end -}}
{{- end -}}

{{- define "spatiumddi-appliance.dnsMinReadySeconds" -}}
{{- $d := .Values.dns | default dict -}}
{{- if hasKey $d "minReadySeconds" -}}{{ int $d.minReadySeconds }}{{- else -}}15{{- end -}}
{{- end -}}

{{/* Agent pre-shared key, handed to the pod through a Secret rather than as
     a literal env value, so reading a workload's spec (``kubectl get -o
     yaml``, ``describe``, a captured manifest) does not carry the key.
     One Secret per workload, named ``<workload>-agent-key``, rendered by the
     same release that owns the workload. The key values still arrive in
     ``<role>.agentKey`` exactly as before; only where the pod reads them
     from changes, so an upgrade needs nothing from the operator.
       dict "name" <workload> "key" <value> "env" <ENV_VAR_NAME> */}}
{{- define "spatiumddi-appliance.agentKey.secret" -}}
apiVersion: v1
kind: Secret
metadata:
  name: {{ printf "%s-agent-key" .name }}
  labels:
    {{- include "spatiumddi-appliance.labels" .ctx | nindent 4 }}
    app.kubernetes.io/component: {{ .name }}
type: Opaque
stringData:
  {{ .env }}: {{ .key | quote }}
{{- end -}}

{{- define "spatiumddi-appliance.agentKey.env" -}}
- name: {{ .env }}
  valueFrom:
    secretKeyRef:
      name: {{ printf "%s-agent-key" .name }}
      key: {{ .env }}
{{- end -}}

{{/* Pod-template annotation: a rotated key changes the hash, so the
     workload rolls and the new key is read (env from a Secret is only
     resolved at container start). */}}
{{- define "spatiumddi-appliance.agentKey.checksum" -}}
checksum/agent-key: {{ .key | sha256sum | quote }}
{{- end -}}
