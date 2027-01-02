{{/*
Chart-wide helpers. Mostly trivial wrappers around the standard Helm
patterns — extracted so templates don't repeat the boilerplate.
*/}}

{{- define "spatiumddi.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "spatiumddi.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "spatiumddi.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Common labels applied to every resource.
*/}}
{{- define "spatiumddi.labels" -}}
helm.sh/chart: {{ include "spatiumddi.chart" . }}
{{ include "spatiumddi.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "spatiumddi.selectorLabels" -}}
app.kubernetes.io/name: {{ include "spatiumddi.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/*
Per-component labels — include via:
  {{- include "spatiumddi.componentLabels" (merge (dict "component" "api") .) | nindent 4 }}
so the helper sees all root context plus the component name.
*/}}
{{- define "spatiumddi.componentLabels" -}}
helm.sh/chart: {{ include "spatiumddi.chart" . }}
app.kubernetes.io/name: {{ include "spatiumddi.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "spatiumddi.componentSelectorLabels" -}}
app.kubernetes.io/name: {{ include "spatiumddi.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{/*
Control-plane image — pass `imageName` (e.g. "spatiumddi-api") via merge:
  {{ include "spatiumddi.image" (merge (dict "imageName" "spatiumddi-api") .) }}
*/}}
{{- define "spatiumddi.image" -}}
{{- $tag := .Values.image.tag | default .Chart.AppVersion -}}
{{- /* #3913 — ``image.tagSuffix`` ("-ubi") selects the Red Hat UBI variant of
       the same version; empty (the default) leaves every tag as it was. */ -}}
{{- printf "%s/%s/%s:%s%s" .Values.image.registry .Values.image.repository .imageName $tag (.Values.image.tagSuffix | default "") -}}
{{- end -}}

{{/*
Control-plane nodeSelector block. Issue #272 Phase 1 — emits a
``nodeSelector:`` stanza when either ``.Values.global.controlPlane
NodeSelector`` or the component-level override is non-empty, so the
six umbrella control-plane workloads (api / frontend / worker / beat
/ postgres / redis) share one selector path.

Pass the per-component override via merge:
  {{- include "spatiumddi.controlPlaneNodeSelector" (merge (dict "componentNodeSelector" .Values.api.nodeSelector) .) | nindent 6 }}

The helper returns nothing on empty merged map, so plain K8s
installs that haven't opted into the per-role label still let the
scheduler pick.
*/}}
{{- define "spatiumddi.controlPlaneNodeSelector" -}}
{{- $globalSel := default (dict) (.Values.global).controlPlaneNodeSelector -}}
{{- $componentSel := default (dict) .componentNodeSelector -}}
{{- $merged := merge (dict) $componentSel $globalSel -}}
{{- if $merged }}
nodeSelector:
  {{- toYaml $merged | nindent 2 }}
{{- end }}
{{- end -}}

{{/*
Emit the ``affinity:`` block for a replicated control-plane workload
(#590). Spreads a component's replicas one-per-node so a single node
loss costs at most one replica.

  {{- include "spatiumddi.podAntiAffinity" (merge (dict
        "component" "api"
        "mode" .Values.api.podAntiAffinity
        "replicas" .Values.api.replicas
        "override" .Values.api.affinity) .) | nindent 6 }}

``mode`` is one of:
  hard  — requiredDuringScheduling. The replica stays Pending until a
          distinct node is available. Correct on the appliance, where
          replicas tracks the control-plane node count exactly.
  soft  — preferredDuringScheduling. Best effort; the chart default so
          a BYO-Kubernetes install with more replicas than nodes still
          schedules.
  none  — emit no podAntiAffinity.

The default spread is MERGED into an operator-supplied
``<component>.affinity`` rather than replacing it: an operator who sets
``nodeAffinity`` (say, to keep a workload off spot/tainted nodes) must
not silently lose the cross-node spread that keeps a single node loss
survivable. Only an override that declares its OWN ``podAntiAffinity``
key wins — that one is an explicit opt-out, and merging the two would
render a duplicate key.

Nothing is spread below 2 replicas (nothing to spread), unless the pods run
on the host network (below).

``hostNetwork`` (optional, the frontend's) renders the spread at ONE replica
too (#2450). A host-network pod binds its ports on the node itself, so a
second pod of the component can never share its node anyway, and the term
changes nothing about where a lone replica can run. What it changes is the
first promotion: the supervisor raises the replicas from 1 to the node count
and nothing else, and a term that appeared only above one replica changed the
pod template there, so the frontend rolled, and it retires its old pod first.
The seed's one frontend pod, holding the node's ports 80 and 443, went before
its replacement could bind them, and the seed refused connections while the
browser that drives the promotion was on it. With the term in place at one
replica the promotion is a scale-up: the seed's pod keeps serving and the new
pods start on the new nodes. (A demote is the same scale, the other way.)

``onePerNode`` (optional, the api's) makes the ``hard`` term select only pods
that carry the ``spatiumddi.onePerNodeLabel`` label, which the api's pods do
above one replica (#5582). Required anti-affinity is symmetric: a running
pod's term keeps every pod it selects off its node, whatever the new pod's own
spec says. The component-wide term therefore made the one api pod that a
demote to one node leaves keep its own replacement off the only node, so it
had to stop first. With the label in the term the pods of a several-node api
still keep to one per node, through every rollout among several nodes, and the
one-node render's pod, which has neither the label nor a term, may start
beside the last of them. It has no term for the reason #3780 gives below: an
older chart that is rolled back to stops its one pod first when it finds one.

#590 — api/worker/frontend previously defaulted to no affinity at all,
so a 3-node cluster could (and did) land 3 of 4 api pods on the seed.
Losing that node meant no ready api pod anywhere, and rescheduling off
a NotReady node waits out ``node.kubernetes.io/not-ready`` first — see
the matching tolerations on the appliance paths. Redis goes through the
same helper: its replicas are the ones whose mis-placement (two on the
seed, pinned there by local-path PVs) caused the outage.
*/}}
{{/*
Emit the ``strategy:`` block for a Deployment that may carry REQUIRED pod
anti-affinity (#590).

  {{- include "spatiumddi.deploymentStrategy" (dict
        "mode" .Values.api.podAntiAffinity
        "replicas" .Values.api.replicas
        "root" $ "deployment" (printf "%s-api" (include "spatiumddi.fullname" $))
        "container" "api") | nindent 2 }}

Required anti-affinity + ``replicas == number of eligible nodes`` makes the
default surge pod UNSCHEDULABLE, and the default ``maxUnavailable: 0`` then
forbids freeing a node by retiring an old pod first. The rollout wedges
permanently: the anti-affinity labelSelector matches on ``component``, which
the OUTGOING ReplicaSet's pods carry too, so the incoming surge pod sees
every node already occupied by one of its own.

Observed live on a 1→3 promote: two new api pods landed on the freshly
promoted members, the third sat Pending forever with "3 node(s) didn't match
pod anti-affinity rules" while the old pod held the seed.

So under ``hard`` we invert the knobs — retire one old pod, then schedule its
replacement onto the node it just freed. Costs one replica of capacity during
a rollout instead of deadlocking. (frontend's hostNetwork path passes ``hard``
for the same underlying reason: an exclusive per-node resource.)

#6516 — a copy that has no node is missing before the rollout starts, and
used that allowance of one up: with three copies and a node lost for good, or
two copies on the only node, no old copy could stop and the new one waited for
ever. So the copies without a node may be missing on top. They are counted when
the chart is rendered (``spatiumddi.copiesWithoutNode``), which is when a
rollout starts, and only the strategy follows them: the number of copies stays,
whatever state the nodes are in. Pass ``cluster`` (the chart root) for it.

#1541 — under ``hard`` this holds at ONE replica too, although a one-replica
render carries no anti-affinity of its own. The pods a rollout replaces were
rendered by the PREVIOUS values, and required anti-affinity is symmetric: an
existing pod's term keeps an incoming pod that matches it off its node just
as the incoming pod's own term would. A demote from three nodes to one
renders ``replicas: 1``, and the one surviving old pod still carries the
3-node spec's required term. Surge-first then puts the new pod beside it on
the only node, where it is refused ("didn't satisfy existing pods
anti-affinity rules"), ``maxUnavailable: 0`` forbids retiring the old pod
first, and the rollout wedges for good with the old 3-node pods serving
(observed on the #1659 walk). The chart cannot see the previous render
offline, so ``hard`` at one replica retires first, except in the two cases
below.

The cost: a one-node control plane takes a brief api / worker outage on
every rollout, the time a fresh pod takes to become ready. A one-node
cluster has no second node to surge onto in the shape that matters, and the
frontend's hostNetwork path makes the same trade for its host ports.
The opposite direction (1 → 3) is the ``replicas > 1`` case above and is
unchanged.

#3780 — except on a ROLLBACK at one replica. Retiring first there deletes
the newer release's only pod, and when the older release cannot run on the
schema the newer one migrated (#1227), its pod waits in ``wait-for-migrate``
forever: no api, no web UI, and so no way to re-apply the newer release from
the API, which is the documented recovery. Surge-first keeps the newer pod
serving until the older one is ready, which is never in that case, and only
a moment in the ordinary one. The release rolled back TO decides this, so it
has to be in the chart being installed, not the one being left.

So pass ``root`` (the chart root), ``deployment`` (the Deployment's name) and
``container`` (its main container) as well, and at one replica under ``hard``
the helper surges first when the live ReplicaSets (``lookup``) say:

  * a pod of this Deployment runs a SemVer release NEWER than this
    render's image tag: this render is a rollback. Ready or not: after the
    reboot onto the older slot, firstboot releases the control chart once
    k3s and the CNPG webhook answer, which is routinely before the newer
    pod has passed its readiness probe again, and a render that required
    it ready would retire it first after all. It stays true on every later
    render of the same release while the newer pod exists (the template
    already carries the older tag by then), and stops being true once the
    older pod is ready and the newer ReplicaSet scaled to 0; and
  * no ReplicaSet of it with pods carries a required anti-affinity term
    that keeps this render's pod off its node, so the #1541 wedge (a
    surviving 3-node pod) still retires first.

#5582 — and on a DEMOTE from several nodes to one, for the api. Its one pod
left is the several-node render's, and a component that passes ``onePerNode``
to spatiumddi.podAntiAffinity no longer has that pod keep the new one off the
node. Retiring it first stopped sign-in and the API for the minute the new pod
took to start, right after the demote. So the helper also surges first when
the live ReplicaSets say:

  * a pod of this Deployment carries the one-per-node term and runs this
    render's own image tag: the only change is the node count; and
  * as above, no pod of it carries a term that would keep the new one off.

It stays true on every later render until the new pod is ready and the old
ReplicaSet scaled to 0. The second pod needs room on the node for as long as
both run. Where there is none it stays Pending and the old one keeps serving,
and the next upgrade, whose tag is another, retires first and clears it. The
worker does not ask for this: it answers no request, and a second one would
need its room at the same moment.

Anything it cannot read (``helm template``, a tag that is not a 1.x+ SemVer
release for the rollback, an image pinned by digest, no live Deployment)
retires first, as before. An ordinary upgrade is never a rollback, nor an
ordinary render on one node a demote, so they keep #1659's strategy, and
``replicas > 1`` is untouched. ``replicaSets`` replaces the lookup with a
given list (the chart tests, which have no cluster).
*/}}
{{- define "spatiumddi.deploymentStrategy" -}}
{{- $mode := default "soft" .mode -}}
{{- $keepServing := and (eq $mode "hard") (eq (int .replicas) 1) .root
      (eq (include "spatiumddi.oldPodKeepsServing" .) "true") -}}
strategy:
  type: RollingUpdate
  rollingUpdate:
  {{- if and (eq $mode "hard") (not $keepServing) }}
    maxSurge: 0
    maxUnavailable: {{ add1 (int (include "spatiumddi.copiesWithoutNode" .)) }}
  {{- else }}
    maxSurge: 1
    maxUnavailable: 0
  {{- end }}
{{- end -}}

{{/*
#6516 — how many of ``replicas`` copies have no node, where no node takes two of
a kind. A node that is not Ready still counts for five minutes, so one that
reboots changes nothing, and never are all copies without one.

Read only on the appliance (``applianceVersion``), whose helm may list the
nodes: an install into somebody's own namespace may not, and there a lookup that
is refused fails the render. No answer (``helm template``) counts as a node per
copy. ``nodes`` replaces the lookup with a given list (the chart tests).
*/}}
{{- define "spatiumddi.copiesWithoutNode" -}}
{{- $nodes := .nodes -}}
{{- if .cluster -}}
  {{- if .cluster.Values.applianceVersion -}}
    {{- $nodes = get (default (dict) (lookup "v1" "Node" "" "")) "items" -}}
  {{- end -}}
{{- end -}}
{{- $copies := int .replicas -}}
{{- $left := 0 -}}
{{- range $node := default (list) $nodes -}}
  {{- $gone := false -}}
  {{- range $cond := default (list) (dig "status" "conditions" (list) $node) -}}
    {{- if and (eq (toString $cond.type) "Ready") (ne (toString $cond.status) "True") $cond.lastTransitionTime -}}
      {{- $since := toDate "2006-01-02T15:04:05Z07:00" (toString $cond.lastTransitionTime) -}}
      {{- $gone = ge (sub (now | unixEpoch) ($since | unixEpoch)) 300 -}}
    {{- end -}}
  {{- end -}}
  {{- if not $gone -}}{{- $left = add1 $left -}}{{- end -}}
{{- end -}}
{{- if $nodes -}}{{ max 0 (min (sub $copies 1) (sub $copies $left)) }}{{- else -}}0{{- end -}}
{{- end -}}

{{/*
"true" when the pod this render replaces must serve until its successor is
ready (see spatiumddi.deploymentStrategy): the render rolls ``deployment``
back from a newer release that still serves (#3780), or demotes it from
several nodes to one (#5582). For the rollback only 1.x and later SemVer tags
count: a CalVer tag (YYYY.MM.DD-N), a nightly (0.0.0-...), "dev" or "latest"
is an unknown version, never an older one (core/versions.py). A demote
compares the tags for equality, which every tag answers.
*/}}
{{- define "spatiumddi.oldPodKeepsServing" -}}
{{- $root := .root -}}
{{- $release := `^[1-9][0-9]{0,2}\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$` -}}
{{- $ours := toString ($root.Values.image.tag | default $root.Chart.AppVersion) -}}
{{- $oursIsRelease := regexMatch $release $ours -}}
{{- $oursOnTheImage := printf "%s%s" $ours ($root.Values.image.tagSuffix | default "") -}}
{{- $onePerNode := include "spatiumddi.onePerNodeLabel" $root -}}
{{- $newer := false -}}
{{- $demoted := false -}}
{{- $blocked := false -}}
{{- $items := .replicaSets -}}
{{- if not (hasKey . "replicaSets") -}}
  {{- $items = get (default (dict) (lookup "apps/v1" "ReplicaSet" $root.Release.Namespace "")) "items" -}}
{{- end -}}
{{- range $rs := (default (list) $items) -}}
  {{- $owned := false -}}
  {{- range $ref := (default (list) (dig "metadata" "ownerReferences" (list) $rs)) -}}
    {{- if and (eq (toString $ref.kind) "Deployment") (eq (toString $ref.name) (toString $.deployment)) -}}
      {{- $owned = true -}}
    {{- end -}}
  {{- end -}}
  {{- if and $owned (gt (int (dig "status" "replicas" 0 $rs)) 0) -}}
    {{- $podSpec := dig "spec" "template" "spec" (dict) $rs -}}
    {{- $severalNodes := false -}}
    {{- range $term := (default (list) (dig "affinity" "podAntiAffinity" "requiredDuringSchedulingIgnoredDuringExecution" (list) $podSpec)) -}}
      {{- if hasKey (dig "labelSelector" "matchLabels" (dict) $term) $onePerNode -}}
        {{- $severalNodes = true -}}
      {{- else -}}
        {{- $blocked = true -}}
      {{- end -}}
    {{- end -}}
    {{- range $c := (default (list) $podSpec.containers) -}}
      {{- if eq (toString $c.name) (toString $.container) -}}
        {{- $tag := last (splitList ":" (last (splitList "/" (toString $c.image)))) -}}
        {{- if and $oursIsRelease (regexMatch $release $tag) (gt ((semver $tag).Compare (semver $ours)) 0) -}}
          {{- $newer = true -}}
        {{- end -}}
        {{- if and $severalNodes (eq $tag $oursOnTheImage) -}}
          {{- $demoted = true -}}
        {{- end -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- if and (or $newer $demoted) (not $blocked) }}true{{ end -}}
{{- end -}}

{{/*
The label of the pods that keep to one per node among themselves (#5582; see
``onePerNode`` at spatiumddi.podAntiAffinity). spatiumddi.onePerNodePodLabels
puts it on a pod template, in the renders whose term names it.
*/}}
{{- define "spatiumddi.onePerNodeLabel" -}}
spatiumddi.org/one-per-node
{{- end -}}

{{- define "spatiumddi.onePerNodePodLabels" -}}
{{- if and (eq (default "soft" .mode) "hard") (gt (int .replicas) 1) -}}
{{ include "spatiumddi.onePerNodeLabel" . }}: "true"
{{- end -}}
{{- end -}}

{{- define "spatiumddi.podAntiAffinity" -}}
{{- $mode := default "soft" .mode -}}
{{- $affinity := deepCopy (default (dict) .override) -}}
{{- $spread := or (gt (int .replicas) 1) (get . "hostNetwork") -}}
{{- if and $spread (ne $mode "none") (not (hasKey $affinity "podAntiAffinity")) -}}
  {{- $labels := include "spatiumddi.componentSelectorLabels" . | fromYaml -}}
  {{- if get . "onePerNode" -}}
    {{- $labels = merge $labels (include "spatiumddi.onePerNodePodLabels" . | fromYaml) -}}
  {{- end -}}
  {{- $selector := dict "matchLabels" $labels -}}
  {{- $term := dict "labelSelector" $selector "topologyKey" "kubernetes.io/hostname" -}}
  {{- if eq $mode "hard" -}}
    {{- $_ := set $affinity "podAntiAffinity" (dict "requiredDuringSchedulingIgnoredDuringExecution" (list $term)) -}}
  {{- else -}}
    {{- $weighted := dict "weight" 100 "podAffinityTerm" $term -}}
    {{- $_ := set $affinity "podAntiAffinity" (dict "preferredDuringSchedulingIgnoredDuringExecution" (list $weighted)) -}}
  {{- end -}}
{{- end -}}
{{- if $affinity }}
affinity:
  {{- toYaml $affinity | nindent 2 }}
{{- end }}
{{- end -}}

{{/*
Object name of one agent server's StatefulSet / Service / headless Service
(#3209). Pass ``root`` (the chart root), ``instance`` (``dns-bind9-ns1``) and
``prefix`` (``<kind>Agents.prefixWithFullname``).

Off (the default) it is ``instance`` unchanged: renaming a StatefulSet
recreates it, and through the claim-template names its PVCs, so the new
naming is opt-in for an existing install. On, it is prefixed with the release
fullname like every other object in the chart (which honours
``fullnameOverride``). Capped at 52 characters: the longest suffix added
to it is ``-headless`` (9) and Kubernetes caps a Service name at 63; a
StatefulSet's pods and ControllerRevision labels need the same headroom.

A name over 52 is NOT plainly truncated: two servers that differ only past
the cut (``...-ns1`` / ``...-ns2``), or every agent under a long
``fullnameOverride``, would come out identical and Helm would apply one
object over the other. It keeps the first 43 characters and appends ``-``
plus 8 hex characters of the full name's sha256, so distinct full names stay
distinct and the result is stable across renders. A name that fits is used
as is.

The Service must be a DNS-1035 label, which starts with a letter. The
fullname follows the release name, and Helm accepts a release named
``1dev``, so a prefixed name starting with anything else fails the render
here, naming the fix, instead of at the API server on the first Service.
*/}}
{{- define "spatiumddi.agentObjectName" -}}
{{- if .prefix -}}
{{- $full := printf "%s-%s" (include "spatiumddi.fullname" .root) .instance -}}
{{- if not (regexMatch "^[a-z]" $full) -}}
{{- fail (printf "agent object name %q (dnsAgents/dhcpAgents.prefixWithFullname) must start with a lowercase letter to be a valid Service name (DNS-1035); use a release name or fullnameOverride that starts with one, or leave prefixWithFullname false" $full) -}}
{{- end -}}
{{- if le (len $full) 52 -}}
{{- $full -}}
{{- else -}}
{{- printf "%s-%s" ($full | trunc 43 | trimSuffix "-") ($full | sha256sum | trunc 8) -}}
{{- end -}}
{{- else -}}
{{- .instance -}}
{{- end -}}
{{- end -}}

{{/*
#3209 — refuse two agent servers that would render the same object name.
Helm does not: the later StatefulSet and Services silently replace the
earlier ones, so one configured server never runs. Covers both agent kinds,
since a fullname-prefixed DNS and DHCP name share one namespace of objects.
Called from dns-agent.yaml and dhcp-agent.yaml; ``.`` is the chart root.
*/}}
{{- define "spatiumddi.agentNamesUnique" -}}
{{- $seen := dict -}}
{{- if .Values.dnsAgents.enabled -}}
{{- range .Values.dnsAgents.servers -}}
{{- $n := include "spatiumddi.agentObjectName" (dict "root" $ "instance" (printf "dns-%s-%s" (.flavor | default "bind9") .name) "prefix" $.Values.dnsAgents.prefixWithFullname) -}}
{{- $sname := .name -}}
{{- range $obj := list $n (printf "%s-headless" $n) -}}
{{- if hasKey $seen $obj -}}
{{- fail (printf "dnsAgents server %q renders object name %q, already used by server %q; server names must be unique (each server owns <name> and <name>-headless)" $sname $obj (get $seen $obj)) -}}
{{- end -}}
{{- $_ := set $seen $obj $sname -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if .Values.dhcpAgents.enabled -}}
{{- range .Values.dhcpAgents.servers -}}
{{- $n := include "spatiumddi.agentObjectName" (dict "root" $ "instance" (printf "dhcp-%s-%s" (.flavor | default "kea") .name) "prefix" $.Values.dhcpAgents.prefixWithFullname) -}}
{{- $sname := .name -}}
{{- range $obj := list $n (printf "%s-headless" $n) -}}
{{- if hasKey $seen $obj -}}
{{- fail (printf "dhcpAgents server %q renders object name %q, already used by server %q; server names must be unique (each server owns <name> and <name>-headless)" $sname $obj (get $seen $obj)) -}}
{{- end -}}
{{- $_ := set $seen $obj $sname -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
``affinity:`` block of a DNS / DHCP agent pod (#3206). The chart's own
preferred one-agent-per-node anti-affinity is MERGED into the per-server
``affinity`` rather than replaced by it, so an operator who adds
``nodeAffinity`` keeps the spread; only a ``podAntiAffinity`` of their own
wins (an explicit opt-out). With no per-server ``affinity`` the block is the
literal the templates always rendered.

``required: true`` (#4175, ``servers[].requiredAntiAffinity``) adds a REQUIRED
one-per-node term scoped to this entry (``entry`` is the server name, matched
on ``app.kubernetes.io/instance-name``), so the replicas of one entry can never
share a node. It is appended to the entry's own ``podAntiAffinity`` when it
supplies one, else it sits beside the chart's preferred component-wide term.

  {{- include "spatiumddi.agentAffinity" (dict "root" $root "component" "dns-agent" "override" $server.affinity "required" $server.requiredAntiAffinity "entry" $server.name) | nindent 6 }}
*/}}
{{- define "spatiumddi.agentAffinity" -}}
{{- $override := default (dict) .override -}}
{{- $label := dict "app.kubernetes.io/name" (include "spatiumddi.name" .root) "app.kubernetes.io/component" .component -}}
affinity:
{{- if .required }}
  {{- $merged := deepCopy $override -}}
  {{- $pa := deepCopy (default (dict) (get $merged "podAntiAffinity")) -}}
  {{- if not (hasKey $merged "podAntiAffinity") -}}
    {{- $term := dict "labelSelector" (dict "matchLabels" $label) "topologyKey" "kubernetes.io/hostname" -}}
    {{- $_ := set $pa "preferredDuringSchedulingIgnoredDuringExecution" (list (dict "weight" 100 "podAffinityTerm" $term)) -}}
  {{- end -}}
  {{- $entryLabel := merge (dict "app.kubernetes.io/instance-name" (toString .entry)) $label -}}
  {{- $req := dict "labelSelector" (dict "matchLabels" $entryLabel) "topologyKey" "kubernetes.io/hostname" -}}
  {{- $_ := set $pa "requiredDuringSchedulingIgnoredDuringExecution" (append (default (list) (get $pa "requiredDuringSchedulingIgnoredDuringExecution")) $req) -}}
  {{- $_ := set $merged "podAntiAffinity" $pa -}}
  {{- toYaml $merged | nindent 2 }}
{{- else if $override }}
  {{- $merged := deepCopy $override -}}
  {{- if not (hasKey $merged "podAntiAffinity") -}}
    {{- $term := dict "labelSelector" (dict "matchLabels" $label) "topologyKey" "kubernetes.io/hostname" -}}
    {{- $_ := set $merged "podAntiAffinity" (dict "preferredDuringSchedulingIgnoredDuringExecution" (list (dict "weight" 100 "podAffinityTerm" $term))) -}}
  {{- end }}
  {{- toYaml $merged | nindent 2 }}
{{- else }}
  podAntiAffinity:
    preferredDuringSchedulingIgnoredDuringExecution:
      - weight: 100
        podAffinityTerm:
          labelSelector:
            matchLabels:
              app.kubernetes.io/name: {{ include "spatiumddi.name" .root }}
              app.kubernetes.io/component: {{ .component }}
          topologyKey: kubernetes.io/hostname
{{- end }}
{{- end -}}

{{/*
Agent entry helpers (#4175). ``servers[].replicas`` is the StatefulSet's replica
count: an integer >= 1, default 1. Each replica registers as its own server (the
pod name is its identity, its PVCs are its cached config) in the entry's group.
A DHCP entry stays at 1: Kea HA needs exactly two peers that know each other's
URLs, which N identical replicas of one entry cannot be given (declare two
entries and wire the peers in the group instead).

  {{- $replicas := include "spatiumddi.agentReplicas" (dict "kind" "dns" "server" $server) | int }}
*/}}
{{- define "spatiumddi.agentReplicas" -}}
{{- $r := 1 -}}
{{- if not (kindIs "invalid" .server.replicas) -}}{{- $r = .server.replicas -}}{{- end -}}
{{- if not (or (kindIs "float64" $r) (kindIs "int64" $r) (kindIs "int" $r)) -}}
{{- fail (printf "%sAgents server %q: replicas must be an integer >= 1 (got %v)" .kind .server.name $r) -}}
{{- end -}}
{{- $r = float64 $r -}}
{{- if not (and (eq (floor $r) $r) (ge $r 1.0)) -}}
{{- fail (printf "%sAgents server %q: replicas must be an integer >= 1 (got %v)" .kind .server.name $r) -}}
{{- end -}}
{{- if and (eq .kind "dhcp") (gt $r 1.0) -}}
{{- fail (printf "dhcpAgents server %q: replicas > 1 is not supported — Kea HA needs exactly two peers that know each other's URLs, so a DHCP entry is a single pod; declare two entries and configure HA in the DHCP server group" .server.name) -}}
{{- end -}}
{{- int $r -}}
{{- end -}}

{{/*
``topologySpreadConstraints:`` of an agent entry (#4175). A constraint without
its own ``labelSelector`` gets one scoped to this entry, so the entry's replicas
spread against each other rather than against every agent in the release. Emits
nothing when the entry sets none.
*/}}
{{- define "spatiumddi.agentSpread" -}}
{{- if .constraints -}}
{{- $sel := dict "matchLabels" (dict "app.kubernetes.io/name" (include "spatiumddi.name" .root) "app.kubernetes.io/component" .component "app.kubernetes.io/instance-name" (toString .entry)) -}}
{{- $out := list -}}
{{- range .constraints -}}
{{- $c := deepCopy . -}}
{{- if not (hasKey $c "labelSelector") -}}{{- $_ := set $c "labelSelector" $sel -}}{{- end -}}
{{- $out = append $out $c -}}
{{- end -}}
topologySpreadConstraints:
{{- toYaml $out | nindent 2 }}
{{- end -}}
{{- end -}}

{{/*
Optional group label on an agent's pods (#4175, ``servers[].groupLabel: true``):
``spatiumddi.org/agent-group: <group>`` so a Service can select one group's
agents across entries. The value is sanitised to a valid label value.
*/}}
{{- define "spatiumddi.agentGroupLabel" -}}
{{- if .server.groupLabel -}}
spatiumddi.org/agent-group: {{ regexReplaceAll "[^A-Za-z0-9_.-]+" (.server.group | default "default" | toString) "-" | trunc 63 | trimAll "-_." | quote }}
{{- end -}}
{{- end -}}

{{/*
Name of the chart-owned secret carrying SECRET_KEY.
*/}}
{{- define "spatiumddi.appSecretName" -}}
{{- if .Values.auth.existingSecret -}}
{{- .Values.auth.existingSecret -}}
{{- else -}}
{{- printf "%s-app" (include "spatiumddi.fullname" .) -}}
{{- end -}}
{{- end -}}

{{/*
Postgres connection parameters. Hostname + port + user + database come from
either the in-chart Postgres StatefulSet (templates/postgres.yaml) or the
externalDatabase block; the password is always referenced via a Secret
keyRef — never inlined.
*/}}
{{- define "spatiumddi.postgresHost" -}}
{{- if .Values.postgresql.enabled -}}
{{- if eq (.Values.postgresql.kind | default "standalone") "cnpg" -}}
{{/* CNPG auto-creates ``<cluster>-rw`` for the primary read/write
     service. The cluster object's name is the chart's fullname
     (see templates/cnpg-cluster.yaml). */}}
{{- printf "%s-postgresql-rw" (include "spatiumddi.fullname" .) -}}
{{- else -}}
{{- printf "%s-postgresql" (include "spatiumddi.fullname" .) -}}
{{- end -}}
{{- else -}}
{{- required "externalDatabase.host is required when postgresql.enabled=false" .Values.externalDatabase.host -}}
{{- end -}}
{{- end -}}

{{- define "spatiumddi.postgresPort" -}}
{{- if .Values.postgresql.enabled -}}5432{{- else -}}{{ .Values.externalDatabase.port }}{{- end -}}
{{- end -}}

{{- define "spatiumddi.postgresUser" -}}
{{- if .Values.postgresql.enabled -}}{{ .Values.postgresql.auth.username }}{{- else -}}{{ .Values.externalDatabase.username }}{{- end -}}
{{- end -}}

{{- define "spatiumddi.postgresDatabase" -}}
{{- if .Values.postgresql.enabled -}}{{ .Values.postgresql.auth.database }}{{- else -}}{{ .Values.externalDatabase.database }}{{- end -}}
{{- end -}}

{{/*
Name of the secret carrying the Postgres user password. For the in-
chart Postgres this is the chart-owned ``<fullname>-postgresql`` Secret
(key ``password``) — generated on first install via lookup() and
preserved across upgrades. ``postgresql.auth.existingSecret`` overrides
to a BYO secret. For external DB it's whatever the user set in
externalDatabase.existingSecret.
*/}}
{{- define "spatiumddi.postgresSecretName" -}}
{{- if .Values.postgresql.enabled -}}
{{- if .Values.postgresql.auth.existingSecret -}}
{{- .Values.postgresql.auth.existingSecret -}}
{{- else -}}
{{- printf "%s-postgresql" (include "spatiumddi.fullname" .) -}}
{{- end -}}
{{- else if .Values.externalDatabase.existingSecret -}}
{{- .Values.externalDatabase.existingSecret -}}
{{- else -}}
{{- printf "%s-external-db" (include "spatiumddi.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "spatiumddi.postgresSecretPasswordKey" -}}
{{- if .Values.postgresql.enabled -}}password{{- else -}}{{ .Values.externalDatabase.existingSecretPasswordKey | default "password" }}{{- end -}}
{{- end -}}

{{/*
Redis connection. Hostname + port from either the bundled subchart or
externalRedis.
*/}}
{{- define "spatiumddi.redisHost" -}}
{{- if .Values.redis.enabled -}}
{{- printf "%s-redis-master" (include "spatiumddi.fullname" .) -}}
{{- else -}}
{{- required "externalRedis.host is required when redis.enabled=false" .Values.externalRedis.host -}}
{{- end -}}
{{- end -}}

{{- define "spatiumddi.redisPort" -}}
{{- if .Values.redis.enabled -}}6379{{- else -}}{{ .Values.externalRedis.port }}{{- end -}}
{{- end -}}

{{/*
True when the chart-owned Redis runs in Sentinel mode (#272 Phase 3).
Drives the sentinel:// URL branch in commonEnv + the master-name env.
*/}}
{{- define "spatiumddi.redisIsSentinel" -}}
{{- if and .Values.redis.enabled (eq (.Values.redis.kind | default "standalone") "sentinel") -}}true{{- end -}}
{{- end -}}

{{/*
Comma-separated sentinel host:port list for the redis-py-style
sentinel:// URL. Points at the per-pod headless DNS so the client can
reach every sentinel even mid-failover.
*/}}
{{- define "spatiumddi.redisSentinelHosts" -}}
{{- $fullname := include "spatiumddi.fullname" . -}}
{{- $sts := printf "%s-redis" $fullname -}}
{{- $headless := printf "%s-redis-headless" $fullname -}}
{{- $n := int .Values.redis.sentinel.replicas -}}
{{- $hosts := list -}}
{{- range $i := until $n -}}
{{- $hosts = append $hosts (printf "%s-%d.%s.%s.svc.cluster.local:26379" $sts $i $headless $.Release.Namespace) -}}
{{- end -}}
{{- join "," $hosts -}}
{{- end -}}

{{/*
The same sentinels for Celery: one whole URL for each, joined with ";", the
form that kombu and Celery's result backend take several sentinels in. They
ask the next one when one does not answer. With the sentinel Service here they
knew one address: while a lost node's sentinel was still behind it, a job might
not be sent although the master was there (#7103).
Password and database stand in each URL, because kombu goes on to the next
one, as it is, after a failure.
The dot at the end of a name: the resolver then asks for that name alone, and
not for the same name in the search domains too (#777). When the cluster's DNS
does not answer, that halves the wait for each of the names, which a worker's
stop has to have room for (DNS_LOOKUP_STALL_S in app/celery_app.py).
Call with (dict "ctx" . "db" <Redis database number>).
*/}}
{{- define "spatiumddi.celerySentinelUrl" -}}
{{- $password := ternary ":$(REDIS_PASSWORD)@" "" .ctx.Values.redis.auth.enabled -}}
{{- $urls := list -}}
{{- range splitList "," (include "spatiumddi.redisSentinelHosts" .ctx) -}}
{{- $urls = append $urls (printf "sentinel://%s%s/%v" $password (replace ":" ".:" .) $.db) -}}
{{- end -}}
{{- join ";" $urls -}}
{{- end -}}

{{- define "spatiumddi.redisAuthEnabled" -}}
{{- if .Values.redis.enabled -}}
{{- if .Values.redis.auth.enabled -}}true{{- end -}}
{{- else -}}
{{- if or .Values.externalRedis.password .Values.externalRedis.existingSecret -}}true{{- end -}}
{{- end -}}
{{- end -}}

{{- define "spatiumddi.redisSecretName" -}}
{{- if .Values.redis.enabled -}}
{{- if .Values.redis.auth.existingSecret -}}
{{- .Values.redis.auth.existingSecret -}}
{{- else -}}
{{- printf "%s-redis" (include "spatiumddi.fullname" .) -}}
{{- end -}}
{{- else if .Values.externalRedis.existingSecret -}}
{{- .Values.externalRedis.existingSecret -}}
{{- else -}}
{{- printf "%s-external-redis" (include "spatiumddi.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "spatiumddi.redisSecretPasswordKey" -}}
{{- if .Values.redis.enabled -}}redis-password{{- else -}}{{ .Values.externalRedis.existingSecretPasswordKey | default "password" }}{{- end -}}
{{- end -}}

{{/*
Env shared by the api, worker AND beat — and deliberately NOT by the migrate
Job or the slot-image mirror, which also include commonEnv. (#1826) The three
run the same image and read the same ``settings``, but their env used to be
written three times with the api getting the appliance block: the worker and
beat ran with ``APPLIANCE_MODE`` unset, so every ``appliance_mode`` gate
(``node_pressure``, ``cluster_dns_degraded``, the rolling-upgrade
orchestrator, ...) evaluated as off in the one process that runs alert
evaluation. Put anything the Celery side reads in ``sharedEnv`` (values.yaml),
not in ``api.env``. ``.github/scripts/chart-shared-env.py`` fails a render
where one of the three lacks a variable another carries from this list.

``applianceVersion`` (#2004, #2176) is appended to the same list as
APPLIANCE_VERSION. It is a value of its own so that a cluster Rolling Upgrade
can hold it with ``image.tag``: a HelmChartConfig can pin a scalar, never one
entry of a list.

The slot-image mirror client env is a separate helper
(``spatiumddi.slotImageMirrorClientEnv``) because beat never talks to the
mirror and has no use for its shared secret.
*/}}
{{- define "spatiumddi.sharedEnv" -}}
{{- $env := .Values.sharedEnv | default list }}
{{- with .Values.applianceVersion }}
{{- $env = append $env (dict "name" "APPLIANCE_VERSION" "value" (toString .)) }}
{{- end }}
{{- with $env }}
{{- toYaml . }}
{{- end }}
{{- end -}}

{{/*
Slot-image mirror client env, for the api AND the worker (#1826). The api
proxies upgrade-image byte ops to the mirror; the worker runs the
rolling-upgrade preflight, whose mirror disk-headroom check needs the URL and
signs its request with the secret. Before #1826 only the api had them, so the
worker's preflight reported "no mirror configured". Not beat: it only
enqueues, so it gets no copy of the secret.
*/}}
{{- define "spatiumddi.slotImageMirrorClientEnv" -}}
{{- if .Values.slotImageMirror.enabled }}
- name: SLOT_IMAGE_MIRROR_URL
  value: "http://{{ include "spatiumddi.fullname" . }}-slot-image-mirror.{{ .Release.Namespace }}.svc:8000"
- name: SLOT_IMAGE_MIRROR_SECRET
  valueFrom:
    secretKeyRef:
      name: {{ include "spatiumddi.fullname" . }}-slot-image-mirror-auth
      key: secret
{{- end }}
{{- end -}}

{{/*
Common env block for api / worker / beat. Only $(POSTGRES_PASSWORD) and
$(REDIS_PASSWORD) reference secrets; everything else is inline.
*/}}
{{- define "spatiumddi.commonEnv" -}}
{{/* Issue #274 — running version, surfaced by the api as
     ``settings.version`` and rendered in the sidebar's lower-
     left "v…" chip. Mirrors the docker-compose ``VERSION:
     ${SPATIUMDDI_VERSION:-dev}`` wiring on the helm path.
     Precedence: operator-pinned ``image.tag`` wins (e.g. for a
     manual rollback) → chart-packaged ``.Chart.AppVersion`` (the
     release tag the release workflow stamps via
     ``helm package --app-version``) → falls through to the
     api's own ``"dev"`` fallback in ``app/config.py``. Same
     resolution chain as the existing ``spatiumddi.image``
     helper so the env value tracks the running image tag. */}}
- name: VERSION
  value: {{ .Values.image.tag | default .Chart.AppVersion | quote }}
- name: POSTGRES_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "spatiumddi.postgresSecretName" . }}
      key: {{ include "spatiumddi.postgresSecretPasswordKey" . }}
- name: SECRET_KEY
  valueFrom:
    secretKeyRef:
      name: {{ include "spatiumddi.appSecretName" . }}
      key: secret-key
# #1358 — the dedicated key stored credentials are encrypted under. Optional:
# a Secret supplied through auth.existingSecret may not carry it, and the api
# then derives the key from SECRET_KEY as before.
- name: CREDENTIAL_ENCRYPTION_KEY
  valueFrom:
    secretKeyRef:
      name: {{ include "spatiumddi.appSecretName" . }}
      key: credential-key
      optional: true
# #1358 — the release whose rollout added credential-key to a running
# install; while the api runs that release it reads the key but does not
# write with it (see templates/secret.yaml). Optional, like the key.
- name: CREDENTIAL_KEY_SINCE
  valueFrom:
    secretKeyRef:
      name: {{ include "spatiumddi.appSecretName" . }}
      key: credential-key-since
      optional: true
# #1159 — the /metrics scrape token. Optional: a Secret supplied through
# auth.existingSecret may not carry it, and then only API tokens can scrape.
- name: PROMETHEUS_METRICS_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ include "spatiumddi.appSecretName" . }}
      key: metrics-token
      optional: true
{{- /* #4659 — initial Appliance registration state on a fresh install only. */}}
- name: INITIAL_SUPERVISOR_REGISTRATION
  value: {{ ((.Values.supervisorRegistration).initiallyEnabled | default false) | quote }}

# #4548 — bcrypt hash the very first `admin` user is created with, instead of
# admin / admin (and without a forced password change). Optional: absent on
# every install that did not choose one, which keeps the old default account.
- name: INITIAL_ADMIN_PASSWORD_HASH
  valueFrom:
    secretKeyRef:
      name: {{ include "spatiumddi.appSecretName" . }}
      key: initial-admin-password-hash
      optional: true
- name: DATABASE_URL
  value: "postgresql+asyncpg://{{ include "spatiumddi.postgresUser" . }}:$(POSTGRES_PASSWORD)@{{ include "spatiumddi.postgresHost" . }}:{{ include "spatiumddi.postgresPort" . }}/{{ include "spatiumddi.postgresDatabase" . }}"
{{- if eq (include "spatiumddi.redisIsSentinel" .) "true" }}
{{- $sentinelHosts := include "spatiumddi.redisSentinelHosts" . }}
{{- /* #272 Phase 3 — Redis Sentinel. The app's redis-py helper parses
       the comma-separated host list in REDIS_URL; Celery has the same
       sentinels in a form of its own (spatiumddi.celerySentinelUrl) and
       the master_name in celery_app.py's broker_transport_options. */}}
- name: REDIS_SENTINEL_MASTER
  value: {{ .Values.redis.sentinel.masterName | quote }}
{{- if .Values.redis.auth.enabled }}
- name: REDIS_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "spatiumddi.redisSecretName" . }}
      key: {{ include "spatiumddi.redisSecretPasswordKey" . }}
- name: REDIS_SENTINEL_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "spatiumddi.redisSecretName" . }}
      key: {{ include "spatiumddi.redisSecretPasswordKey" . }}
- name: REDIS_URL
  value: "sentinel://:$(REDIS_PASSWORD)@{{ $sentinelHosts }}/0"
{{- else }}
- name: REDIS_URL
  value: "sentinel://{{ $sentinelHosts }}/0"
{{- end }}
- name: CELERY_BROKER_URL
  value: {{ include "spatiumddi.celerySentinelUrl" (dict "ctx" . "db" 1) | quote }}
- name: CELERY_RESULT_BACKEND
  value: {{ include "spatiumddi.celerySentinelUrl" (dict "ctx" . "db" 2) | quote }}
{{- else if eq (include "spatiumddi.redisAuthEnabled" .) "true" }}
- name: REDIS_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "spatiumddi.redisSecretName" . }}
      key: {{ include "spatiumddi.redisSecretPasswordKey" . }}
- name: REDIS_URL
  value: "redis://:$(REDIS_PASSWORD)@{{ include "spatiumddi.redisHost" . }}:{{ include "spatiumddi.redisPort" . }}/0"
- name: CELERY_BROKER_URL
  value: "redis://:$(REDIS_PASSWORD)@{{ include "spatiumddi.redisHost" . }}:{{ include "spatiumddi.redisPort" . }}/1"
- name: CELERY_RESULT_BACKEND
  value: "redis://:$(REDIS_PASSWORD)@{{ include "spatiumddi.redisHost" . }}:{{ include "spatiumddi.redisPort" . }}/2"
{{- else }}
- name: REDIS_URL
  value: "redis://{{ include "spatiumddi.redisHost" . }}:{{ include "spatiumddi.redisPort" . }}/0"
- name: CELERY_BROKER_URL
  value: "redis://{{ include "spatiumddi.redisHost" . }}:{{ include "spatiumddi.redisPort" . }}/1"
- name: CELERY_RESULT_BACKEND
  value: "redis://{{ include "spatiumddi.redisHost" . }}:{{ include "spatiumddi.redisPort" . }}/2"
{{- end }}
{{/* #4648 — the agent PSKs are injected whether or not the chart runs
     in-cluster agents: an appliance agent node joined to a Helm control
     plane registers with the same keys. The Secret is resolved by
     spatiumddi.dnsAgentKeySecret / dhcpAgentKeySecret (operator-supplied,
     else chart-generated).

     #5111 — the ref is `optional` ONLY where the chart cannot guarantee the
     Secret: an operator-named existingSecret, or a render that cannot see
     the cluster and so generates nothing (helm template / GitOps diff with
     no key set). Everywhere else the ref is required, so the kubelet holds
     the container until the Secret exists and then starts it WITH the key.
     An optional ref starts the container keyless when the Secret is briefly
     absent (a boot back into a chart that deleted it) and never restarts it
     once helm re-creates the Secret: the pod template is unchanged. */}}
- name: DNS_AGENT_KEY
  valueFrom:
    secretKeyRef:
      name: {{ include "spatiumddi.dnsAgentKeySecret" . }}
      key: DNS_AGENT_KEY
      {{- if include "spatiumddi.agentKeyRefOptional" (dict "ctx" . "existing" .Values.dnsAgents.agentKey.existingSecret "name" (include "spatiumddi.dnsAgentKeySecret" .)) }}
      optional: true
      {{- end }}
{{/* DHCP agent PSK. Agent side env var is SPATIUM_AGENT_KEY, but the
     control plane reads DHCP_AGENT_KEY (see backend/app/api/v1/dhcp/
     agents.py). The Secret stores under SPATIUM_AGENT_KEY so we name
     the env var differently while pointing at the same value. */}}
- name: DHCP_AGENT_KEY
  valueFrom:
    secretKeyRef:
      name: {{ include "spatiumddi.dhcpAgentKeySecret" . }}
      key: SPATIUM_AGENT_KEY
      {{- if include "spatiumddi.agentKeyRefOptional" (dict "ctx" . "existing" .Values.dhcpAgents.agentKey.existingSecret "name" (include "spatiumddi.dhcpAgentKeySecret" .)) }}
      optional: true
      {{- end }}
{{- end -}}

{{/* Looking-glass collector PSK (LG_AGENT_KEY): the api reads it
     (looking_glass/agents.py), nothing else does. Read from a Secret like the
     DNS / DHCP keys: lookingGlass.agentKey.existingSecret, else the Secret the
     chart renders from lookingGlass.agentKey.value. Neither set renders
     nothing, and a name an operator already lists in api.env is left to them
     (a repeated env name is refused at apply time). The parentheses: with
     ``helm upgrade --reuse-values`` a table that is new in this chart is
     missing from the values (#7181). */}}
{{- define "spatiumddi.lgAgentKeyEnv" -}}
{{- $key := (.Values.lookingGlass).agentKey | default dict -}}
{{- $listed := false -}}
{{- range .Values.api.env -}}{{- if eq .name "LG_AGENT_KEY" -}}{{- $listed = true -}}{{- end -}}{{- end -}}
{{- if and (not $listed) (or $key.existingSecret $key.value) }}
- name: LG_AGENT_KEY
  valueFrom:
    secretKeyRef:
      name: {{ default (printf "%s-lg-agent-key" (include "spatiumddi.fullname" .)) $key.existingSecret }}
      key: LG_AGENT_KEY
      {{- if $key.existingSecret }}
      optional: true
      {{- end }}
{{- end }}
{{- end -}}

{{/*
#6218 — pod-template annotation for the api and the worker: a changed agent
key given as a value changes it, so the next apply restarts both and they read
the new key (env from a Secret is only resolved at container start). One hash
over the three keys together. A kind with an existingSecret is left out: its
value is not the key in use. Off unless restartOnAgentKeyChange is set, which
the appliance's firstboot does; empty otherwise, and with no key value set.
*/}}
{{- define "spatiumddi.agentKeysChecksum" -}}
{{- if .Values.restartOnAgentKeyChange -}}
{{- $keys := list -}}
{{- range list .Values.dnsAgents.agentKey .Values.dhcpAgents.agentKey .Values.lookingGlass.agentKey -}}
{{- $keys = append $keys (ternary "" (toString (.value | default "")) (not (empty .existingSecret))) -}}
{{- end -}}
{{- if join "" $keys -}}
checksum/agent-keys: {{ $keys | join "|" | sha256sum | quote }}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
#7123: a pod-template annotation for Redis and for everybody who logs in there
(api, worker, beat): another redis.auth.password changes it, so the apply that
brings it restarts them. They read the password when they start, and without
this the old one stayed in use, and let everybody in who knew it.
The hash is over the password AND the install's secret key: whoever may list
pods sees it, and a short password can be guessed from a hash of its own.
No annotation, so a restart by hand, when this render cannot see a long secret
key (helm template and GitOps without auth.secretKey, and the first install
when the chart makes the key), and with redis.auth.existingSecret, whose
password the chart does not see.
*/}}
{{- define "spatiumddi.redisPasswordChecksum" -}}
{{- $auth := .Values.redis.auth -}}
{{- if and .Values.redis.enabled $auth.enabled $auth.password (not $auth.existingSecret) -}}
{{- $key := ternary "" (toString (.Values.auth.secretKey | default "")) (not (empty .Values.auth.existingSecret)) -}}
{{- if not $key -}}
{{- $secret := lookup "v1" "Secret" .Release.Namespace (include "spatiumddi.appSecretName" .) -}}
{{- $key = index ($secret.data | default dict) "secret-key" | default "" | b64dec -}}
{{- end -}}
{{- if ge (len $key) 32 -}}
checksum/redis-password: {{ printf "%s|%s" $key (toString $auth.password) | sha256sum | quote }}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
#3208 — resources of the ``wait-for-*`` init containers (``initContainers.
resources``). ``alembic`` in the wait-for-migrate loop imports the whole app's
model tree, so the memory limit leaves room for that.
*/}}
{{- define "spatiumddi.initContainerResources" -}}
{{- toYaml (default (dict "requests" (dict "cpu" "10m" "memory" "32Mi") "limits" (dict "memory" "256Mi")) (.Values.initContainers).resources) -}}
{{- end -}}

{{/*
Init container that blocks until the bundled / external Postgres is
accepting connections. Used by the migrate Job. ``pg_isready`` ships in
the api image (postgresql-client-16, see backend/Dockerfile).
*/}}
{{- define "spatiumddi.waitForPostgresInit" -}}
- name: wait-for-postgres
  image: {{ include "spatiumddi.image" (merge (dict "imageName" "spatiumddi-api") .) }}
  imagePullPolicy: {{ .Values.image.pullPolicy }}
  command:
    - sh
    - -c
    - |
      until pg_isready -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d "$PGDATABASE" -t 3 >/dev/null 2>&1; do
        echo "waiting for postgres at $PGHOST:$PGPORT..."
        sleep 3
      done
      echo "postgres is accepting connections"
  env:
    - name: PGHOST
      value: {{ include "spatiumddi.postgresHost" . | quote }}
    - name: PGPORT
      value: {{ include "spatiumddi.postgresPort" . | quote }}
    - name: PGUSER
      value: {{ include "spatiumddi.postgresUser" . | quote }}
    - name: PGDATABASE
      value: {{ include "spatiumddi.postgresDatabase" . | quote }}
  # #1250 — hardened like the main container beside it: pg_isready and the
  # alembic head check use no file capability, so the full shape applies.
  securityContext:
    {{- include "spatiumddi.backendContainerContext" (dict "root" . "full" true) | nindent 4 }}
  resources:
    {{- include "spatiumddi.initContainerResources" . | nindent 4 }}
{{- end -}}

{{/*
Init container that blocks until the DB schema reaches the alembic
head(s) baked into THIS image. Used by api / worker / beat.

Why "reach head" and not just "any alembic row exists" (#272 Phase 4 /
Phase 8 — rolling-upgrade ordering): during a chart upgrade the new
api/worker/beat Pods carry a newer image whose alembic head has moved.
If we only waited for *some* alembic_version row, a new Pod could start
against the OLD schema and hit UndefinedColumnError on the first request
touching a new column. By comparing this image's ``alembic heads``
against the live DB's ``alembic current`` we guarantee the migrate Job
(same new image) has finished applying the new migration before any new
app Pod accepts traffic.

Uses ``alembic`` from the api image (same binary + DATABASE_URL the
migrate Job uses), so no psql / secret plumbing is needed here — the
URL comes from commonEnv.
*/}}
{{- define "spatiumddi.waitForMigrateInit" -}}
- name: wait-for-migrate
  image: {{ include "spatiumddi.image" (merge (dict "imageName" "spatiumddi-api") .) }}
  imagePullPolicy: {{ .Values.image.pullPolicy }}
  command:
    - sh
    - -c
    - |
      # Head(s) compiled into this image's migration tree. ``$1`` drops
      # the trailing "(head)" annotation; sort makes the comparison
      # order-independent across branched heads.
      HEADS=$(alembic heads 2>/dev/null | awk '{print $1}' | sort | tr '\n' ',')
      echo "this image's alembic head(s): ${HEADS:-<none>}"
      EXPLAINED=
      while :; do
        OUT=$(alembic current 2>/dev/null)
        # Revision lines only: a failure prints a multi-line explanation.
        CUR=$(printf '%s\n' "$OUT" | awk '$1 ~ /^[0-9a-f]+$/ {print $1}' | sort | tr '\n' ',')
        if [ -n "$CUR" ] && [ "$CUR" = "$HEADS" ]; then
          # #4678 — a restore replays the archive's head before it migrates
          # up, so head alone is not enough while one is running. Exit 3
          # means it is; anything else (no module, no database, an error)
          # passes, so this can only ever add waiting.
          GATE=0
          python -m app.core.restore_gate || GATE=$?
          if [ "$GATE" -ne 3 ]; then
            echo "alembic at head ($CUR)"
            break
          fi
          echo "alembic at head ($CUR), but a backup restore is running; waiting"
          sleep 3
          continue
        fi
        # #1227 — a database a NEWER release migrated never reaches this
        # image's head, so this loop cannot end on its own. env.py names the
        # cause; say it here too, once, where the operator is looking.
        # (The migrate Job that also says it is deleted by its TTL.)
        if [ -z "$EXPLAINED" ] && printf '%s' "$OUT" | grep -q "NEWER SpatiumDDI release"; then
          printf '%s\n' "$OUT"
          EXPLAINED=1
        fi
        LABEL=${CUR:-<unreachable/empty>}
        [ -n "$EXPLAINED" ] && LABEL="<written by a newer release, see above>"
        echo "waiting for alembic to reach head; current=$LABEL"
        sleep 3
      done
  env:
    {{- include "spatiumddi.commonEnv" . | nindent 4 }}
  # #1250 — hardened like the main container beside it: pg_isready and the
  # alembic head check use no file capability, so the full shape applies.
  securityContext:
    {{- include "spatiumddi.backendContainerContext" (dict "root" . "full" true) | nindent 4 }}
  resources:
    {{- include "spatiumddi.initContainerResources" . | nindent 4 }}
{{- end -}}

{{/*
#983 — the pod-level seccomp profile applied to every workload this chart
renders.

Kubernetes runs a container ``Unconfined`` unless a profile is asked for,
while docker-compose applies the runtime's default profile to every
service. So without this the SAME container images run with FEWER syscall
restrictions under Kubernetes than under Compose — a regression, not a
gap. ``RuntimeDefault`` under containerd is the same profile family
Compose gets from Docker, which is also why it is low-risk: the raw
sockets Kea needs, the api's pcap capture (#59) and nmap (#58) all
already run under it on a Compose install.

Returns the bare type string (or nothing when disabled) so a caller can
place it inside an existing ``securityContext:`` block or open its own:

    {{- with (include "spatiumddi.seccompProfileType" .) }}
    securityContext:
      seccompProfile:
        type: {{ . }}
    {{- end }}

``Localhost`` is rejected rather than passed through: it needs a
``localhostProfile`` path relative to the kubelet's seccomp root, which
this chart has no way to place on the node. Set the value to ``""`` to
omit the block entirely (an exotic runtime whose default profile breaks a
workload) — that restores the pre-#983 behaviour, it does not harden
anything.
*/}}
{{- define "spatiumddi.seccompProfileType" -}}
{{- $t := default "" (.Values.global).seccompProfile -}}
{{- if and $t (not (has $t (list "RuntimeDefault" "Unconfined"))) -}}
{{- fail (printf "global.seccompProfile must be \"RuntimeDefault\", \"Unconfined\" or \"\" — got %q. Localhost profiles need a localhostProfile path this chart cannot place on the node." $t) -}}
{{- end -}}
{{- $t -}}
{{- end -}}

{{/*
#983 — resolve a workload's PriorityClass name.

Every pod this chart renders is Burstable at priority 0 by default, which
makes them indistinguishable to two schedulers' worth of ranking:
kubelet eviction under memory / ephemeral-storage pressure orders victims
by priority THEN usage-over-request, and scheduler preemption gives a
pending pod no claim on a full node. With every priority equal, the
likeliest eviction victim is whichever pod grew the most — on an
appliance, BIND with a warm cache.

Defaults to empty: a bring-your-own cluster has its own priority policy,
and naming a PriorityClass that does not exist makes the apiserver
REJECT the pod outright, so this must never be set speculatively. The
appliance overlay (spatiumddi-firstboot's spatium-control valuesContent)
sets ``global.priorityClassName`` to the class the appliance chart
renders.

Args: ``component`` (the per-workload override) and ``fallback`` (the
chart-wide default). Returns the resolved name, or nothing.

UNSET and EMPTY are different, deliberately: a per-workload key left unset
(the shipped default, YAML null) INHERITS the chart-wide value, while
setting it to ``""`` means "no class for this one" and overrides a
non-empty chart-wide value. Sprig's ``default`` cannot express that — it
treats null and "" alike — so the nil test is explicit. Without it
``priorityClassName: ""`` would silently inherit, which is the opposite of
what a key documented as an override should do, and there would be no way
to leave a single workload unranked on a cluster that has a global policy.
*/}}
{{- define "spatiumddi.priorityClassName" -}}
{{- if kindIs "invalid" .component -}}
{{- default "" .fallback -}}
{{- else -}}
{{- .component -}}
{{- end -}}
{{- end -}}

{{/*
#983 Phase 2 item 8 — topology spread for a replicated control-plane
workload, umbrella chart only.

Only meaningful in ``soft`` anti-affinity mode. ``preferred`` anti-affinity
is a *preference*: the scheduler weighs it against everything else and can
still land three api replicas on one node, which is the whole failure the
replica count exists to avoid. ``maxSkew: 1`` with
``whenUnsatisfiable: ScheduleAnyway`` is a second, differently-shaped push
toward one-per-node that still degrades to "schedule it somewhere" rather
than leaving a replica Pending.

Emitted for NEITHER of the other two modes, on purpose:

  * ``hard`` already pins one replica per node with required anti-affinity —
    the appliance's shape (#590), where replicas track the control-plane node
    count exactly. A spread constraint there is inert at best.
  * ``none`` means the operator has taken placement into their own hands.

Also skipped at ``replicas: 1``, where there is nothing to spread, and
whenever the operator supplied their own ``topologySpreadConstraints`` —
this augments a default, it never overrides an explicit choice.

``ScheduleAnyway`` rather than ``DoNotSchedule`` is the load-bearing part:
DoNotSchedule on a cluster with fewer ready nodes than replicas leaves the
surplus permanently Pending, which converts a placement preference into an
outage. Operators who want the strict form set ``hard``.
*/}}
{{- define "spatiumddi.topologySpreadConstraints" -}}
{{- $mode := default "soft" .mode -}}
{{- if .override -}}
topologySpreadConstraints:
  {{- toYaml .override | nindent 2 }}
{{- else if and (gt (int .replicas) 1) (eq $mode "soft") -}}
{{- $selector := dict "matchLabels" (include "spatiumddi.componentSelectorLabels" . | fromYaml) -}}
topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: kubernetes.io/hostname
    whenUnsatisfiable: ScheduleAnyway
    labelSelector:
      {{- toYaml $selector | nindent 6 }}
{{- end -}}
{{- end -}}

{{/*
#6101 — the first item of the list that is set. ``0`` and ``false`` are set;
null and "" are not. ``default`` skips a 0, and ``mergeOverwrite`` keeps a
null: Helm drops nulls from the values, but not inside a list such as
``dnsAgents.servers``, and an empty ``maxUnavailable:`` allows no eviction.
*/}}
{{- define "spatiumddi.firstSet" -}}
{{- range . -}}
{{- if not (or (kindIs "invalid" .) (eq (toString .) "")) -}}{{- . -}}{{- break -}}{{- end -}}
{{- end -}}
{{- end -}}

{{/*
#983 Phase 2 item 5 — user namespaces (``hostUsers: false``, GA in
Kubernetes 1.36). Container root maps to an unprivileged host uid, so an
escape from the pod is not root on the node.

Default UNSET everywhere and it must stay that way in this chart: a
bring-your-own cluster may run a runtime without idmapped-mount support, and
there the pod does not start. Failing to start with a clear event is the
right failure — but it is still a failure, so it has to be the operator's
choice, not a chart default.

THE ELIGIBILITY LIST IN #983 IS WRONG ABOUT THE APPLIANCE, and this helper
is where that gets enforced rather than commented. The issue reasoned that
``api`` and ``worker`` neither hostNetwork nor hostPath-mount, which is true
of a plain Kubernetes install and false of an appliance: with
``api.applianceHostMounts.enabled`` the api bind-mounts five host
directories (and WRITES the slot-upgrade triggers and the maintenance flag),
and the worker bind-mounts the shared pcap store. spatiumddi-firstboot
chowns those 1000:1000 to match the image's uid — a mapping that a user
namespace changes by definition. That is the same "a wrong uid map corrupts
data rather than failing to start" hazard the issue reserved for Postgres,
so the combination is refused outright instead of being left to discover.

A PVC carries a quieter version of the same hazard on the appliance, where
the StorageClass is local-path and a PVC is a host directory underneath.
That one is documented at each knob rather than refused: the runtime may
idmap it correctly, and refusing would leave redis with no way to opt in on
a cluster where it works.

Args: ``value`` (bool or nil), ``conflict`` (bool), ``workload``, ``why``.
*/}}
{{- define "spatiumddi.hostUsers" -}}
{{- if not (kindIs "invalid" .value) -}}
{{- if and (not .value) .conflict -}}
{{- fail (printf "%s.hostUsers=false is refused: %s. A user namespace remaps every uid in the pod, so host files chowned to the image's uid stop being readable — and for a directory the pod WRITES that corrupts state rather than failing to start. Either leave hostUsers unset here, or turn off the host mounts." .workload .why) -}}
{{- end -}}
hostUsers: {{ .value }}
{{- end -}}
{{- end -}}

{{/*
#2955 — the Postgres ``max_connections`` the configured pools can hold, the
same rule the appliance applies (``k8s_api.postgres_connection_budget``):

  api pods   x (pool size + maxOverflow + 2 hooks + 1 readiness probe)
  workers    x (concurrency x (1 + 2 hooks) + 1)
  celery-beat  2 hooks + 1
  WAL senders  one per CNPG replica
  reserve      10 (superuser_reserved_connections' 3, a migrate Job, psql)

The api count is the HPA's maxReplicas while autoscaling is on (the replica
count the HPA can reach), else ``api.replicas``. An unset
``api.databasePool`` is the application's own 10 + 20. Used by the standalone
Postgres StatefulSet and by the CNPG Cluster whenever the operator leaves
``max_connections`` empty; the appliance sets its own explicitly.
*/}}
{{- define "spatiumddi.postgresMaxConnections" -}}
{{- $pool := .Values.api.databasePool | default dict -}}
{{- $size := 10 -}}
{{- if not (kindIs "invalid" $pool.size) }}{{ $size = int $pool.size }}{{ end -}}
{{- $overflow := 20 -}}
{{- if not (kindIs "invalid" $pool.maxOverflow) }}{{ $overflow = int $pool.maxOverflow }}{{ end -}}
{{- $apiPods := int .Values.api.replicas -}}
{{- if .Values.api.autoscaling.enabled }}{{ $apiPods = max (int .Values.api.autoscaling.maxReplicas) (int .Values.api.autoscaling.minReplicas) }}{{ end -}}
{{- $api := mul $apiPods (add $size $overflow 2 1) -}}
{{- $worker := mul (int .Values.worker.replicas) (add (mul (int .Values.worker.concurrency) 3) 1) -}}
{{- $senders := 0 -}}
{{- if eq (.Values.postgresql.kind | default "standalone") "cnpg" }}{{ $senders = sub (int .Values.postgresql.cnpg.instances) 1 }}{{ end -}}
{{- add $api $worker 3 $senders 10 -}}
{{- end }}

{{/*
#2955 — Postgres ``shared_buffers`` in MiB: the CNPG parameter (kB / MB / GB /
TB, or a bare count of 8 kB pages, as Postgres reads it), else the image's
own 128MB, which the standalone StatefulSet does not override.
*/}}
{{- define "spatiumddi.postgresSharedBuffersMiB" -}}
{{- $sb := 128 -}}
{{- if eq (.Values.postgresql.kind | default "standalone") "cnpg" -}}
{{- $raw := toString ((.Values.postgresql.cnpg.parameters | default dict).shared_buffers | default "128MB") | trim -}}
{{- $n := regexFind "^[0-9]+" $raw | int -}}
{{- $unit := regexFind "[A-Za-z]+$" $raw -}}
{{- if eq $unit "kB" }}{{ $sb = div $n 1024 }}
{{- else if eq $unit "MB" }}{{ $sb = $n }}
{{- else if eq $unit "GB" }}{{ $sb = mul $n 1024 }}
{{- else if eq $unit "TB" }}{{ $sb = mul $n 1048576 }}
{{- else if eq $unit "" }}{{ $sb = div (mul $n 8) 1024 }}
{{- else }}{{ fail (printf "postgresql.cnpg.parameters.shared_buffers %q: use kB, MB, GB or TB" $raw) }}
{{- end -}}
{{- end -}}
{{- $sb -}}
{{- end }}

{{/*
#2955 — a Kubernetes memory quantity in MiB (rounded down), or -1 when it is
not one this helper reads (an exponent form, say), in which case the caller
leaves the operator's value alone.
*/}}
{{- define "spatiumddi.quantityMiB" -}}
{{- $q := toString . | trim -}}
{{- $n := regexFind "^[0-9]+" $q | int64 -}}
{{- $unit := trimPrefix (regexFind "^[0-9]+" $q) $q -}}
{{- $mib := -1 -}}
{{- if eq $unit "Ki" }}{{ $mib = div $n 1024 }}
{{- else if eq $unit "Mi" }}{{ $mib = $n }}
{{- else if eq $unit "Gi" }}{{ $mib = mul $n 1024 }}
{{- else if eq $unit "Ti" }}{{ $mib = mul $n 1048576 }}
{{- else if eq $unit "k" }}{{ $mib = div (mul $n 1000) 1048576 }}
{{- else if eq $unit "M" }}{{ $mib = div (mul $n 1000000) 1048576 }}
{{- else if eq $unit "G" }}{{ $mib = div (mul $n 1000000000) 1048576 }}
{{- else if eq $unit "" }}{{ $mib = div $n 1048576 }}
{{- end -}}
{{- $mib -}}
{{- end }}

{{/*
#2955 — ``postgresql.resources`` with the memory LIMIT raised, when needed, to
hold the connections the chart derived. Postgres' shared memory per slot is
small; what a limit has to carry is the backends themselves, ~14 MiB of
private memory each under load (measured, #2156, with transparent huge pages)
plus the page tables mapping shared_buffers (shared_buffers / 512). So the
limit is never below shared_buffers + 256 MiB + max_connections x
(14 + shared_buffers / 512) MiB: the rule the appliance's supervisor applies
(``k8s_api.control_plane_sizing``). Only RAISED, only when the chart derived
max_connections (an operator or the appliance that sets max_connections owns
the memory too), never added where no limit is set, and the request is left
alone (scheduling is unchanged: a limit is a ceiling, not a reservation).
Args: the root context.
*/}}
{{- define "spatiumddi.postgresResources" -}}
{{- $res := deepCopy (.Values.postgresql.resources | default dict) -}}
{{- $derived := false -}}
{{- if eq (.Values.postgresql.kind | default "standalone") "cnpg" -}}
{{- $derived = not (.Values.postgresql.cnpg.parameters | default dict).max_connections -}}
{{- else -}}
{{- $derived = not .Values.postgresql.maxConnections -}}
{{- end -}}
{{- $limits := $res.limits | default dict -}}
{{- if and $derived $limits.memory -}}
{{- $sb := include "spatiumddi.postgresSharedBuffersMiB" . | int -}}
{{- $conns := include "spatiumddi.postgresMaxConnections" . | int -}}
{{- $need := add $sb 256 (mul $conns (add 14 (div (add $sb 511) 512))) -}}
{{- $have := include "spatiumddi.quantityMiB" $limits.memory | int -}}
{{- if and (ge $have 0) (lt $have $need) -}}
{{- $_ := set $limits "memory" (printf "%dMi" $need) -}}
{{- $_ := set $res "limits" $limits -}}
{{- end -}}
{{- end -}}
{{- toYaml $res -}}
{{- end }}

{{/*
#3206 follow-up — refuse an in-place storageClass adoption on a live agent
StatefulSet with the fix in the message, instead of the API server's
"updates to statefulset spec for fields other than ... are forbidden".
volumeClaimTemplates are immutable, so setting dnsAgents/dhcpAgents
.storageClass (or servers[].storageClass) on an existing install can only be
applied after the StatefulSet is deleted with --cascade=orphan.

Takes (dict "root" $ "name" <statefulset name> "class" <class this render sets>
"found" <dict with "names" and "details" lists to append to>); it never fails
itself, spatiumddi.checkAgentClaimClasses reports everything at once.
Fires only when this render SETS a class and the live object has a claim
template whose class is absent or different. An install that never set a
class renders no storageClassName and never reaches the comparison. `lookup`
returns an empty map under `helm template` and in Argo CD's render, so this
only ever fires for a real `helm install/upgrade` against a cluster; those
render paths get the static NOTES.txt pointer instead. A storage SIZE change
is the same immutability but is not checked here: the API server normalises
quantities (1024Mi reads back as 1Gi), so a string compare could refuse a
render that changes nothing.
*/}}
{{- define "spatiumddi.checkAgentClaimClass" -}}
{{- if .class -}}
{{- $live := lookup "apps/v1" "StatefulSet" .root.Release.Namespace .name -}}
{{- range $t := (dig "spec" "volumeClaimTemplates" (list) $live) -}}
{{- $old := dig "spec" "storageClassName" "" $t -}}
{{- if ne $old $.class -}}
{{- $_ := set $.found "names" (append (index $.found "names") $.name) -}}
{{- $_ := set $.found "details" (append (index $.found "details") (printf "StatefulSet %q has a %q claim template with storageClassName %s, and this render sets %q." $.name (dig "metadata" "name" "?" $t) (ternary "unset" (quote $old) (eq $old "")) $.class)) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Every agent StatefulSet (DNS and DHCP) whose claim class would change, in ONE
refusal. Called once from dns-agent.yaml, outside its enabled gate, because a
fail inside the per-server loops names only the first StatefulSet it meets and
a three-agent install then needs three rounds of upgrade, refuse, delete,
retry (#4682). Mirrors the object-name and class resolution of the two loops.
*/}}
{{- define "spatiumddi.checkAgentClaimClasses" -}}
{{- $root := . -}}
{{- $found := dict "names" (list) "details" (list) -}}
{{- if .Values.dnsAgents.enabled -}}
{{- range $server := .Values.dnsAgents.servers -}}
{{- $flavor := $server.flavor | default "bind9" -}}
{{- $instance := include "spatiumddi.agentObjectName" (dict "root" $root "instance" (printf "dns-%s-%s" $flavor $server.name) "prefix" $root.Values.dnsAgents.prefixWithFullname) -}}
{{- $class := $server.storageClass | default $root.Values.dnsAgents.storageClass -}}
{{- include "spatiumddi.checkAgentClaimClass" (dict "root" $root "name" $instance "class" $class "found" $found) -}}
{{- end -}}
{{- end -}}
{{- if .Values.dhcpAgents.enabled -}}
{{- range $server := .Values.dhcpAgents.servers -}}
{{- $flavor := $server.flavor | default "kea" -}}
{{- $instance := include "spatiumddi.agentObjectName" (dict "root" $root "instance" (printf "dhcp-%s-%s" $flavor $server.name) "prefix" $root.Values.dhcpAgents.prefixWithFullname) -}}
{{- $class := $server.storageClass | default $root.Values.dhcpAgents.storageClass -}}
{{- include "spatiumddi.checkAgentClaimClass" (dict "root" $root "name" $instance "class" $class "found" $found) -}}
{{- end -}}
{{- end -}}
{{- if index $found "names" -}}
{{- $cmds := list -}}
{{- range $n := index $found "names" -}}
{{- $cmds = append $cmds (printf "  kubectl delete sts %s -n %s --cascade=orphan" $n $root.Release.Namespace) -}}
{{- end -}}
{{- fail (printf "%s\nKubernetes forbids updating a StatefulSet's volumeClaimTemplates, so this upgrade would be refused. Delete each of these StatefulSets without deleting its pods or PVCs, then upgrade again:\n%s\nExisting PVCs keep their old class; only new claims get the new one. See the chart README, \"Adopting storageClass on an existing install\"." (join "\n" (index $found "details")) (join "\n" ($cmds | uniq))) -}}
{{- end -}}
{{- end -}}

{{/*
#3852 — are we installing onto OpenShift?

``global.platform`` is ``auto`` (the default), ``kubernetes`` or ``openshift``.
``auto`` asks the cluster: OpenShift serves ``security.openshift.io/v1``
(SecurityContextConstraints), which no other distribution does. Without a
cluster — ``helm template``, Argo CD, a CI render — nothing answers, so those
pass ``--api-versions security.openshift.io/v1`` or set the value outright.

Renders ``true`` or nothing, so call sites read
``{{ if include "spatiumddi.isOpenShift" . }}``. Pass the ROOT context (``$``
inside a ``range``).

Everything OpenShift-specific hangs off this one answer, and every branch it
opens is additive or removes a pinned uid / gid / fsGroup: with it false the
render is byte-identical to a chart that never heard of OpenShift.
*/}}
{{- define "spatiumddi.isOpenShift" -}}
{{- $p := default "auto" (.Values.global).platform -}}
{{- if not (has $p (list "auto" "kubernetes" "openshift")) -}}
{{- fail (printf "global.platform=%q is not valid: use auto, kubernetes or openshift" $p) -}}
{{- end -}}
{{- if or (eq $p "openshift") (and (eq $p "auto") (.Capabilities.APIVersions.Has "security.openshift.io/v1")) -}}
true
{{- end -}}
{{- end -}}

{{/*
#3852 — the port the frontend's nginx listens on. :80 everywhere except
OpenShift, where the pod runs as a random unprivileged uid and cannot bind it.
The Service keeps its own port and reaches this one by the container port's
name (``http``), so nothing else has to know.
*/}}
{{- define "spatiumddi.frontendHttpPort" -}}
{{- if include "spatiumddi.isOpenShift" . -}}8080{{- else -}}80{{- end -}}
{{- end -}}

{{/*
#3852 — one SecurityContextConstraints + the Role / RoleBinding that lets a
fixed set of ServiceAccounts ``use`` it, and nobody else.

Args: ``root``, ``name`` (the SCC's name; also the Role / RoleBinding's),
``component``, ``serviceAccounts`` (list of names), ``capabilities`` (list),
``hostNetwork`` (bool), ``why`` (text, rendered as the SCC's description
annotation).

It is the ``restricted-v2`` SCC with exactly three differences, each of which
the workload needs and cannot get from any built-in SCC:

  * ``allowedCapabilities`` — the file capabilities on the daemon binaries
    (``named``, ``kea-dhcp4`` ...) only work when the capability is in the
    container's bounding set, so the pod has to be allowed to add it.
  * ``allowPrivilegeEscalation: true`` — the kernel ignores file capabilities
    for a process with ``no_new_privs`` set, and ``restricted-v2``'s ``false``
    sets it. The pod does not escalate to root: it stays a non-root uid.
  * ``allowHostNetwork`` / ``allowHostPorts`` — only when a server asks for
    ``hostNetwork: true``.

Everything else is kept at ``restricted-v2``'s values: a uid from the
namespace's range, an SELinux level from the namespace, an fsGroup from its
range, ``runtime/default`` seccomp, no privileged containers, and the
volume types the workload uses. ``anyuid`` is NOT a substitute: it has no
``seccompProfiles``, so it rejects every pod this chart gives a seccomp
profile.
*/}}
{{- define "spatiumddi.openshiftScc" -}}
{{- $root := .root -}}
apiVersion: security.openshift.io/v1
kind: SecurityContextConstraints
metadata:
  name: {{ .name }}
  labels:
    {{- include "spatiumddi.componentLabels" (merge (dict "component" .component) $root) | nindent 4 }}
  annotations:
    kubernetes.io/description: {{ .why | quote }}
allowHostDirVolumePlugin: false
allowHostIPC: false
allowHostNetwork: {{ .hostNetwork | default false }}
allowHostPID: false
allowHostPorts: {{ .hostNetwork | default false }}
allowPrivilegeEscalation: true
allowPrivilegedContainer: false
allowedCapabilities:
  {{- range .capabilities }}
  - {{ . }}
  {{- end }}
defaultAddCapabilities: null
requiredDropCapabilities:
  - ALL
readOnlyRootFilesystem: false
fsGroup:
  type: MustRunAs
runAsUser:
  type: MustRunAsRange
seLinuxContext:
  type: MustRunAs
supplementalGroups:
  type: MustRunAs
seccompProfiles:
  - runtime/default
volumes:
  - configMap
  - downwardAPI
  - emptyDir
  - ephemeral
  - persistentVolumeClaim
  - projected
  - secret
users: []
groups: []
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: {{ .name }}-scc
  namespace: {{ $root.Release.Namespace }}
  labels:
    {{- include "spatiumddi.componentLabels" (merge (dict "component" .component) $root) | nindent 4 }}
rules:
  - apiGroups: ["security.openshift.io"]
    resources: ["securitycontextconstraints"]
    resourceNames: [{{ .name | quote }}]
    verbs: ["use"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: {{ .name }}-scc
  namespace: {{ $root.Release.Namespace }}
  labels:
    {{- include "spatiumddi.componentLabels" (merge (dict "component" .component) $root) | nindent 4 }}
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: {{ .name }}-scc
subjects:
  {{- range .serviceAccounts }}
  - kind: ServiceAccount
    name: {{ . }}
    namespace: {{ $root.Release.Namespace }}
  {{- end }}
{{- end -}}

{{/*
#1250 — container securityContext for the control-plane workloads that run the
backend image (api, worker, beat, migrate Job). Two shapes, picked by ``full``:

  full=true  (beat, migrate) — nothing in them uses a file capability, so they
             get the whole set: runAsNonRoot, no privilege escalation, every
             capability dropped.
  full=false (api, worker)  — the image's nmap and tcpdump carry FILE
             capabilities (net_raw, net_bind_service), and the kernel ignores
             those under ``no_new_privs`` (allowPrivilegeEscalation: false), or
             refuses to exec the binary when the bounding set lacks them
             (``drop: [ALL]``). So privilege escalation stays allowed and the
             bounding set is narrowed to the runtime default's NET_RAW and
             NET_BIND_SERVICE by dropping the rest by name. Nothing is added
             (``add`` is the worker's opt-in NET_RAW, #3952): adding NET_RAW
             makes Pod Security ``baseline`` refuse the pod, dropping never does.

``runAsUser`` / ``runAsGroup`` pin the image's ``app`` uid (1000) so
``runAsNonRoot`` is verifiable against the image's named USER. They are left
out on OpenShift, whose restricted SCC assigns the uid from the namespace
range and refuses a pinned one (#3852). There, api / worker get nothing from
this helper (they keep the SCC's own context and openshift.workerNetRaw), and
only beat / migrate add the hardening restricted-v2 admits.

Returns the YAML for the ``securityContext:`` VALUE (without the key), or
nothing.
*/}}
{{- define "spatiumddi.backendContainerContext" -}}
{{- $openshift := include "spatiumddi.isOpenShift" .root -}}
{{- if or .full (not $openshift) -}}
runAsNonRoot: true
{{- if not $openshift }}
runAsUser: 1000
runAsGroup: 1000
{{- end }}
{{- if .full }}
allowPrivilegeEscalation: false
capabilities:
  drop: ["ALL"]
{{- else }}
capabilities:
  drop: ["CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT", "AUDIT_WRITE"]
  {{- with .add }}
  add: {{ toJson . }}
  {{- end }}
{{- end }}
{{- end -}}
{{- end -}}

{{/*
#4648 — name of the Secret carrying the DNS / DHCP agent PSK, shared by the
api / worker env and the in-cluster agents. Precedence: agentKey.existingSecret;
agentKey.value (the legacy chart-rendered <fullname>-{dns,dhcp}-agent-key
Secret); an operator-precreated <fullname>-{dns,dhcp}-agent-key found by
`lookup` (the pre-#4648 convention); else the chart-generated
<fullname>-agent-keys (templates/agent-keys-secret.yaml).
*/}}
{{/*
#5111 — can this render see a cluster? True on any reachable cluster, empty on
helm template / a GitOps diff. Shared by agent-keys-secret.yaml (generate only
when true) and the api / worker key refs (required only when true).
*/}}
{{- define "spatiumddi.agentKeysClusterVisible" -}}
{{- $name := printf "%s-agent-keys" (include "spatiumddi.fullname" .) -}}
{{- $existing := lookup "v1" "Secret" .Release.Namespace $name -}}
{{- if or $existing (lookup "v1" "ServiceAccount" .Release.Namespace "default") (lookup "v1" "ConfigMap" .Release.Namespace "") -}}true{{- end -}}
{{- end -}}

{{/*
#5111 — "true" when an agent-key secretKeyRef must stay `optional`: the operator
names the Secret (existingSecret), or the chart-generated Secret cannot be
generated on this render. Empty (required ref) otherwise.
*/}}
{{- define "spatiumddi.agentKeyRefOptional" -}}
{{- if .existing -}}true
{{- else if and (eq .name (printf "%s-agent-keys" (include "spatiumddi.fullname" .ctx))) (not (include "spatiumddi.agentKeysClusterVisible" .ctx)) -}}true
{{- end -}}
{{- end -}}

{{- define "spatiumddi.dnsAgentKeySecret" -}}
{{- $legacy := printf "%s-dns-agent-key" (include "spatiumddi.fullname" .) -}}
{{- if .Values.dnsAgents.agentKey.existingSecret -}}
{{- .Values.dnsAgents.agentKey.existingSecret -}}
{{- else if or .Values.dnsAgents.agentKey.value (lookup "v1" "Secret" .Release.Namespace $legacy) -}}
{{- $legacy -}}
{{- else -}}
{{- printf "%s-agent-keys" (include "spatiumddi.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "spatiumddi.dhcpAgentKeySecret" -}}
{{- $legacy := printf "%s-dhcp-agent-key" (include "spatiumddi.fullname" .) -}}
{{- if .Values.dhcpAgents.agentKey.existingSecret -}}
{{- .Values.dhcpAgents.agentKey.existingSecret -}}
{{- else if or .Values.dhcpAgents.agentKey.value (lookup "v1" "Secret" .Release.Namespace $legacy) -}}
{{- $legacy -}}
{{- else -}}
{{- printf "%s-agent-keys" (include "spatiumddi.fullname" .) -}}
{{- end -}}
{{- end -}}

{{/*
#6289 — the startup probe of the api's process (the api and the slot-image
mirror). Takes the merged ``probes`` map; renders nothing with
``startup.enabled: false``. The numbers are repeated here so that a values set
without the key (``helm upgrade --reuse-values`` from an older release) still
gets the probe. mergeOverwrite keeps an explicit 0 / false.
*/}}
{{- define "spatiumddi.apiStartupProbe" -}}
{{- $p := mergeOverwrite (dict "enabled" true "initialDelaySeconds" 0 "periodSeconds" 5 "timeoutSeconds" 5 "failureThreshold" 120) (deepCopy (.startup | default dict)) -}}
{{- if $p.enabled }}
startupProbe:
  httpGet:
    path: /health/live
    port: http
  initialDelaySeconds: {{ $p.initialDelaySeconds }}
  periodSeconds: {{ $p.periodSeconds }}
  timeoutSeconds: {{ $p.timeoutSeconds }}
  failureThreshold: {{ $p.failureThreshold }}
{{- end }}
{{- end -}}
