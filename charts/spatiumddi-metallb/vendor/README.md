# vendor/frr-k8s

A copy of the upstream frr-k8s Helm chart 0.0.27 (https://metallb.github.io/frr-k8s,
Apache-2.0) with ONE change: `templates/status-cleaner.yaml` sets
a retire-first rollout, `maxSurge: 0` / `maxUnavailable: 1` (#2245). The status cleaner is a hostNetwork single-replica
Deployment, so the default surge rollout can never schedule its replacement on a
one-node cluster and `helm upgrade --wait` times out. The chart exposes no value
for the strategy, and a HelmChart CR (k3s) has no post-renderer, so the chart is
carried here and referenced as a `file://` dependency. It is deliberately not
`type: Recreate`: a live Deployment keeps the defaulted `rollingUpdate` block,
and an upgrade that switches the type is refused by the API server.

On a version bump: re-pull the new chart over this directory, re-apply the
`strategy` block (grep for "SpatiumDDI patch"), and drop the patch if upstream
has gained a strategy knob. `.github/scripts/chart-rollout-strategy.py` fails the
render if a hostNetwork Deployment surges.
