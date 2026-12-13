### Fixed

- Appliance chart: the DNS, DHCP and Looking Glass agents now read their pre-shared key from a per-workload Secret (`<workload>-agent-key`) through `valueFrom.secretKeyRef`, as the Kubernetes chart already does, instead of carrying it as a plain value in the pod template. A rotated key changes a pod-template checksum, so the pods roll and pick it up. The key values and where they come from are unchanged, so upgrades need no action. `charts-render-check.sh` now fails any render that carries an `*_AGENT_KEY` as a literal env value.
