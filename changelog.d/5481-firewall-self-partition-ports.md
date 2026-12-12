### Fixed

- Appliance firewall: the guard that refuses a ruleset which would cut a live control-plane member off from its cluster now checks the API server (6443) and kubelet (10250) ports as well as etcd (2380), and checks that every control-plane peer is inside each of those rules' source scope, so disabling the built-in `kubeapi` or `k3s-peer` rule, or replacing the peer rule with a `firewall_extra` line for one address, is refused instead of applied. The Fleet banner now says which ports it checks. Test-apply with auto-revert is still not wired (#5481).
