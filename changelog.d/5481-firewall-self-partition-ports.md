### Fixed

- Appliance firewall: the guard that refuses a ruleset which would cut a live control-plane member off now checks the API server (6443) and kubelet (10250) ports as well as etcd (2380), and requires every live peer to be inside each rule's source scope, so disabling the `kubeapi` rule or a `firewall_extra` line that accepts 2380 from one address no longer slips through (#5481). Test-apply with auto-revert is still not wired.
