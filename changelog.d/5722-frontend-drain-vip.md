### Fixed

- **A multi-node appliance's VIP no longer refuses new connections while
  the web pods roll or a node drains (#5722).** Each web pod runs on its
  node's host network behind the control-plane VIP
  (`externalTrafficPolicy: Local`), and MetalLB announces the VIP from
  every node whose pod is ready or still serving. nginx closed its ports
  as soon as it was told to stop while its pod still counted as serving,
  so the node kept the VIP: in BGP mode the router kept sending a share of
  new connections there for 6 to 24 s (one `rollout restart` failed 12 in
  43 s), and in L2 mode, where the VIP sits on one node, every new
  connection failed while that node's pod stopped. The frontend now drains
  first: a preStop hook marks the pod draining, `/nginx-health` answers
  503, the readiness probe (now every 2 s) takes the pod out of the
  Service and MetalLB takes its node off the VIP while nginx still serves,
  and nginx stops only after `frontend.preStopSleepSeconds` (20, inside
  the pod's usual 30 s grace period). `frontend.minReadySeconds` (15)
  holds a roll on each new pod until its node is announced again, so a
  three-node roll takes about a minute longer. The drain's length comes
  from the frontend-drain ConfigMap (0 with one replica), so a one-node
  install stops as before and the first promotion does not roll the
  seed's web pod. In BGP mode a new connection can still wait 1 to 8 s
  (TCP retries it) at each web pod stop: the router hears of the
  withdrawal through MetalLB and frr-k8s several seconds after the node
  stopped taking new connections.
