### Fixed

- Appliance console: the dashboard no longer costs CPU in proportion to the cluster size. The tty1 and serial instances now share one kubectl snapshot per node, each refresh runs a fixed number of processes (the local kubelet stats once, one other node's per refresh in turn, instead of every node's twice), a failing apiserver is retried at 5, 10, 20, 40 then 60 s, and both console units run at low priority with a CPU cap, so a seven-node cluster no longer sees two CPUs per node spent on the dashboard (#5350).
