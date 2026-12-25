### Fixed

- **An upgrade finishes on a control plane that has lost a node (#6516).**
  The api, the worker and the web UI run one copy per node, and a rollout
  replaces one at a time. A copy whose node was gone counted as that one,
  so no other could stop, the new one stayed Pending, and the control plane
  ran the old release for good. The backup of a larger control plane
  restored onto one node ended the same way. The chart now counts the nodes
  when it is rendered and lets the rollout do without those copies, and the
  supervisors' own rollout follows the same rule. A control plane that is
  stuck already comes free by upgrading it to this release. A node that only
  reboots changes nothing, and the number of copies stays as it is. On one
  node, Redis' first copy also gets the node back when the second one took
  it after a reboot, and a web UI whose count changed in the middle of a
  rollout no longer stays on the old release. Bring a lost member back, or
  replace it and let the replacement join, before an upgrade all the same:
  while it is away, nobody can sign in while another node reboots.
