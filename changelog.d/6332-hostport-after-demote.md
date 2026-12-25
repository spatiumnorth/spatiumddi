### Fixed

- **Appliance: a pod's `hostPort` answers again after its node leaves the
  cluster and joins it back (#6332).** When a control-plane node was demoted
  and promoted again with no reboot in between, a port that one of your own
  pods publishes on the node (`hostPort`) no longer answered there until the
  node was rebooted: the network rule of the pod from before the demote still
  came first. The node now removes those rules when it leaves or joins a
  cluster. SpatiumDDI's own services do not publish their ports this way and
  were not affected.
