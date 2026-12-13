### Added

- **Appliance: manage additional network interfaces (#4428).** From
  Appliance, Fleet, the node, Network interfaces, and from the API:
  static IPv4 / IPv6 addresses, 802.1Q VLAN sub-interfaces, static
  routes (for example back to a DHCP relay's subnet), MTU and link
  up/down. A change that could cut the node off (the primary interface,
  overlapping subnets, a route covering the cluster's own addresses, a
  default route) is refused with the reason. An applied change that
  leaves the node unable to reach the control plane is rolled back by
  the node itself and reported as `reverted`. The copilot gains
  `find_appliance_network_interfaces` (on) and
  `propose_appliance_network_interfaces` (off by default).
  Screenshot: none — the Network interfaces section of a paired appliance's drilldown; the demo has no appliance

- **Appliance network interfaces: reboots, busy runs, unchanged
  interfaces and DHCP sockets (#4428).** A reboot inside the confirm
  window now always reverts the change: the window remembers which boot
  armed it, a confirmation from a later boot does not count, and the node
  reports `reverted` with the reason. A change saved while another run
  holds the node's lock is no longer left waiting: the run waits for the
  lock, and the node's periodic check applies anything still waiting,
  including right after boot. Applying a change only brings up the
  interfaces whose configuration changed (or that are down), so the
  others no longer drop a packet. The overall apply state reads `pending`
  while the current set has not been applied. The DHCP agent now watches
  the addresses on the interfaces Kea serves and has Kea re-open its
  sockets when they change, so a scope on an interface or VLAN added or
  re-addressed after Kea last loaded its configuration starts answering
  without another DHCP change.
  Screenshot: none — behaviour of the same section, no new screen

### Migrations

- `f4a7d2c81e59` — #4428, adds `appliance.desired_network_interfaces`.
