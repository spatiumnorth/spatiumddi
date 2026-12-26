### Fixed

- **A control-plane member that was replaced joins again when you promote
  it (#6514).** After a Replace of a box that was still running, or that
  came back later, the box never got back into the cluster. A promote
  left its row at `joining` for good, without a reason, and the way out
  was to reboot the box or to remove its database files by hand. The box
  now restarts its own k3s once the promote lets it back in, and it is a
  member again within a few minutes. DNS and DHCP on that box restart
  with it. A box whose k3s had started again by itself did join, but its
  first pods could take an address of its old pod network. They then
  reached nothing, the row stayed at `joining`, and DNS and DHCP stayed
  away. Those pods now wait for the new network. A box that is still a
  member, or that nobody promoted, is left alone. The first node of the
  control plane and the box both need this release for it. A row that
  stays at `joining` because the box is switched off or cannot reach the
  control plane now says so.
