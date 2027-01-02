### Fixed

- **Fleet asks before a reboot that takes the control plane away
  (#6608).** With one of three control-plane nodes lost, **Reboot host**
  and **Schedule OS upgrade** on the row of another were accepted
  without a word, and nobody could sign in on any node until that one
  was back. Fleet now names the lost node, says what the reboot means,
  and goes on once you confirm it. It does not ask when a majority is
  left, or on the row of the lost node. It does ask while a control
  plane has two nodes, as after a **Replace**, because it needs both.
  An API client gets a 409 with the code `control_plane_outage`, and
  resends with `acknowledge_control_plane_outage: true`.
