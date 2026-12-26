### Fixed

- **The database comes back on a node that reboots while another
  control-plane node is lost (#6562).** With one of three nodes gone, a
  live node that rebooted did not get its copy of the database back, and
  after the second one, as in an upgrade, there was no database and no
  sign-in until the lost node returned. After a demote that had failed
  half way (#6399) one reboot of the seed was enough. CloudNativePG starts
  no copy while it waits for the pod on the lost node. The supervisor now
  sets the lost copy aside once its node has been away for five minutes and
  a live node waits for its own. When the node is back, its copy goes on
  with the data it has. One that was still being made when the node was lost
  is made anew.
