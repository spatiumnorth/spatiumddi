### Fixed

- **Redis has all its copies again after a Replace (#6719).** When a
  control-plane member was replaced and another one rebooted before the
  replacement had joined, two of the three Redis copies ended up tied to
  that one node. It ran one of them. The other one waited for good, also
  with the replacement there, and the Redis row on Cluster → Overview
  stayed at 2/3. When the node with the Redis master was then lost too, no
  background job ran until it was back. The copy that waits now moves to
  a node that has none, about a minute after that node is Ready, and
  fetches its data from the master. If it was the master itself, that
  waits until the other two have chosen another one, so nothing in Redis
  is lost. A cluster that is in this state already comes out of it with
  the upgrade.
