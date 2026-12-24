### Fixed

- **A promoted node no longer starts its cluster join before its firewall
  is open (#6252).** The join order and the new firewall peers reach a node in
  one heartbeat, and the join was started first. On a busy host k3s could stop
  before the firewall was handed over, so the join timed out after 15 minutes
  and left a half-joined etcd member that needed Fleet's Replace. The join now
  waits until the node has loaded the ruleset that opens the etcd ports. If it
  is not loaded after 5 minutes, the node reports a failed join with the reason
  and changes nothing.
