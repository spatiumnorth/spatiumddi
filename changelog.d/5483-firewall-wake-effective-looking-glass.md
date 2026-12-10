### Fixed

- Appliance firewall: the Effective render now includes the drop-log rule when firewall logging is on (so its hash matches what the node receives), policy / rule / alias / posture / logging writes wake every node's heartbeat at once and invalidate the policy cache on every API replica, and a deleted `looking-glass` role policy can be recreated (#5483).
