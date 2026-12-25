### Fixed

- **A three-node backup restored onto one rebuilt node no longer asks for three database instances** ([#6269](https://github.com/spatiumnorth/spatiumddi/issues/6269)). The other two nodes stayed listed as control-plane members, so pods stayed pending, and with synchronous replication on the database stopped accepting writes. A restore now takes the role from any node that the cluster you restored onto does not have, keeps its row in Fleet and names it. **Replace** on a member with no node also brings the database's instance count down.
