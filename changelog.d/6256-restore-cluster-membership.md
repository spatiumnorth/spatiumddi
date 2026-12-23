### Fixed

- **A restore no longer makes a node leave, join or be evicted from the control plane** ([#6256](https://github.com/spatiumnorth/spatiumddi/issues/6256)). A backup taken during a promote, demote or node replacement still held it as pending, and restoring it asked for it again, so a healthy member could leave the cluster and wipe itself. A restore now keeps the control-plane membership the install has, not the backup's, and names the nodes where the two differ. Appliances only the backup knows lose their pending changes.
