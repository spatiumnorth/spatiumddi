### Fixed

- **A backup restored onto a rebuilt node with a new hostname no longer leaves the old seed stuck** ([#6270](https://github.com/spatiumnorth/spatiumddi/issues/6270)). The old row stayed the etcd seed, which could be neither revoked nor replaced, and it kept the control plane sized for three. The node that now runs the control plane is recorded as the seed, and the old row can be revoked in Fleet. On an install already in that state, restore the same backup again.
