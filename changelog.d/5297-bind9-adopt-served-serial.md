### Fixed

- A BIND9 zone whose change still reached named in several updates (one change over about 60 KB, or a failed batch replayed one op at a time) is no longer left reading out of sync with nothing pending: when the group's only server reports a later served serial, the control plane takes it (forward only, never for an inline-signed zone). Groups with several servers keep reporting the serial as it is. ([#5297](https://github.com/spatiumnorth/spatiumddi/issues/5297))
