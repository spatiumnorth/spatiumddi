### Fixed

- A BIND9 zone no longer serves a serial one later than the control plane assigned (and reads as drift) when a bulk change's record ops straddled two agent polls: a full page of pending ops now carries the rest of the zone's change with it. A single change of more than 200 ops (or 40,000 bytes) in one zone still reaches named in more than one update.
