### Fixed

- A BIND9 zone no longer serves a serial one later than the control plane assigned (and reads as drift) after a bulk change or a burst of DHCP dynamic updates. A change now reaches named in one update: the agent no longer cuts a change of more than 200 records in two, sends a lease's interleaved forward and reverse records as one update per zone instead of one per record, and a page of pending ops no longer ends inside a change. A change of more than about 60 KB of records in one zone still takes more than one update.
