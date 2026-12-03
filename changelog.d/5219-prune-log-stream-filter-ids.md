### Fixed

- Audit Event Forwarding: deleting a DNS or DHCP server group or server now takes its id out of every syslog target's DNS query log / DHCP activity log filter, so a filter that named only the deleted object no longer silently forwards none of the stream; the Edit dialog also shows any stored id that names nothing as a "(deleted)" entry that can be unticked (#5219).
