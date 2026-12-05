### Fixed

- Audit Event Forwarding: deleting a DNS or DHCP server group or server now takes its id out of every syslog target's DNS query log / DHCP activity log filter. When it was the only group (or server) a filter named, that stream is turned off for the target instead of widening to every entry, and an audit row on the target says why; before, the filter silently matched nothing while the Edit dialog read "none = all". The Edit dialog also shows a stored id that names nothing as a ticked "(deleted)" entry that can be unticked (#5219).
