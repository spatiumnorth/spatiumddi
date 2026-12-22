### Fixed

- After a DHCP agent restart, a device that left with an unexpired lease no longer reads as present, and its address no longer turns Alive. A lease counts as seen when Kea granted or renewed it, not each time the agent reports it again. Leases polled from Windows DHCP are unchanged: each poll still counts (#6144).
