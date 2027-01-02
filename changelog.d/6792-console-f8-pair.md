### Fixed

- **F8 on an appliance's console opens the pairing wizard again** (#6792). It answered "This appliance isn't an Application role" on every appliance, because it looked for the role's old name, so pairing again needed a login and `sudo spatium-pair`. When the wizard ends the console now waits for Enter, so its result can be read. The Revoke appliance dialog also states the real timing: the appliance takes its DNS and DHCP services down after two refused heartbeats, usually within a minute, not after three or "~3 minutes".
