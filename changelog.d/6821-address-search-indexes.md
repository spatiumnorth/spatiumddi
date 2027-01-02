### Highlights

- **Searching IP addresses is about 30 times faster on a large install.** With 300,000 addresses, a full host name is found in about 0.05 seconds instead of 1.5 (#6821).
- **A large subnet import no longer holds up everyone else.** Changes and sign-ins go on while it runs; a file that moves the gateways of thousands of existing subnets can still make them wait (#6312).
- **After a long DHCP server outage, lease reports are taken at once** instead of being refused for minutes while expired leases are cleaned up (#6447).
- **Finding an address by its MAC no longer reads the whole address table,** so switch polls and discovery keep their pace as IPAM grows (#6411).
- **Installing an appliance is quicker.** Three waits of about 90 seconds are gone: the restart after an install, the restart after a RAID1 install, and leaving the rescue shell (#6105, #6336, #6398).
- **Recovering a cluster is easier.** A replaced control-plane node joins again when you promote it, and an upgrade that was cut short can be tried again on a small node (#6514, #6216).

### Changed

- **Searching IP addresses is about 30 times faster on a large install (#6821).** With 300,000 addresses, finding one by its full host name took about 1.5 seconds and now takes about 0.05; ten such searches at once went from 7.6 seconds to 0.3. Parts of a host name, FQDN, IP address or MAC gain as much, and descriptions and the Copilot's address lookup are faster too. Measured on a virtual test appliance, so your own times will differ. The upgrade builds three new indexes, a few seconds per few hundred thousand addresses; addresses can still be edited meanwhile.
