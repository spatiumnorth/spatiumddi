### Fixed

- Windows DHCP: host names, which Windows reports fully qualified, are no longer folded into one label (`host-lab-example-com`) or published with the domain twice. A lease takes its first label and a reservation loses its own network's domain; names already stored that way are corrected, and their DNS records replaced, at the next sync ([#6196](https://github.com/spatiumnorth/spatiumddi/issues/6196)). A CNAME alias you added to such an address keeps pointing at the old name: check it after the first sync.
