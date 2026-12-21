### Fixed

- An edit that sends `null` for a field that must have a value (a conformity policy, firewall policy or alias, application, MAC block, DNSBL list or its settings, firewall feed, multicast domain or group, OT device or zone, IPAM template, looking-glass collector) is now refused with a 422 that names the field, instead of a 500 (or, on an IPAM template, a false "Template name conflict"). ([#5741](https://github.com/spatiumnorth/spatiumddi/issues/5741))
