### Fixed

- Turning a feature off now stops its alert rules and resolves its open alerts for every feature the Features page names, not only DNS, DHCP and router advertisements: TLS certificate monitoring, Circuits, Services, ASNs, BGP Looking Glass, Domains, Scheduled Wake-on-LAN, New device watch and DNSBL rule types no longer keep evaluating (and escalating) while their feature is off. (#5360)
