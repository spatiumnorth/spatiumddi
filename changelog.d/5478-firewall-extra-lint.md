### Fixed

- The appliance `firewall_extra` check now rejects what `nft` refuses (ports outside 1-65535, invalid or hostname addresses, wrong address family, unbalanced braces or quotes) and checks text after a `comment "..."` value instead of ignoring it. The port-22 guard also covers `reject`, port ranges and sets that include 22, and the name `ssh`. A stored line `nft` refuses is left out of the rendered firewall instead of failing the apply on every heartbeat. ([#5478](https://github.com/spatiumnorth/spatiumddi/issues/5478))
