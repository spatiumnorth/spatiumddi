### Fixed

- **What an approved request made is no longer audited as an AI change** ([#6503](https://github.com/spatiumnorth/spatiumddi/issues/6503)). DNS records, DHCP reservations and addresses without a host name carried `via: ai_proposal`; they now carry `via: request` and the request's id. Rows already written stay as they are.
