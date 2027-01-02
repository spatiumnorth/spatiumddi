### Fixed

- A webhook or audit forward target saved under a name already in use is refused with a plain 409, not the database's own error text (#6979).
- An agent with an unreadable token is refused with "Invalid token:" once, not twice (#7124).
- The etcd snapshot list no longer fails when a snapshot's size is written as a Kubernetes quantity such as "20820k" (#7066).
- After an address import, the audit log shows the status that was stored, also when a Static DHCP reservation could not be made (#6696).
- A subnet's address export with UniFi clients or Kubernetes pods in it can be imported again. The import still does not give those two statuses to a new or different row (#6942).
- "Top owners by IP count" no longer counts network and broadcast addresses or addresses that are available (#6810).
- On a DHCP HA pair, the Resize and Split previews and two Copilot previews count each active lease once (#6889).
- The Looking Glass session list shows how many of a session's routes are RPKI invalid, from the next route update on (#7020).
- Copilot cost: gpt-4.1 and gpt-4.1-mini have their own prices, Claude Opus 4.7 is priced correctly, and a model that is not in the price list is shown as not metered instead of taking a similar name's price (#7027).
- Forwarded messages about a change request say what became of it (waiting, refused, withdrawn, carried out, failed, expired) and no longer end in "(success)" (#7058).
- Docker Compose: health checks that time out no longer pile up as zombie processes in the api, worker and beat containers. Re-download the compose file to get this (#7072).
