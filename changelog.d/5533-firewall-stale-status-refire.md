### Fixed

- Appliance firewall: once a refused `firewall_extra` line was removed, the node kept reporting `error:dry-run-post` forever, because the restored drop-in already matched the applied hash and nothing re-applied it. The supervisor now re-applies once when the hash matches but the runner's last status is not `ok`, with enforcement on or off, and does not retry a failing apply in a loop. (#5533)
