### Fixed

- The appliance firewall runner now keeps the previous role drop-in when a new rendered body is refused by the `nft` dry-run, instead of deleting it. A bad overlay rule or `firewall_extra` line is reported as a failed apply and the working rules stay in place across the next reboot or reload.
