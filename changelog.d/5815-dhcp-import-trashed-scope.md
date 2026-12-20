### Fixed

- DHCP import no longer lets Overwrite delete a scope that is in the Trash for good, together with the IP addresses its reservations kept: the commit refuses that scope with a message to restore it from Trash or skip it.
