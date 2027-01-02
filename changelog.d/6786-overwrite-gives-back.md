### Fixed

- A DHCP import's Overwrite, and a reservation that is gone from a Windows server, now give an address with a DNS alias or device record back to the host the reservation had taken it from, instead of leaving it under the deleted reservation's name and MAC. The preview and the result name the addresses that go back. Deleting a scope that gives an address back no longer locks its DNS zones out of order (#6786).
