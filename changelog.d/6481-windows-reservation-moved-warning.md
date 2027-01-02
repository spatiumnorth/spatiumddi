### Fixed

- Saving a Windows DHCP reservation for a device that already has one on the server at another address still moves it, and now says so: the answer and the address import carry a warning naming the address whose reservation was removed, and that address is no longer left marked as Static DHCP (#6481).
