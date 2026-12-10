### Fixed

- An expired DHCP lease keeps the host name it was last seen with, instead of losing it when Kea reclaims the lease with an empty host name (#5510).
