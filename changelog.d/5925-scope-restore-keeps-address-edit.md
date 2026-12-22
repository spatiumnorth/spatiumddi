### Fixed

- Restoring a DHCP scope no longer puts a reservation's old MAC and host name back on an address that was edited without the reservation (for example by a user without write on DHCP reservations). The address keeps its edit and the restore says the reservation is out of step. The duplicate-MAC warning on an address edit now names the scope to a user who can read it (#5925).
