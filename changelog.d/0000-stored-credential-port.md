### Fixed

- A stored password or secret is now asked for again when an edit or a connection test would send it to another port: the WinRM port of a Windows DNS or DHCP server (including when switching HTTPS on or off moves a default port from 5985 to 5986 or back), and the port of an LDAP, RADIUS or TACACS+ provider. Spelling out the port already in use asks nothing. A credential block for a driver the server does not have is now ignored, and changing a DNS server's driver drops the stored credential, as it already does for DHCP servers.
