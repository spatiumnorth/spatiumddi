### Fixed

- The API no longer logs an `SAWarning: Cannot correctly sort tables` at every start; the three circular foreign-key pairs (IP address / DNS record, IP address / nmap scan, ASN / provider) are now declared so the schema sorts cleanly, and the startup backup-catalog check no longer sorts tables it only needs names of.
