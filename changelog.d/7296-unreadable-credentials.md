### Fixed

- Entering the credentials of a Windows DNS, Windows DHCP or FortiGate DHCP server again saves them when the stored ones can no longer be decrypted, instead of failing with an internal server error, and renaming such a FortiGate server works. An entry that is not complete on its own is refused with the fields to enter, as are a connection test that would use the unreadable credentials and a partial set for a cloud DNS server (#7296).
