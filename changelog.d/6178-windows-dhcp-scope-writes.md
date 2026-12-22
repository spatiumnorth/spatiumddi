### Fixed

- **Windows DHCP: saving a scope, editing a reservation and blocking a
  MAC now do what they say (#6178, #6183, #6180, #6173, #6184).** A
  scope save no longer sets the lease time to 0 or ignores a new one,
  or resets the scope's DNS update settings; a scope already at 0 is
  written again when you save it. A server holding a scope with an
  unlimited lease can be synced and imported again. A reservation's name and description
  can be changed, and a DNS server Windows cannot reach no longer makes
  the save fail. A call that hits a PowerShell confirmation prompt now
  fails at once instead of hanging. A MAC block now turns on the server's Deny filter
  list, and unblocking removes the entry. **Note:** deny entries added
  by hand on a server where SpatiumDDI manages MAC blocks are now
  really removed, as documented (they are logged first). Test
  Connection shows the server version.
