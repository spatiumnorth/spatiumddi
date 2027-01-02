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
  list, and unblocking removes the entry. SpatiumDDI removes only the Deny
  entries it added: entries added by hand are kept and listed under
  **MAC Blocks**. Entries an earlier release wrote are taken over at the first
  sync when their text is exactly what that release wrote for a block that
  still exists at the upgrade (disabled and expired ones are then removed);
  others, such as one for a block edited after it was pushed, stay and are
  listed too. **Check before upgrading:** an old entry for a block DELETED
  before the upgrade stays, and refuses that device a lease once the Deny list
  is switched on. Find these with `Get-DhcpServerv4Filter -List Deny` or under
  **MAC Blocks**, and remove them on the Windows server. **Note:** turning the
  Deny list
  on also enforces those entries. Test Connection shows the server version.
