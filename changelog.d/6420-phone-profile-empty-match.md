### Fixed

- **A phone profile without an option 60 match now reaches its scopes'
  clients (#6420).** The dialog said an empty match means always and the
  list showed "(always)", but the profile's options were sent to no
  client. This is what the Cisco and Ruckus option 43 presets produce.
  **Change to expect:** after the upgrade of the control plane and the
  DHCP agents, every enabled profile with an empty match starts to send
  its options to **every client of the scopes it is attached to**. Check
  those profiles before you upgrade, and give one a match, disable it or
  detach it if that is too wide. That includes network-boot (PXE) clients
  on those scopes: a profile's option 66 or 67 is sent to them beside a PXE
  rule's next-server and boot file, and boot firmware may follow the option
  instead. A pool restricted to such a profile's class gave no address to
  anybody before and now serves every client of its scope. Such a profile
  does not reach other scopes, and a profile with a match keeps priority
  over it. Profiles with a match are unchanged. Phone profiles reach Kea
  servers only. `voip-…-options`, the name of the second class such a profile
  renders, is refused for a client class.
