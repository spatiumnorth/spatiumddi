### Fixed

- **A Proxmox machine has its DNS name again after a stop or a restart of its
  node (#7045).** The sync takes the address of a machine that is stopped, or
  whose node is offline, out of IPAM, and the name that "Sync DNS" had
  published out of DNS. When the machine came back only the address did, so
  DNS answered that a running machine does not exist. The sync remembers now
  what it withdrew, and publishes it again when the same machine is back at the
  same address. It does not when the name was given to something else in the
  meantime, when the machine has another name in IPAM by then, or after 30
  days. The audit log lists both.
