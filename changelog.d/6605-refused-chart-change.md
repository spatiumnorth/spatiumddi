### Fixed

- **A change that helm cannot apply no longer takes DNS and DHCP away
  (#6605).** One chart carries the DNS and DHCP servers of the whole
  cluster. When Kubernetes refused one change of it, the release was
  uninstalled and installed again: every server on every node stopped in
  the same second. With a value that is refused each time, a memory
  request above the limit in the chart's settings for example, DNS stayed
  away until somebody corrected it. The servers now run on as they are,
  helm tries the change again, and the corrected value is taken on by
  itself. A field of a DNS or DHCP DaemonSet that somebody set by hand no
  longer blocks the next change either: helm takes it back, as it always
  did in the end. Both hold for MetalLB, and with it for the shared
  addresses of a cluster, and for the supervisors and the database
  operator as well. APPLIANCE.md says how to see that a change was
  refused.
