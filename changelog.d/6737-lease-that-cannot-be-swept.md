### Fixed

- **One DHCP lease that cannot be cleaned up no longer holds up all the
  others** (#6737). The job that cleans up expired leases starts with the
  oldest and stopped at the first error, so a lease that failed every time
  kept every newer one `active`, with its address taken in IPAM and its name
  in DNS. Now only the lease that fails stays. The log names it
  (`dhcp_lease_sweep_batch_failed`), the audit row counts it
  (`leases_failed`), and the task still ends as failed.
