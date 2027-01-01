### Fixed

- **Automatic device profiling no longer stops for good in a subnet when
  a scan's job is lost (#7253).** When Redis did not answer as a new
  DHCP lease asked for its nmap scan, or lost the job later, the scan
  stayed "queued" and nothing started it again. Such a scan takes one of
  the four profiling places of its subnet. After four of them no new
  device there was profiled, and "Re-profile now" was refused. Now a
  lease whose scan cannot be sent leaves nothing behind, and its next
  renewal asks again. The nmap page and the Copilot say that the scan was
  not started, instead of leaving it queued, and **Re-profile now** says it
  in the same words. And every hour the scans
  that have had no result for two days are ended with the reason. So a
  subnet whose places are full of scans older than that is free again
  within an hour of the upgrade.
