### Fixed

- **A power cut just after Kea's hourly lease-file clean-up no longer loses every DHCP lease.** Kea never syncs its lease files to disk, so both could come back empty. The DHCP agent now syncs them, the clean-up's new files at once and the live file every few seconds, and keeps the last synced copies until the new ones are on disk, so a cut takes about the last few seconds of leases instead of all of them (#6347).
