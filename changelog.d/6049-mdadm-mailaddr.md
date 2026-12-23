### Fixed

- **Mirrored appliances no longer show a failed array monitor unit** ([#6049](https://github.com/spatiumnorth/spatiumddi/issues/6049)). The installer's `mdadm.conf` named no mail address, so `mdadm --monitor` refused to run: the daily `mdmonitor-oneshot.service` failed on both slots, and `mdmonitor.service` failed on slot B before its first upgrade. New installs write `MAILADDR root`, and an existing install's file gains it at the first boot of this release. A slot B that has never been upgraded keeps the old file below `/etc` until an upgrade rewrites that slot.
