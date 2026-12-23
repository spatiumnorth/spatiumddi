### Fixed

- **A host action requested while the appliance was reloading systemd is no
  longer lost (#6253).** A trigger file written during a `daemon-reload` was
  never picked up, so a promoted node could read `joining` for good, and the
  same applied to leave, restore, reboot, rollback and the host settings. A
  timer on the appliance now starts such a runner within about a minute. A
  trigger left by an earlier boot is still not run.
