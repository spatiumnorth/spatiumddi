### Fixed

- **A temporary right now counts for scheduled work (#6875).** A record change
  scheduled by somebody whose right comes from a time-bound grant failed at its
  time with "The scheduling user no longer has ...", and the timed run of their
  wake schedule found no host. A grant that is live at that time now counts. One
  that has run out or was revoked still stops the change.
- **A wake schedule whose owner is disabled does not run.** An account marked as
  superadmin that was then disabled still had its timed wake schedules sent.
  They are now skipped, like those of any other disabled owner.
