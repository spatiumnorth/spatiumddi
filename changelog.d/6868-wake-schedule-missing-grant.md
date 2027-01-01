### Fixed

- **A wake schedule says when the grant to wake is missing (#6868).** Waking a
  host takes `write` on `subnet`, and a schedule made by a Network Editor woke
  nothing while the dialog, the run and the history said that no host matched.
  They now name the missing grant, and Run now is switched off for a user who
  lacks it. The run ends as skipped, `no_permission`.
