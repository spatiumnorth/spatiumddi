### Fixed

- The regular sync of an integration reads each target again just before it syncs it. A target that was switched off, deleted or changed while an earlier one was being synced was still asked, with its old settings (#7610).
