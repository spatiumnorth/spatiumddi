### Fixed

- **A rolling upgrade no longer starts while a copy of the database is missing
  (#7069).** The pre-flight list said "ok" with a stuck copy, because it
  judged only the copies that are connected to the primary. The upgrade then
  rebooted some of the nodes and stopped half way. The list has a new line,
  `database_copies`, which names the copy that is missing, and **Plan** is
  refused with the same words. During the upgrade, each node now also waits for
  a copy that is Ready but does not follow the primary.
