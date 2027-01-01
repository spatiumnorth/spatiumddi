### Fixed

- **Backup retention only deletes the archives that the destination itself made**
  (#6578). Two destinations, or two installs, sharing a folder, bucket or
  repository deleted each other's backups. Archive names now end in an owner tag,
  and "latest" and restore drills prefer the destination's own newest archive.
  **Check your backup storage after upgrading:** archives made before this
  release, including your own, are now kept until you delete them. Run now says
  how many were left alone and the archive list marks them, and **Delete old
  backups…** there removes the untagged ones after naming each. An install still on an
  older release that writes to the same place still deletes everything there, so
  upgrade it too.
