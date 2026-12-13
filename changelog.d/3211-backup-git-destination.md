### Added
- Backup destination: a git repository. Each run commits the archive under its timestamped name and pushes it, over an HTTPS token or an SSH deploy key with a pinned host key; Test connection pushes to a scratch branch (an empty commit on the real branch for a brand-new empty repository), retention removes old archives in a new commit, and a failed push fails the run with a scrubbed error (#3211)
  Screenshot: backup
