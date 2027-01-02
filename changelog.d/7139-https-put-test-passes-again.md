### Fixed

- **Test connection of an HTTPS PUT / POST backup destination passes a
  second time too (#7139).** This kind cannot delete, so the small file of
  a test stays at the receiver, and it always had the same name. A
  receiver that never writes over a file, such as Gitea's package registry
  or a Nexus repository with its default settings, refused the next test,
  while the backups went on. Each test now sends a file with a name of its
  own, and an answer that fails names that file. One file of 16 bytes
  stays at the receiver for each test. A rule of the receiver that keeps a
  number of files or versions counts it like an archive, so use a rule by
  age there; the answer and the form say so.
