### Fixed

- **The support bundle on an appliance holds the API and Redis logs again
  (#6471).** A pod with more than one container gave one line saying a
  container name must be specified. The bundle and the diagnostics bundle now
  hold one file per container (`<pod>.log` for the main one,
  `<pod>.<container>.log` for the others, `….previous.log` after a restart),
  a log that cannot be read is listed in the preview, and the appliance's pod
  log view answers for those pods. The console
  now waits up to five minutes for the bundle, which reads more logs than it
  did and can take longer than a minute on a three-node appliance.
