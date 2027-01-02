### Fixed

- **Promoting a control-plane node no longer stops sign-in while its copy of the
  database is made (#7107).** With synchronous replication saved as *Required*,
  the database was told to wait for a new replica as soon as one was asked for,
  minutes before it existed. Nobody could sign in or save anything in the
  meantime. This showed after a restore onto one rebuilt node, when the other
  nodes were promoted again. The same happened when *Required* was saved while a
  replica was away. Now the database waits for a replica only once that one is
  ready and streams. One that goes away later still stops writes, as *Required*
  says.
