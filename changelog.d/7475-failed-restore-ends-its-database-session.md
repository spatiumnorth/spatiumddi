### Fixed

- A restore that hit its time limit, or lost its database client, no longer leaves a statement running on the server that holds every table: the session is ended, and the failed restore is recorded in the audit log. (#7475)
