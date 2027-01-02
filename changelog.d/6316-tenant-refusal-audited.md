### Fixed

- A tenant user's refused request now leaves a `denied` row in the audit log, as any other signed-in user's does, and so does the refusal of an API token bound to subnets or zones. The console no longer sends the requests a tenant user is always refused, so browsing does not fill the log (#6316)
