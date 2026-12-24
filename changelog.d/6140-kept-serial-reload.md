### Fixed

- In a DNS group with views, a record change no longer reloads every zone whose serial the DNS agent had kept ahead of the database's, which after two restarts meant every signed zone (#6140).
