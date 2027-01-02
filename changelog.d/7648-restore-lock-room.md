### Fixed

- A full restore takes a lock on every table and index, close to what a PostgreSQL with default settings can hold. The Compose files and the chart's own PostgreSQL now set `max_locks_per_transaction=256` (the database restarts once with the upgrade), and a restore that runs out of locks on another PostgreSQL says which setting to raise (#7648).
