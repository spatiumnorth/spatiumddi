### Fixed

- A restore drill now keeps its scratch-database lock, and saves its verdict, on a Postgres with a short `idle_in_transaction_session_timeout` or `idle_session_timeout`. The server could end the drill's idle connections part way through, which left the scratch database open to the orphan cleanup and the drill shown as still running (#5926).
