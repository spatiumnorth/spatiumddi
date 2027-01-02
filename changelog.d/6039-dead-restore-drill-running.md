### Fixed

- **A restore drill whose worker died no longer reads "Running" for good** (#6039). After 85 minutes, once nothing is running it any more, the drill's history row is stamped `error` with the reason and an audit entry is written, also for a destination that is disabled or has no drill schedule, and the page stops polling. A drill that is merely slow is left alone.
