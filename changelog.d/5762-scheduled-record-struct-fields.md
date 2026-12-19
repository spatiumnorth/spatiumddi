### Fixed

- DNS scheduled changes: scheduling an edit of a record's priority, weight or port is now checked when you schedule it, with the same per-type rules as an immediate edit, instead of being accepted and failing only when it runs (#5762).
