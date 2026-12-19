### Fixed

- DNS scheduled changes: scheduling an edit of a record's priority, weight or port is now checked when you schedule it, with the same per-type rules as an immediate edit, instead of being accepted and failing only when it runs (#5762).
- DNS scheduled changes: scheduling an edit that gives a record a name or value BIND's check-names refuses (an MX target or A-record name with an underscore, say) is now refused when you schedule it, with the same message as an immediate edit, instead of being accepted and failing when it runs (#5762).
