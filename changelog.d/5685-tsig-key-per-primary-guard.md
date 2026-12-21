### Fixed

- A TSIG key that a secondary or stub zone signs a primary's transfer with can no longer be renamed or deleted from under the zone: the TSIG Keys tab now refuses, naming the zone, and a zone move's preview and refusal name a per-primary key the target group lacks.
- Restoring a zone from the Trash is refused when a per-primary TSIG key it names no longer exists in its group.
