### Fixed

- A subnet next to the first child of a Split no longer makes its own reverse zones inside the wide zone the Split handed to that child, which emptied the reverse lookups of the addresses it already held (#5670).
