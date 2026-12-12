### Fixed

- Edit IPAM Template no longer puts back another client's change to a tag or custom field when the Save changed a different one. Save re-reads the template and applies only the keys you changed; a key you and someone else both changed refuses the Save with a message instead of overwriting.
