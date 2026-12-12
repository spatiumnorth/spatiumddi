### Fixed

- **Edit Custom Field no longer puts back a select field's choice another client added or removed while the dialog was open.** The Save re-reads the field and applies only the choices you added or removed onto what is stored, keeping the stored order. A Save that only reordered the choices is refused, with words, when someone else changed them meanwhile (#5390).
