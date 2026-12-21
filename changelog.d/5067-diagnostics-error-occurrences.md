### Added

- Diagnostics → Errors shows **First seen** and **Last seen** instead of a single ambiguous "When" column, and each error keeps its individual occurrences (newest 50, count stays exact) behind the expandable row, with a new `GET /diagnostics/errors/{id}/occurrences` route and a `find_internal_error_occurrences` Copilot tool.
