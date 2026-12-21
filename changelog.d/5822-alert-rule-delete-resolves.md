### Fixed
- Deleting an alert rule while one of its alerts is open now resolves that alert first, so webhook subscribers receive `alert.resolved` for it instead of the alert vanishing with the rule.
