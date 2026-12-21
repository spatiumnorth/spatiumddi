### Fixed

- Editing a VLAN, an alert rule or a custom conformity policy with an empty name (or, for a VLAN, a blank one) is now refused with a 422, as the create already does, instead of storing a row with no name (#5673).
