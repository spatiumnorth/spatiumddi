### Fixed

- **Applying a subnet or block template follows the same rules as
  editing the row (#26).** With a write grant on one subnet or block
  only, an apply that would change a setting or DNS zone the edit
  refuses is refused too, and nothing is written. A resource-scoped API
  token cannot stamp a DNS zone it was not given, on apply, on reapply
  (the instance is listed as skipped) or when creating a subnet from a
  template.
