### Added

- **Scheduled rotation of API tokens and webhook signing secrets
  (#4738).** Each token or webhook subscription can carry a rotation
  policy (every N days, with an overlap window); it is off until set.
  A token is replaced by a successor and the old one keeps working to
  the end of the overlap, and a webhook delivery carries both
  `X-SpatiumDDI-Signature` (old secret) and the new
  `X-SpatiumDDI-Signature-Next` until the overlap closes, so no
  consumer breaks mid-rotation. Rotate-now and one-time pickup of a
  scheduled rotation's new value are in the API and the Administration
  pages, every step is audited without a secret, and a rotated secret
  nobody has collected raises the existing `secret_expiring` alert.
  The new `find_rotation_policies` Copilot tool is read-only.
  Agent pre-shared keys are not rotated yet.

### Migrations

- `a4d7e2b95c13` — #4738, rotation policy and overlap-window columns on
  `api_token` and `event_subscription`.
