### Fixed

- **Delete Group now names the sign-in mappings that are deleted with it** (#6831). The people who sign in only through one of them are refused at their next sign-in, and the dialog did not say so. It also counts the time-bound grants that go with the group. `GET /api/v1/groups/{id}/delete-impact` returns both.
