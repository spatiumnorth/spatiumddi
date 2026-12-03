### Fixed

- Opening the sign-in page with no session no longer logs a failed `POST /api/v1/auth/refresh` (401) in the browser console: a refresh with no cookie now answers 200 with a null `access_token`, while an invalid, expired or revoked cookie is still 401 (#5204).
