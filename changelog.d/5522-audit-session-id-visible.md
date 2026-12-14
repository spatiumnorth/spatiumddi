### Fixed

- The audit log no longer shows `revoked_session_id` as `[redacted]` on `session.refresh_reuse_detected` and `session.revoke` rows: a session id (a UUID) is an identifier, not a credential, so it is shown; tokens, cookies and any non-UUID value under a `*session_id` key stay redacted (#5522).
