### Fixed

- Deleting an auth provider now says that its accounts' sessions end and their API tokens keep working, shows how many are active, and takes the same opt-in `revoke_api_tokens` as the password reset and provider link; the audit row and the `204`'s `X-API-Tokens-Revoked` / `X-API-Tokens-Live` headers record the count.
