### Fixed

- Administration, Users: the Reset password dialog, its outcome and the Revoke all API tokens confirm no longer say the user's API tokens "keep working" or are "still active" after a reset. A reset makes the user change their password, and every call with their tokens is refused (403) until they do; the text now says so, and that revoking the tokens ends them for good (#5950).
