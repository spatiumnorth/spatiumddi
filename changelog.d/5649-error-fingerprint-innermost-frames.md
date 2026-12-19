### Fixed

- Diagnostics: unhandled exceptions are now grouped on the Errors page by where the app raised them, not by the ASGI middleware frames every API request shares, so two unrelated `ValueError`s no longer land on one row. Errors captured before the upgrade keep their old row; the same crash after the upgrade starts a new row (#5649).
