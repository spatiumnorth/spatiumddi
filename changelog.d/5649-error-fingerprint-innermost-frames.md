### Fixed

- Diagnostics: unhandled exceptions are now grouped on the Errors page by where the app raised them (the two innermost app frames: file and function, not line number), not by the ASGI middleware frames every API request shares, so two unrelated `ValueError`s no longer land on one row. Upgrade: errors captured before the upgrade keep their old row and stop being bumped; the same crash after the upgrade opens a new row, and a crash that is a different place in the code gets its own row (#5649).
