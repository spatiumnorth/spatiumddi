### Fixed

- **Restoring an "Exclude secrets" archive no longer promises working credentials** (#6695). The success message said all credentials should be usable and to sign in again, although every local password had been cleared. It now says to reset a password by hand first, and so does the sign-in page when the restore was applied from that browser tab.
