### Changed

- RADIUS and TACACS+ sign-in now treats spellings of a name that differ only in upper and lower case as the same person, who has one account. Where an install already holds several accounts for one person, a disabled one refuses every spelling until an administrator re-enables or deletes it, and otherwise the oldest is used. No new account, from a sign-in through any external provider or from **Users → New User**, can take a name that differs from an existing one only in letter case.
