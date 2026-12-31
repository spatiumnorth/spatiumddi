### Fixed

- **An SMB backup destination reaches its files with its own port, user
  and password (#7130).** They were used for the sign-in alone, and the
  files were then reached on port 445, through whatever session was open
  to that server. So a server on another port could not be used, a backup
  could be written as the user of another destination on the same server,
  and Test connection passed with a wrong password while an older session
  was open. Each operation now signs in with the saved settings and closes
  its connection afterwards. A path that a DFS server sends on to another
  file server works too. After the update, press Test connection on each
  SMB destination: one with a wrong password, which worked through another
  one's session until now, fails from now on, and so does one with Force
  SMB3 encryption at a server that has none, which was used without
  encryption. An archive that was written as another user stays that
  user's file. Where only its owner may delete a file, the retention
  cannot remove it: delete it there yourself.
