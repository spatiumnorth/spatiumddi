### Fixed

- **A mail recipient the server refuses is now reported (#7579).** When a
  mail server takes one recipient of a target and refuses another, Test says
  so, the target reads as failing and names the refused address with the
  server's words. The accepted recipients are not sent the mail again.
