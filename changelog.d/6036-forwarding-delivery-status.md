### Fixed

- **A failing email, webhook or syslog forwarding target now says so.**
  Settings → Audit Event Forwarding shows each target's last delivery,
  since when it has been failing and why, and superadmins see a notice
  while an enabled target is failing. UDP syslog is shown as "cannot
  tell". The API and the copilot report the same. Press **Test** on each
  email target after upgrading.
