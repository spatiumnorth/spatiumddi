### Fixed

- Windows cutover: the runbook and checklist of a plan that moves only DNS zones no longer tell you to stop the Windows DHCP service, and one that moves only DHCP scopes no longer stops DNS. Each command that acts on a whole server now says to run it only when nothing in use is left on that server (#7393).
