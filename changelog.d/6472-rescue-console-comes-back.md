### Fixed

- Appliance ISO: leaving the rescue shell, or the shell left after a cancelled install, with Ctrl-D or `exit` left a black console, and Alt+F2 kept trying to log in a user that does not exist. The rescue screen now comes back (after the installer, a new shell), and Alt+F2 to F6 show a normal login prompt (#6472).
