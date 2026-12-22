### Fixed

- The appliance no longer trips a systemd ordering cycle (`sockets.target` -> `ssh.socket` -> `spatium-ssh-hostkeys.service` -> `spatium-live-bootstrap.service` -> `basic.target`) on every boot: both units now opt out of the default dependencies, so host keys are still created before sshd accepts a connection without systemd deleting a job to break the loop.
