### Fixed

- **A DHCP server no longer hangs for a minute when its container is stopped (#6687).**
  The agent in the container is sent its stop signal twice. When the second
  arrived while the first was being logged, the agent waited for itself until it
  was killed after 60 seconds, and the node gave no lease in that time. An
  upgrade, a settings change that restarts the server and a node's reboot could
  all run into it. The DNS and Looking Glass agents had the same handler and are
  changed as well. A stop of a DHCP server or a Looking Glass is also no longer
  logged as a crash.
