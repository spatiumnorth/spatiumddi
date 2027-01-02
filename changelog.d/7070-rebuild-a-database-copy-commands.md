### Fixed

- **The commands to rebuild a stuck database copy work as written (#7070).** The
  troubleshooting guide, the appliance guide and the supervisor's own advice
  named a command of a `kubectl` plugin first. The appliance does not have that
  plugin, and `kubectl` refused the line as it stood in the guide. They now give
  the two plain `kubectl` commands, with the name of the copy in the supervisor's
  advice.
