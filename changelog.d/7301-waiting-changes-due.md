### Fixed

- **Changes waiting for a hosted zone go out as soon as the zone is there
  (#7301).** At DigitalOcean, Linode, Vultr and Hetzner a change that was still
  waiting for another try kept its pause of up to 15 minutes after the zone had
  been taken. It is now sent at once, in the order the changes were made.
