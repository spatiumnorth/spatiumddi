### Fixed

- The Proxmox mirror no longer deletes the addresses of a running VM or container when its guest agent or interfaces question does not answer, for instance during a restart. They and their DNS records are kept until the machine answers, is stopped or removed, or has its guest agent option turned off (#6989).
