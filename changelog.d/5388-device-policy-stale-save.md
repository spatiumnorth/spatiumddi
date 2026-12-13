### Fixed

- **Edit Device Policy keeps a DHCP option or a device class another client changed while the dialog was open** ([#5388](https://github.com/spatiumnorth/spatiumddi/issues/5388)): the Save re-reads the policy and applies only the options and classes you changed onto what is stored now, instead of sending the whole map and list read at open. An option both of you changed refuses the Save with a message naming it.
