### Fixed

- **The IPAM template editor no longer says "none" for a server group you may not list** ([#6389](https://github.com/spatiumnorth/spatiumddi/issues/6389)): a user without rights to list DNS or DHCP server groups, such as an IPAM Editor, saw "none" for a template that had both. The pickers now show "(current group)" and keep the stored group, and the console no longer asks for a list the user may not read.
