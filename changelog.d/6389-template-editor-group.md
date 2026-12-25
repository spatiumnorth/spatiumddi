### Fixed

- **The IPAM template editor and subnet plans no longer drop a server group you may not list from view** ([#6389](https://github.com/spatiumnorth/spatiumddi/issues/6389)): a user without rights to list DNS or DHCP server groups, such as an IPAM Editor, saw "none" for a template that had both, and "inherit" for a plan node that had them. The pickers now show "(current group)" and keep the stored group, the console no longer asks for a list the user may not read, and the template table shows group names in place of shortened ids.
