### Fixed

- Creating or editing an IPAM template now checks the editor's rights on the DNS zones, DNS server group, DHCP server group and DDNS domain it names, by the same rules as applying a template, and refuses with a 403 otherwise. A value left as it was is not checked, so templates saved before the upgrade keep working and can still be edited. Editors with `write` on every subnet (for a subnet template) or every IP block (for a block template) are not affected.
