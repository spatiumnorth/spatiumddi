### Fixed

- IPAM dialogs now show custom fields to a user who can read or write that kind of row, such as a role scoped to one subnet, and the address fields to a user who can write addresses through a subnet or address set grant. The custom-field definitions list no longer needs the separate `custom_field` grant for them; changing definitions still does. (#5162)
