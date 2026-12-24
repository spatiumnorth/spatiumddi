### Fixed

- A subnet or block is now recorded as an instance of an IPAM template only when the caller could write every value a later "Reapply across all instances" would stamp. Apply (and creating from a template with values of your own) still writes what it did before; the apply response reports `instance_recorded`. An existing record is left as it is.
- With an API token limited to certain DNS zones, subnet create, subnet plan validate and apply, and template create and edit now refuse any other zone id with the same 403 whether or not that zone exists. Subnet plans are held to the token's zones like direct creates.
