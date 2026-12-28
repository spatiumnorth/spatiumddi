### Fixed

- **DNS Zone "None" no longer deletes an address's DNS aliases** (#6880). Choosing None in Edit address or Bulk edit now withdraws them, as Mark as Orphan does: they are published again when the address gets a zone back, and an alias added meanwhile waits with them instead of being served. Edit address lists the waiting aliases.
