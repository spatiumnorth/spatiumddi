### Fixed

- **Route 53 wildcards, and aliases at Route 53 and Azure DNS.** A Route 53 wildcard can be deleted and given a second address, Sync with Servers no longer adds it again as `\052`, and its zone can be deleted; a `\052` row already stored is renamed (or moved to the Trash as a duplicate) by the next Sync. Adding a record at an alias's name no longer replaces the alias. Deleting or editing a Route 53 alias or weighted record is now refused and the record stays listed, instead of reporting success while AWS went on serving it (#7077, #7079, #7082).
