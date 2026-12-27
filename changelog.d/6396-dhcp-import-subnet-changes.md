### Fixed

- DHCP import: merging the import's subnet in the last moments of the import deleted the new scope with all its reservations while both reported success; deleting or splitting it was not held back either. These changes now wait for the import and then check again (423 after 20 seconds, retry), and an import that finds its subnet gone fails with a message instead of the text about an invalid column value (#6396).
