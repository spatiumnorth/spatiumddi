### Fixed

- A DHCP reservation or pool added while an import's Overwrite of its scope runs is no longer deleted by it, and the result names what was kept. Editing a reservation during an Overwrite no longer deadlocks and fails the whole scope's import, and an add that has to wait for the import now says so instead of reporting a database failover (#6828, #6829).
