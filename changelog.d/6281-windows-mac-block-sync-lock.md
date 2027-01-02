### Fixed

- **Windows DHCP: two MAC block syncs at once no longer report a false "deny filter change refused"** (#6281). One sync now runs per server; a sync that finds the server busy queues itself again, so the change that started it is still pushed. A manual **Sync** during a running one says so and leaves the Deny list to it. Removing an entry that is already gone, or adding one that is already there with the same description, is no longer counted as a refusal.
