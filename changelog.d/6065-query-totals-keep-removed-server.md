### Fixed

- **Removing a DNS server no longer lowers past query totals** (#6065). With query log sampling on, the exact counters of a removed server now stay as long as its log rows do, so "All servers" reads the same before and after, and the analytics panels no longer show a share above 100%.
