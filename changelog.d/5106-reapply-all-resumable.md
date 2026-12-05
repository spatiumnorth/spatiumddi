### Fixed

- IPAM Templates "Reapply to all" on a template with more than 200 instances now reaches the rest when run again: instances are taken in a fixed order, one that already matches the template does not count toward the 200 a run changes, and the result says how many were not reached (`instances_remaining`) until none is left (#5106)
