### Fixed

- An IPAM export now imports again when a space has custom fields whose names differ only by case or spacing (for example "Cost Center" and "cost_center"): the duplicate-header check compares the key each column is stored under, and its hint names the `cf:<name>` form (#5711).
