### Fixed

- An IPAM export now imports again when a space has custom fields whose names differ only by case or spacing (for example "Cost Center" and "cost_center"): the duplicate-header check compares the key each column is stored under, and its hint names the `cf:<name>` form (#5711)
- The same check now compares a header with the built-in columns of the table being read, so a subnet export holding both `Hostname` and `hostname` custom fields (or an address export holding `Name` and `name`) imports again, and a bare `Owner` beside `cf:Owner` is refused as the duplicate it is instead of silently dropping one column (#5711).
