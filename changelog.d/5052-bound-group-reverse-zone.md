### Fixed

- A subnet created with `dns_group_id` alone (still inheriting DNS settings) now gets PTRs in a reverse zone that is linked to a sibling subnet, its Sync DNS preview names that zone and lists missing PTRs, and a subnet bound to a group with no usable reverse zone shows a skip reason instead of nothing (#5052).
