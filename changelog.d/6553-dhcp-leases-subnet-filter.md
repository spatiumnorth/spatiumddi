### Fixed

- **The subnet filter of a DHCP server's Leases tab works.** Choosing a subnet emptied the list: the page compared the subnet with each lease's scope. The server now does the filtering, so all of the subnet's leases are listed, not only those of the open page. A lease list or lease history that could not be read now says so and offers to try again, where it said there was nothing. The lease list API takes a new `subnet_id` parameter ([#6553](https://github.com/spatiumnorth/spatiumddi/issues/6553)).
