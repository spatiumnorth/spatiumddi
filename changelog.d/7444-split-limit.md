### Fixed

- IPAM Split makes at most 1,024 new subnets at a time. A larger split (an IPv6 /64 into /126, for example) is now refused in the preview and the commit with a message that names the number and the longest prefix length that fits, and the dialog says so before Preview can be pressed. Before, the API tried to list them all, ran out of memory and answered nobody until it had restarted (#7444).
