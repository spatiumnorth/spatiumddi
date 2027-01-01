### Fixed

- The guided Windows cutover now writes the DHCP scope to a Windows DHCP server or a FortiGate in the target group. Before, Cut over switched the old scope off and nothing served the subnet, and Roll back could leave two servers serving. The lease handover writes its reservations there too, and does not keep one the server refuses. A target group that the old server itself belongs to is refused (#7574).
