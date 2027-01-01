### Fixed

- When a Kubernetes cluster's DNS group is set to none, or to another group, the names it made leave the old group's zones and the DNS servers are told; names the new group has a zone for move there with the next sync. They stayed, and kept answering (#7611).
