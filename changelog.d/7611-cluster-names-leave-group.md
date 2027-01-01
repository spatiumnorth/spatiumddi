### Fixed

- When a Kubernetes cluster's DNS group is set to none, or to another group, the next sync takes the names it made out of the old group's zones and tells the DNS servers. They stayed, and kept answering (#7611).
