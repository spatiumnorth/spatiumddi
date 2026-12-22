### Fixed

- An address's Network section now says it needs read permission on IP addresses when the read is refused, instead of "Failed to load network context". Reports, multicast reachability, the dashboard's subnet card, audit and error details, merge siblings, past Nmap scans and the DNS group options likewise say a refusal is a refusal, and give the server's reason for other failures (#6053).
