### Fixed

- A DNSSEC policy that BIND refuses now says so on a server group with views: instead of only "named-checkconf failed: no output", the server and its alert name the policy and give BIND's reason. When no policy is at fault, the message says that BIND gave no reason and what to check (#6050).
