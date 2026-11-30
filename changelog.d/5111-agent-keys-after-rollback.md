### Fixed

- After an acknowledged rollback to 1.0.1 and a second boot into 1.0.2, the API and worker could start with empty DNS and DHCP agent keys and leave both roles off until something restarted them. The agent-key Secrets now survive a boot into a chart that does not render them, the API and worker wait for the Secret instead of starting without the key, and the API logs an error at start-up naming `DNS_AGENT_KEY` or `DHCP_AGENT_KEY` when an assigned role has no key.
