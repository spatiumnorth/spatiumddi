### Fixed

- A DNS agent config poll that ran past the agent's request timeout (a huge group rendered inline) no longer pages record ops for a client that has already gone; they stay queued and ship on the agent's next poll instead of waiting out the 5 minute reset. The cut-off is `dns_agent_dispatch_deadline_seconds` (default 45 s). (#5351)
