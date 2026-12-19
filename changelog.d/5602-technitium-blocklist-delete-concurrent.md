### Fixed

- The Technitium agent now removes stale blocklist and allowlist names 4 at a time over one shared HTTP client instead of one request after another, so unassigning a large list no longer keeps the agent's apply busy for hours (#5602). Additions still go first, and removals are still skipped when the import failed.
