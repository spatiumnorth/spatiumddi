### Fixed

- The appliance console no longer leaves the Live log tail's `kubectl logs -f` (or its `journalctl -f`) as a zombie after F1 hands the console to the login prompt; both tails now wait for their child on `stop()`, killing it if it ignores SIGTERM, and F1 stops the journal tail too (#5622).
