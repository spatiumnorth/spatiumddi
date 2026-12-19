### Fixed

- The appliance console no longer leaves the Live log tail's `kubectl logs -f` as a zombie after F1 hands the console to the login prompt; `AppLogTail.stop()` now waits for the child, killing it if it ignores SIGTERM (#5622).
