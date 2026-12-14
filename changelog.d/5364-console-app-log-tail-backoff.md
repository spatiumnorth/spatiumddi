### Fixed

- Appliance console: the Live log's control-plane tail no longer restarts `kubectl logs -f` every 2 seconds when the selector matches more than 12 log streams (a single finished migration pod was enough) or while k3s is down. It now allows 64 streams, backs off 2, 5, 10, 20, then 60 seconds after quick exits, and shows kubectl's reason once in the pane (#5364).
