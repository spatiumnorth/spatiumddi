### Fixed

- **A multi-node appliance's web UI keeps loading while an api pod
  stops (#5763).** Every page load passes nginx's boot gate, which asks
  the api Service's `/health/live` and turns a refused or timed-out
  answer into the 503 "starting" page. An api pod closed its listener
  the moment it was told to stop, while the Service still sent it new
  connections until the change reached every node, so each api pod stop
  refused page loads and API calls for up to a second, and a rollout
  restart, an upgrade, a drain or a new control-plane VIP stops all
  three pods in turn. The api container now sleeps 7 s in preStop and
  the `tls-proxy` 5 s, so each listener keeps answering until the pod's
  endpoint has left every node, the proxy stopping first. The pod's
  grace period grows from 30 to 35 s so it still holds the sleep,
  uvicorn's 20 s graceful shutdown and the lifespan shutdown after it.
  Each api pod takes 7 s longer to stop, so a three-node roll takes
  about 20 s longer.
