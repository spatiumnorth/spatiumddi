### Fixed

- **A busy node no longer makes Kubernetes restart a worker that works
  (#6263).** The worker's liveness probe starts Python and pings the worker
  through Redis. On a node short of CPU that took longer than the 15 s it
  had, and after five such probes in a row the container was restarted,
  cutting any task that ran longer than 90 s. A probe that timed out was
  also not ended: only the shell in front of it was, so the Python processes
  piled up. The probe now runs every 60 s with 60 s to answer, gives the
  worker 20 s instead of 5 s for the ping, is ended when it times out, and
  ends by itself after 50 s. A hung worker is restarted after 2.5 to 3.5
  minutes, about half a minute to a minute later than before, and a Redis
  outage is still not counted for 300 s. Helm, the appliance and
  `k8s/base/`; Docker Compose restarts nothing on a failed health check.
