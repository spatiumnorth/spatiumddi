### Fixed

- **On a busy node the API now gets time to finish starting** (#6289) — on Kubernetes and the appliance, the API and the slot image mirror were restarted by their liveness probe if they had not started within about two minutes, which on a node short of CPU could repeat for as long as the load lasted. Both now have a startup probe that allows 10 minutes (`api.probes.startup`); a process that hangs after its start is restarted as before.
