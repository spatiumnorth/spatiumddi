### Fixed

- DNS agent: the `spatium-dns-ready` startup and readiness probe now prints why it is not ready (marker missing, the DNS status a query got, or no reply, naming a view key by file name only), so the `Startup probe failed:` event is no longer empty; the startup probe also waits 5 s before its first try (`initialDelaySeconds`, in both charts) (#5944).
