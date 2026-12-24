### Fixed

- A dropped Redis connection or a planned Redis Sentinel failover no longer starts a second copy of a running Celery task beside the first. ([#6150](https://github.com/spatiumnorth/spatiumddi/issues/6150))
