### Fixed

- **Background jobs are sent while one Redis Sentinel does not answer
  (#7103).** With three nodes, three Sentinels say which copy of Redis is
  the master, so that one of them can be lost. Celery, which sends the
  background jobs, had one name for all of them and got one by chance.
  After a node was lost, for a minute or so, about four in ten jobs that
  needed a new connection to Redis were not sent, although the master was
  there (`No master found for 'mymaster'`). Now the api, the worker and
  beat know each Sentinel by its own name, ask the next one, and remember
  which one answered. The appliance and the Helm chart do this by
  themselves. If you use the manifests in `k8s/base/`, apply `api.yaml`
  and `worker.yaml` again. If you wrote `CELERY_BROKER_URL` and
  `CELERY_RESULT_BACKEND` yourself for Sentinels of your own,
  `docs/deployment/DOCKER.md` has the form in section 7.
