### Fixed

- Celery tasks no longer store their return value in the result backend by default, so a Redis outage no longer fails every no-op beat sweep with `BackendStoreError`. The OUI manual-refresh task, whose result the Settings page polls, keeps its result.
