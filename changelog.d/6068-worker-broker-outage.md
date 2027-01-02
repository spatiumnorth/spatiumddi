### Fixed

- A Celery worker no longer gives up on Redis after 100 seconds. It keeps retrying every 2 seconds until the broker is back, so a long task such as a scan or a rolling upgrade is not cut by the worker stopping under it, and a worker no longer stops with exit code 1 when a task that ran through a Redis outage finishes; that task is now acknowledged and does not run a second time (#6068).
