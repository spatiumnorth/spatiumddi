### Fixed

- A Redis outage no longer takes every api pod out of the Service. `/health/ready` now answers 200 with `status: degraded` and `checks.redis: error: ...` when Redis is unreachable, and stays 503 only for what the api cannot serve without (the database and its schema). The agent long-poll falls back to polling and the login throttles fail open; only step-up, MFA enrolment proof and the E911 throttle refuse until Redis returns. Liveness and the chart and appliance probes are unchanged.
