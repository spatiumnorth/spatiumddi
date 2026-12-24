### Fixed

- Audit rows now record the address and user agent a request came from for every change made through the API, not only for sign-ins, refusals and appliance registration. Rows written by a worker or the scheduler still have none, and older rows are not backfilled. Typed-event webhooks now include `source_ip` in the body (#6076).
