### Fixed

- **Docker Compose files (#7191, #7197, #7200, #7201).** Uncommenting the
  Docker socket lines of the api service no longer makes `docker-compose.yml`
  unreadable. `RADVD_MANAGED=1` in `.env` now reaches the Kea agents: if you
  have set it, they start to send Router Advertisements for the scopes that have
  them turned on, once the container also has `NET_ADMIN`. The comments now say how to set up a DHCP failover
  pair on two hosts (the default port 8001 does not work for that), and how to
  keep the encrypted DNS ports open across upgrades with `COMPOSE_FILE` in
  `.env`.
