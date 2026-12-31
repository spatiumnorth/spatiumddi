### Fixed

- **Deleting a DHCP server no longer fails when it has a large activity log**
  (#6977), and neither does revoking an appliance that serves DHCP. The request
  took the server off every line of the log itself, in one statement. With two
  million lines it was answered 503 after 30 seconds and nothing was deleted, and
  with one million every sign-in and every change waited up to 17 seconds. Now
  the request only marks the server and a worker does the rest. The server is out
  of its group at once, so an HA partner serves on its own from then on, and it is
  listed as "Removing…" until the worker is done. The lines of the log are kept,
  with the server's name.
- **Revoking an appliance takes its DHCP server's leases out properly** (#6977):
  their addresses go from IPAM and their names from DNS, as when the server is
  deleted on the DHCP page. There, a server with many leases was cut off after 20
  seconds, and the rest of the addresses and names stayed behind for up to some
  hours. The server's id also goes from the log forwarding filters now when its
  appliance is revoked.

### Changed

- `DELETE /api/v1/dhcp/servers/{id}` answers `202` with the server, not `204`
  (#6977). `GET /api/v1/dhcp/servers` lists it with `removing: true` until it is
  gone, and `404` follows.

### Migrations

- `d2f8b6a4c917` (#6977) adds `dhcp_server.removing_at`, `removing_name` and
  `removing_group_id`, and has the name and the agent id of a DHCP server unique
  among the servers that are not being removed.
