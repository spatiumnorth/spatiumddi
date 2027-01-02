### Fixed

- **Sync DNS no longer publishes a released address that an API client names in the commit** (#6306). A free address that still carries a released client's MAC or DUID is listed as not published, but the commit wrote its A and PTR records when `create_for_ip_ids` named it. The commit now skips it, says why in `errors` and applies the rest of the request. It also creates no missing record beside an existing one of such an address when another of its records is updated, and a bulk edit that sets the DNS zone the address already has no longer publishes it.
