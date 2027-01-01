### Fixed

- **Revoking an appliance no longer fails when its DNS server has a large
  query log** (#6943). The request took the server off every logged query
  itself, in one statement. With two million of them it was answered 503
  after 30 seconds and nothing was deleted, and with one million every
  sign-in and every change waited up to 18 seconds. Now the request only
  marks the DNS server. The server is listed as "Removing…" until a worker
  has taken the log off it, as when it is deleted on the DNS page. The
  logged queries are kept, with the server's name.
- **A DNS server no longer stays "Removing…" for good** (#6943) when the
  worker could not be started, or an error stopped it. It is started again
  every minute, five minutes after the delete, and resumes where it stopped.
- **Revoking an appliance is no longer answered "Internal Server Error"
  because of a change beside it** (#6938, #6943). When another DNS server of
  its group was edited at that moment, each of the two could have what the
  other one needed, and PostgreSQL ended one of them. The same happened
  beside a DHCP server's lease report when the appliance had two DNS servers
  in one group, and then the report could lose its names. An appliance has
  two when its server was renamed and the DNS agent then lost its stored
  identity and registered as a new one. The revoke now waits for its turn
  before it has anything that another change needs.
