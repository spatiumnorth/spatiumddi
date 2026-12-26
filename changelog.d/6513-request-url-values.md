### Changed

- **Palo Alto: the API key and password are no longer part of a request address.** The key goes in the `X-PAN-KEY` header only (documented for the XML API from PAN-OS 9.1), and Test Connection sends the user name and password in the request body when it makes a key. An answer of the firewall that is quoted in an error is masked like other integration errors. The API, worker and beat log only warnings and errors of the HTTP client, at every `LOG_LEVEL`, and log views and bundles mask `key=` and `token=` values in request addresses.
