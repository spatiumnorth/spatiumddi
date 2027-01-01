### Fixed

- **A Windows DHCP server is no longer called read-only** (#6201). The driver list, the Add and Edit forms and the server view said so, while saving a scope, pool or reservation writes it to the server at once. They now say that, name the group the service account needs, and tell how to keep SpatiumDDI from changing the server (an account only in `DHCP Users`). The API's `is_read_only` field keeps its value for existing clients; it means the server takes no config push, and the API reference now says so.
