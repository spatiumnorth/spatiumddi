### Fixed

- **Scopes imported from a Windows DHCP server now arrive disabled** (#6197). They were enabled at once, so Kea could answer a subnet that Windows was still serving. Enable each scope once Windows has stopped, use the guided cutover, or tick "Enable the imported scopes on commit" (API: `enable_scopes: true`). Scripts that call `POST /dhcp/import/windows/commit` and expect live scopes must now send that field. Imported into the group the Windows server itself is in, each scope keeps the state it has on Windows.
