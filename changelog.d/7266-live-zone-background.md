### Fixed

- **A DNS import and automatic reverse zones no longer write into a zone that is already live at a hosted provider** (#7266). The import preview names such a zone and the commit leaves it out; a new reverse zone shows why it was not sent and keeps the address save working. The scheduled server sync leaves such a zone alone, a zone imported while a hosted server is paused or off is not written into a live one after it is resumed, and deleting the refused zone here deletes nothing at the provider. Run **Sync with Servers**, or the zone's own **Sync with server**, to take a zone over.
