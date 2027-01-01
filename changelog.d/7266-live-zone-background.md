### Fixed

- **A DNS import and automatic reverse zones no longer write into a zone that is already live at a hosted provider** (#7266). The import preview names such a zone and the commit leaves it out; a new reverse zone shows why it was not sent and keeps the address save working. Run **Sync with Servers** to take a zone over.
