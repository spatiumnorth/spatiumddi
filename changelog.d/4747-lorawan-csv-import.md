### Added

- **LoRaWAN gateway CSV import.** The LoRaWAN page can import a gateway list: preview what each row would do, then import. Rows are matched on the gateway EUI, a blank address leaves the gateway unanchored, and overwriting only changes the columns you filled. A gateway now also shows on its address's IP detail panel, and search finds an EUI written with `:` or `-`. The AS923-1 to AS923-4 channel plans can be recorded, and the import matches an address only if you can read it in IPAM (#4747).
  Screenshot: none — the module is off by default and the import is a dialog with no screenshot route
