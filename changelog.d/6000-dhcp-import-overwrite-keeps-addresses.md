### Fixed

- DHCP import: **Overwrite** on a live scope no longer deletes a reservation's IP address when a DNS alias, OT device, BACnet/IP device, multicast membership, DICOM AE or E911 location binding hangs off it; the file's reservation for that address takes it over. The preview now lists which addresses an Overwrite deletes, keeps and frees, and the result names the ones it kept ([#6000](https://github.com/spatiumnorth/spatiumddi/issues/6000)).
