### Fixed

- **A change of status no longer deletes a DHCP reservation without a word** (#7396). The status badge in the address table now asks before it saves, Bulk edit says how many of the selected addresses have a reservation that the change deletes, and the preview of an address import marks those rows. The answer of the save, of the bulk edit and of the import names each reservation that was removed. The reservation is still removed, as before.
